"""Capture reading and repair before flow metering, and the TCP connection split for NFStream.

1. Packet reader: classic pcap (both byte orders, microsecond and nanosecond timestamps) and pcapng (SHB/IDB/EPB; one link
   type per file), from a file object. A capture that ends inside its last record is read up to the last complete record.
2. Capture-duplicate removal (dedup), streaming, output order preserved, every decision counted:
   - Ethernet (and any link type except Linux cooked capture): a frame is a capture duplicate when a byte-identical frame was
     seen at most W_ETH = 100 us earlier and that earlier frame has not already absorbed a copy. The rule is pair-limited: a
     mirror makes exactly one copy, so two genuinely identical datagrams plus their two copies keep two frames. The later frame
     of a pair is dropped.
   - Linux cooked capture (LINKTYPE_LINUX_SLL 113, UNSW-NB15): the capture host records a forwarded packet on input
     (pkttype 0) and on output (pkttype 4); the output copy has TTL - 1 and a new IPv4 header checksum. Frames are compared
     on the bytes after the 16-byte SLL header with the IPv4 TTL and header checksum masked (IPv6: hop limit masked).
     A pkttype-4 frame is dropped when an unpaired pkttype-0 twin lies within W_SLL = 1 ms, before or after it (a delay
     buffer of W_SLL keeps the input copy whichever comes first). Unpaired frames of either type are kept.
3. IPv4 reassembly and offload length repair (defrag), see the function's documentation.
4. TCP connection semantics for NFStream 6.5.3 (install_tcp_connection_split): a TCP packet with SYN set and ACK clear that
   arrives on a flow which has completed a handshake (SYN seen in both directions) or has seen FIN or RST is not added to that
   flow; the flow expires with expiration_id 2 (TCP_NEW_CONNECTION) and the packet starts a new flow through NFStream's own
   expiry path (meter.consume creates NFlow(packet) whenever update() returns an expired flow with expiration_id >= 0).
   Idle and active timeouts keep precedence (ids 0 and 1).
"""
import struct, hashlib, collections

LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL = 1, 113
W_ETH_NS, W_SLL_NS = 100_000, 1_000_000          # duplicate windows: 100 us (Ethernet), 1 ms (Linux cooked capture)
MAX_CAPLEN = 262144                              # libpcap's largest snapshot length: a record claiming more is corrupt, not cut
TCP_NEW_CONNECTION = 2                           # expiration_id of a flow ended by the TCP connection split


class PcapError(Exception):
    """A capture that read_packets cannot parse: empty input, an unknown file format, a pcapng simple packet block (no
    timestamp), or a corrupt record or block length. A capture cut inside its last record is not an error (see read_packets)."""


def read_packets(f, status=None):
    """yield (linktype, ts_ns, frame_bytes, orig_len) from a classic pcap or pcapng stream; timestamps as integer nanoseconds.
    A truncated last record (a capture cut mid-packet) ends the stream as libpcap does; status['truncated_tail'] records it
    (bytes of the partial record) instead of failing."""
    status = {} if status is None else status
    status.setdefault("truncated_tail", None)
    head = f.read(4)
    if len(head) < 4:
        raise PcapError("empty input")
    m = head
    # Classic pcap magic numbers: little/big endian x microsecond/nanosecond resolution.
    if m in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        le = m in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
        nano = m in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        e = "<" if le else ">"
        rest = f.read(20)                                          # rest of the 24-byte global header
        if len(rest) < 20:
            raise PcapError("pcap global header cut short")
        lt = struct.unpack(e + "I", rest[16:20])[0] & 0x0FFFFFFF  # link type (upper bits carry FCS information)
        # A corrupt captured length would otherwise read the rest of the stream as one record and end the capture early,
        # recorded only as a truncated tail.
        limit = max(MAX_CAPLEN, struct.unpack(e + "I", rest[12:16])[0])
        mult = 1 if nano else 1000
        rh = struct.Struct(e + "IIII")                             # record header: seconds, fraction, captured length, original length
        while True:
            h = f.read(16)
            if len(h) < 16:
                if h:
                    status["truncated_tail"] = len(h)
                return
            s, frac, cl, ol = rh.unpack(h)
            if cl > limit:
                raise PcapError(f"record with captured length {cl} (larger than {limit}): corrupt record header")
            d = f.read(cl)
            if len(d) < cl:
                status["truncated_tail"] = 16 + len(d)
                return
            yield lt, s * 1_000_000_000 + frac * mult, d, ol
    elif m == b"\x0a\x0d\x0d\x0a":                                 # pcapng section header block
        yield from _pcapng(f, head, status)
    else:
        raise PcapError("unknown capture format %r" % m)


def _pcapng(f, first4, status):
    e = "<"; ifaces = []          # per interface: (linktype, ts_unit_ns_numerator, ts_unit_denominator) -> ns = ts * num // den
    buf = first4
    while True:
        # Block layout: type (4 bytes), total length (4 bytes), body, total length repeated (4 bytes).
        if not buf:
            buf = f.read(4)
            if not buf:
                return
            if len(buf) < 4:
                status["truncated_tail"] = len(buf); return
        btype_raw = buf; buf = b""
        lraw = f.read(4)
        if len(lraw) < 4:
            status["truncated_tail"] = 4 + len(lraw); return
        if btype_raw == b"\x0a\x0d\x0d\x0a":
            # Section header block: its byte-order magic sets the endianness of the section; interfaces restart.
            bom = f.read(4)
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(e + "I", lraw)[0]
            if blen < 28 or blen % 4:
                raise PcapError(f"pcapng section header block with length {blen}: corrupt block")
            f.read(blen - 12); ifaces = []
            continue
        btype = struct.unpack(e + "I", btype_raw)[0]; blen = struct.unpack(e + "I", lraw)[0]
        # Every block is at least 12 bytes and padded to 4 bytes; a smaller length would make the read below take the whole stream.
        if blen < 12 or blen % 4:
            raise PcapError(f"pcapng block of type {btype} with length {blen}: corrupt block")
        body = f.read(blen - 8)
        if len(body) < blen - 8:
            status["truncated_tail"] = 8 + len(body); return
        body = body[:-4]
        if btype == 1:            # IDB
            lt = struct.unpack(e + "H", body[:2])[0]
            num, den = 1000, 1    # default resolution 10^-6 s
            o = 8
            # Walk the options for if_tsresol (code 9): a power of 10 (bit 7 clear) or of 2 (bit 7 set).
            while o + 4 <= len(body):
                code, ln = struct.unpack(e + "HH", body[o:o + 4])
                if code == 0:
                    break
                val = body[o + 4:o + 4 + ln]
                if code == 9 and ln >= 1:
                    r = val[0]
                    if r & 0x80:
                        num, den = 1_000_000_000, 2 ** (r & 0x7F)
                    else:
                        p = r & 0x7F
                        num, den = (10 ** (9 - p), 1) if p <= 9 else (1, 10 ** (p - 9))
                o += 4 + ((ln + 3) & ~3)
            ifaces.append((lt, num, den))
        elif btype == 6:          # EPB
            iid, th, tl, cl, ol = struct.unpack(e + "IIIII", body[:20])
            lt, num, den = ifaces[iid]
            ts = (th << 32) | tl
            yield lt, ts * num // den, body[20:20 + cl], ol
        elif btype == 3:          # SPB (no timestamp): not expected in the datasets
            raise PcapError("simple packet block without timestamp")
        # other blocks (NRB, ISB, custom) are skipped


class PcapWriter:
    """Writes a nanosecond-resolution classic pcap (the format NFStream reads from the FIFO)."""

    def __init__(self, f, linktype, snaplen=262144):
        self.f = f
        f.write(struct.pack("<IHHiIII", 0xa1b23c4d, 2, 4, 0, 0, snaplen, linktype))   # nanosecond pcap
        self.rh = struct.Struct("<IIII")

    def write(self, ts_ns, d, ol):
        s, ns = divmod(ts_ns, 1_000_000_000)
        self.f.write(self.rh.pack(s, ns, len(d), ol)); self.f.write(d)


def _sll_key(d):
    """key of an SLL frame for the in/out twin test: bytes after the 16-byte header, IPv4 TTL + header checksum / IPv6 hop limit masked."""
    proto = d[14:16]; p = bytearray(d[16:])
    if proto == b"\x08\x00" and len(p) >= 20:
        p[8] = 0; p[10] = 0; p[11] = 0          # IPv4: TTL (byte 8) and header checksum (bytes 10-11)
    elif proto == b"\x86\xdd" and len(p) >= 40:
        p[7] = 0                                # IPv6: hop limit (byte 7)
    return hashlib.blake2b(bytes(p), digest_size=16).digest()


def dedup(packets, census):
    """packets: iterator of (lt, ts_ns, d, ol) -> iterator of the kept packets in input order. census: dict updated in place."""
    c = census
    for k in ("frames_in", "frames_out", "dropped_eth_copy", "dropped_sll_out_copy", "sll_unpaired_in", "sll_unpaired_out", "nonmonotonic_ts"):
        c.setdefault(k, 0)
    samples = c.setdefault("dropped_samples", [])
    buf = collections.deque()           # [ts, lt, d, ol, keep, key, pkttype, paired]
    open_eth = {}                       # key -> entry (unpaired original within the window)
    open_sll = {0: {}, 4: {}}           # pkttype -> key -> entry (unpaired within the window)
    last_ts = None; mode = None
    for lt, ts, d, ol in packets:
        c["frames_in"] += 1
        if last_ts is not None and ts < last_ts:
            c["nonmonotonic_ts"] += 1
        last_ts = ts if last_ts is None else max(last_ts, ts)
        if mode is None:
            # The first frame decides the mode for the whole capture (one link type per file).
            mode = "SLL" if lt == LINKTYPE_LINUX_SLL else "ETH"; c["mode"] = mode; c["linktype"] = lt
        w = W_SLL_NS if mode == "SLL" else W_ETH_NS
        # emit what left the window
        while buf and last_ts - buf[0][0] > w:
            e = buf.popleft()
            if e[4]:
                c["frames_out"] += 1; yield e[1], e[0], e[2], e[3]
            if mode == "ETH":
                if open_eth.get(e[5]) is e: del open_eth[e[5]]
            else:
                if not e[7]:
                    c["sll_unpaired_in" if e[6] == 0 else "sll_unpaired_out"] += 1
                o = open_sll.get(e[6], {})
                if o.get(e[5]) is e: del o[e[5]]
        if mode == "ETH":
            # Byte-identical test on a 128-bit hash of the whole frame.
            key = hashlib.blake2b(d, digest_size=16).digest()
            prev = open_eth.get(key)
            if prev is not None and ts - prev[0] <= w:
                # A copy of an unpaired frame inside the window: drop it and close the pair.
                del open_eth[key]; c["dropped_eth_copy"] += 1
                if len(samples) < 200: samples.append([prev[0], ts, key.hex()])
                continue
            e = [ts, lt, d, ol, True, key, None, False]; open_eth[key] = e; buf.append(e)
        else:
            pkttype = struct.unpack(">H", d[0:2])[0] if len(d) >= 16 else -1
            key = _sll_key(d) if len(d) >= 16 else hashlib.blake2b(d, digest_size=16).digest()
            e = [ts, lt, d, ol, True, key, pkttype, False]
            if pkttype in (0, 4):
                # Look for an unpaired twin of the opposite direction (input <-> output) within the window.
                other = open_sll[4 if pkttype == 0 else 0].get(key)
                if other is not None and abs(ts - other[0]) <= w:
                    del open_sll[other[6]][key]; other[7] = True; e[7] = True
                    out_copy = e if pkttype == 4 else other
                    out_copy[4] = False; c["dropped_sll_out_copy"] += 1      # the output copy is the one dropped
                    if len(samples) < 200: samples.append([other[0], ts, key.hex()])
                else:
                    open_sll[pkttype][key] = e
            buf.append(e)
    # End of capture: flush the delay buffer.
    while buf:
        e = buf.popleft()
        if e[4]:
            c["frames_out"] += 1; yield e[1], e[0], e[2], e[3]
        if mode == "SLL" and not e[7] and e[6] in (0, 4):
            c["sll_unpaired_in" if e[6] == 0 else "sll_unpaired_out"] += 1


def install_tcp_connection_split(counter=None):
    """wrap nfstream.flow.NFlow.update (see module doc). Must run before NFStreamer starts its meter (fork). Returns the original."""
    import nfstream.flow as F
    orig = F.NFlow.update
    if getattr(orig, "_tcp_split_installed", False):
        return orig

    def update(self, packet, idle_timeout, active_timeout, ffi, lib, udps, sync, accounting_mode, n_dissections, statistics, splt, dissector):
        if packet.protocol == 6 and packet.syn and not packet.ack:
            c = self._C
            # Only a flow that is still alive under the idle and active timeouts can be split; otherwise NFStream expires it itself.
            if (packet.time - c.bidirectional_last_seen_ms) < idle_timeout and (packet.time - c.bidirectional_first_seen_ms) < active_timeout:
                # A completed handshake (SYN in both directions) or a FIN/RST ends the connection: the new SYN starts a new flow.
                if (c.src2dst_syn_packets and c.dst2src_syn_packets) or \
                   (c.src2dst_fin_packets or c.dst2src_fin_packets or c.src2dst_rst_packets or c.dst2src_rst_packets):
                    self.expiration_id = TCP_NEW_CONNECTION
                    return self.expire(udps, sync, n_dissections, statistics, splt, ffi, lib, dissector)
        return orig(self, packet, idle_timeout, active_timeout, ffi, lib, udps, sync, accounting_mode, n_dissections, statistics, splt, dissector)

    update._tcp_split_installed = True
    F.NFlow.update = update
    return orig


# ------------------------------------------------------------------------------------------------ IPv4 reassembly
W_FRAG_NS = 1_000_000_000      # fragments of one datagram must arrive within 1 s (delay buffer)


def _l3_offset(lt, d):
    """offset of the IP header and its ethertype (Ethernet with up to two VLAN tags, Linux SLL); None if not IP"""
    if lt == LINKTYPE_LINUX_SLL:
        o, et = 16, d[14:16]
    elif lt == LINKTYPE_ETHERNET:
        o, et = 14, d[12:14]
        while et in (b"\x81\x00", b"\x88\xa8") and len(d) >= o + 4:    # 802.1Q / 802.1ad tags
            et = d[o + 2:o + 4]; o += 4
    else:
        return None, None
    return o, et


def _ip_checksum(h):
    """IPv4 header checksum (one's complement of the one's-complement sum of 16-bit words)."""
    s = sum(struct.unpack(">%dH" % (len(h) // 2), h)); s = (s & 0xFFFF) + (s >> 16); s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def defrag(packets, census, tso_repair=True):
    """IPv4 reassembly before flow metering (RFC 791). A datagram whose fragments are all present within W_FRAG_NS is emitted as one frame at
    the position (and timestamp) of its first-arriving fragment: link header of the offset-0 fragment, its IPv4 header with total length,
    MF/offset and checksum rewritten, payload = fragments in offset order (overlaps: the first-arriving bytes win, counted). Incomplete
    datagrams, fragments of truncated frames (caplen < wire length) and IPv6 fragments are passed through unchanged and counted.
    A fragment whose offset is already present in the open group of its key starts a new datagram (IP ID reuse; the open group is passed
    through as incomplete, frag_id_reuse_splits). Datagrams of one key that are genuinely interleaved in time cannot be separated by the
    RFC 791 key and may be combined (sizes and counts of such reflection responses are equal; documented limitation).
    Also repairs the IP length field of segmentation-offload frames (IPv4 total length 0 / IPv6 payload length 0 on an untruncated frame
    larger than the MTU): the length becomes that of the frame's IP part (IPv4 checksum recomputed); counted.
    tso_repair=False skips that repair. The labels pack was built with the repair applied to CSE-CIC-IDS2018 only, the one dataset whose
    captures contain such frames (stages/extract.py passes the switch per dataset).
    census keys: tso_len_repaired_v4, tso_len_repaired_v6, tso_len_unrepairable, frag_frames_in, frag_datagrams_reassembled, frag_frames_consumed,
    frag_frames_passed_incomplete, frag_overlap_bytes, frag_truncated_passed, ipv6_fragment_frames, frag_id_reuse_splits."""
    c = census
    for k in ("frag_frames_in", "frag_datagrams_reassembled", "frag_frames_consumed", "frag_frames_passed_incomplete", "frag_overlap_bytes",
              "frag_truncated_passed", "ipv6_fragment_frames", "frag_id_reuse_splits", "tso_len_repaired_v4", "tso_len_repaired_v6", "tso_len_unrepairable"):
        c.setdefault(k, 0)
    buf = collections.deque()            # entries [ts, lt, d, ol, keep]
    groups = {}                          # key -> dict(first=entry, frags=[(off, payload, entry, mf)], t0)
    last = None

    def try_complete(key):
        """Emit the datagram of key if its fragments cover [0, end) without holes; otherwise leave the group open."""
        g = groups[key]
        fr = sorted(g["frags"], key=lambda x: x[0])
        # The last fragment (MF clear) fixes the datagram length; without it the datagram cannot be complete yet.
        if not any(not mf for _, _, _, mf in fr):
            return
        end = max(off + len(p) for off, p, _, mf in fr if not mf)
        data = bytearray(end); ivs = []; ov = 0          # ivs: disjoint filled intervals [a, b)
        for off, p, _, _ in sorted(g["frags"], key=lambda x: x[2][0]):         # arrival order: first-arriving bytes win
            a0, b0 = off, min(off + len(p), end)
            if a0 >= b0: continue
            todo = [(a0, b0)]
            for a, b in ivs:                              # subtract already filled parts
                nt = []
                for x, y in todo:
                    if b <= x or a >= y: nt.append((x, y)); continue
                    ov += min(y, b) - max(x, a)
                    if x < a: nt.append((x, a))
                    if b < y: nt.append((b, y))
                todo = nt
            for x, y in todo:
                data[x:y] = p[x - off:y - off]; ivs.append((x, y))
        # Coverage check: the filled intervals must reach from 0 to end without a gap.
        ivs.sort(); pos = 0
        for a, b in ivs:
            if a > pos: return                             # hole
            pos = max(pos, b)
        if pos < end:
            return
        zero = [e for off, p, e, mf in fr if off == 0]
        if not zero:
            return
        # Build the reassembled frame from the offset-0 fragment's link and IP headers.
        z = zero[0]; lt0, d0 = z[1], z[2]
        o, _ = _l3_offset(lt0, d0); ihl = (d0[o] & 0x0F) * 4
        h = bytearray(d0[o:o + ihl]); total = ihl + end
        if total > 65535:
            return
        # New total length, flags/offset cleared, checksum recomputed over the rewritten header.
        h[2:4] = struct.pack(">H", total); h[6:8] = b"\x00\x00"; h[10:12] = b"\x00\x00"; h[10:12] = struct.pack(">H", _ip_checksum(bytes(h)))
        newd = bytes(d0[:o]) + bytes(h) + bytes(data)
        # The datagram takes the buffer slot (position and timestamp) of its first-arriving fragment; the other fragments are dropped.
        first = min((e for _, _, e, _ in fr), key=lambda e: e[0])
        first[1], first[2], first[3] = lt0, newd, len(newd)
        for _, _, e, _ in fr:
            if e is not first: e[4] = False
        c["frag_datagrams_reassembled"] += 1; c["frag_frames_consumed"] += len(fr); c["frag_overlap_bytes"] += ov
        del groups[key]

    for lt, ts, d, ol in packets:
        last = ts if last is None else max(last, ts)
        # Release frames older than the window; groups that stayed open longer than the window are incomplete.
        while buf and last - buf[0][0] > W_FRAG_NS:
            e = buf.popleft()
            if e[4]:
                yield e[1], e[0], e[2], e[3]
        for k in [k for k, g in groups.items() if last - g["t0"] > W_FRAG_NS]:
            c["frag_frames_passed_incomplete"] += len(groups[k]["frags"]); del groups[k]
        o, et = _l3_offset(lt, d)
        # Length repair: host captures with segmentation offload record IPv4 frames larger than the MTU whose total-length field
        # is 0 (IPv6: payload length 0 without a jumbo option); NFStream rejects them. An untruncated frame gets the length of its IP part.
        if tso_repair and o is not None and ol <= len(d):
            if et == b"\x08\x00" and len(d) - o > 1500 and (d[o] >> 4) == 4 and d[o + 2:o + 4] == b"\x00\x00":
                n = len(d) - o
                if n <= 65535:
                    ihl = (d[o] & 0x0F) * 4; h = bytearray(d[o:o + ihl]); h[2:4] = struct.pack(">H", n); h[10:12] = b"\x00\x00"
                    h[10:12] = struct.pack(">H", _ip_checksum(bytes(h))); d = d[:o] + bytes(h) + d[o + ihl:]; c["tso_len_repaired_v4"] += 1
                else:
                    c["tso_len_unrepairable"] += 1
            elif et == b"\x86\xdd" and len(d) - o - 40 > 1500 and d[o + 4:o + 6] == b"\x00\x00" and d[o + 6] != 0:
                # IPv6: payload length 0 with a next header other than hop-by-hop (0), so no jumbo payload option.
                n = len(d) - o - 40
                if n <= 65535:
                    d = d[:o + 4] + struct.pack(">H", n) + d[o + 6:]; c["tso_len_repaired_v6"] += 1
                else:
                    c["tso_len_unrepairable"] += 1
        e = [ts, lt, d, ol, True]; buf.append(e)
        if o is None or len(d) < o + 20:
            continue
        if et == b"\x86\xdd":
            if len(d) >= o + 40 and d[o + 6] == 44: c["ipv6_fragment_frames"] += 1     # counted, never reassembled
            continue
        if et != b"\x08\x00" or (d[o] >> 4) != 4:
            continue
        fo = struct.unpack(">H", d[o + 6:o + 8])[0]; mf = bool(fo & 0x2000); off = (fo & 0x1FFF) * 8
        if not mf and off == 0:
            continue                                       # not a fragment
        c["frag_frames_in"] += 1
        ihl = (d[o] & 0x0F) * 4; tl = struct.unpack(">H", d[o + 2:o + 4])[0]
        if ol > len(d) or len(d) < o + tl:
            c["frag_truncated_passed"] += 1; continue      # snaplen cut the fragment: its payload is incomplete
        # RFC 791 reassembly key: source, destination, protocol and identification (per link type).
        key = (lt, d[o + 12:o + 16], d[o + 16:o + 20], d[o + 9], d[o + 4:o + 6])
        g = groups.get(key)
        if g is not None and any(x[0] == off for x in g["frags"]):
            # the same offset again: a new datagram that reuses the IP ID (16-bit IDs wrap at high rates); the open one is incomplete
            c["frag_frames_passed_incomplete"] += len(g["frags"]); c["frag_id_reuse_splits"] += 1; del groups[key]
        g = groups.setdefault(key, {"frags": [], "t0": ts})
        g["frags"].append((off, d[o + ihl:o + tl], e, mf))
        try_complete(key)
    # End of capture: open groups are incomplete; flush the delay buffer.
    for k in list(groups):
        c["frag_frames_passed_incomplete"] += len(groups[k]["frags"])
    while buf:
        e = buf.popleft()
        if e[4]:
            yield e[1], e[0], e[2], e[3]
