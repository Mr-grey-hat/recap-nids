"""Unit tests of the capture repairs (standard library only): python -m unittest discover -s tests -v
Covers capture-duplicate removal (Ethernet window and pair rule; Linux cooked capture input/output twins), IPv4 reassembly (order,
missing, late and truncated fragments, IP ID reuse), and the classic pcap / pcapng readers and the nanosecond pcap writer."""
import struct, io, sys, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from recap_nids import capture as C

def eth_ip(src=1, dst=2, ident=1, flags_off=0, payload=b"x"*20, proto=17, ttl=64, tl=None):
    ip = bytearray(20); ip[0]=0x45; tl = tl if tl is not None else 20+len(payload)
    ip[2:4]=struct.pack(">H", tl); ip[4:6]=struct.pack(">H", ident); ip[6:8]=struct.pack(">H", flags_off); ip[8]=ttl; ip[9]=proto
    ip[12:16]=bytes([10,0,0,src]); ip[16:20]=bytes([10,0,0,dst]); ip[10:12]=struct.pack(">H", C._ip_checksum(bytes(ip)))
    return b"\xaa"*6+b"\xbb"*6+b"\x08\x00"+bytes(ip)+payload

def sll(pkttype, ipbytes):
    return struct.pack(">HHH", pkttype, 1, 6) + b"\x00"*8 + b"\x08\x00" + ipbytes

def run(fn, pkts, **kw):
    c = {}; return list(fn(iter(pkts), c, **kw)), c

class Dedup(unittest.TestCase):
    def test_eth_copy_within_100us_dropped(self):
        f = eth_ip()
        out, c = run(C.dedup, [(1, 0, f, len(f)), (1, 3_000, f, len(f))])
        self.assertEqual(len(out), 1); self.assertEqual(c["dropped_eth_copy"], 1)
    def test_eth_boundary_100us_inclusive_and_beyond(self):
        f = eth_ip()
        self.assertEqual(len(run(C.dedup, [(1, 0, f, 1), (1, 100_000, f, 1)])[0]), 1)   # exactly 100 us: dropped
        self.assertEqual(len(run(C.dedup, [(1, 0, f, 1), (1, 100_001, f, 1)])[0]), 2)   # 100.001 us: kept
    def test_eth_pair_limited(self):
        f = eth_ip()
        out, c = run(C.dedup, [(1, i*1000, f, 1) for i in range(4)])   # 2 originals + 2 copies -> 2 kept
        self.assertEqual(len(out), 2); self.assertEqual(c["dropped_eth_copy"], 2)
    def test_eth_order_preserved(self):
        a, b = eth_ip(ident=1), eth_ip(ident=2)
        out, _ = run(C.dedup, [(1, 0, a, 1), (1, 10, b, 1), (1, 20, a, 1), (1, 500_000, b, 1)])
        self.assertEqual([o[2] for o in out], [a, b, b])
    def test_sll_out_copy_dropped_either_order(self):
        ip = eth_ip()[14:]; ip2 = bytearray(ip); ip2[8] -= 1; ip2[10:12] = b"\x00\x00"; ip2[10:12] = struct.pack(">H", C._ip_checksum(bytes(ip2[:20])))
        fin, fout = sll(0, ip), sll(4, bytes(ip2))
        for seq in ([(113, 0, fin, 1), (113, 500_000, fout, 1)], [(113, 0, fout, 1), (113, 500_000, fin, 1)]):
            out, c = run(C.dedup, seq)
            self.assertEqual([o[2] for o in out], [fin]); self.assertEqual(c["dropped_sll_out_copy"], 1)
    def test_sll_beyond_1ms_kept(self):
        ip = eth_ip()[14:]
        out, c = run(C.dedup, [(113, 0, sll(0, ip), 1), (113, 1_000_001, sll(4, ip), 1)])
        self.assertEqual(len(out), 2); self.assertEqual(c["dropped_sll_out_copy"], 0)
    def test_sll_same_direction_not_paired(self):
        ip = eth_ip()[14:]
        out, _ = run(C.dedup, [(113, 0, sll(0, ip), 1), (113, 10, sll(0, ip), 1)])
        self.assertEqual(len(out), 2)

class Defrag(unittest.TestCase):
    def frags(self, ident=7, order=(0, 1, 2)):
        payload = bytes(range(256))*6      # 1536 bytes, 8-byte aligned pieces
        parts = [(0, payload[0:512], True), (64, payload[512:1024], True), (128, payload[1024:], False)]
        fr = [eth_ip(ident=ident, flags_off=(0x2000 if mf else 0) | off, payload=p) for off, p, mf in parts]
        return payload, [fr[i] for i in order]
    def test_reassembled_once_at_first_fragment(self):
        payload, fr = self.frags(order=(1, 0, 2))
        out, c = run(C.defrag, [(1, i*1_000_000, d, len(d)) for i, d in enumerate(fr)], tso_repair=False)
        self.assertEqual(len(out), 1); self.assertEqual(c["frag_datagrams_reassembled"], 1); self.assertEqual(out[0][1], 0)
        d = out[0][2]; self.assertEqual(d[34:], payload)
        self.assertEqual(struct.unpack(">H", d[16:18])[0], 20+len(payload)); self.assertEqual(d[20:22], b"\x00\x00")
        self.assertEqual(C._ip_checksum(d[14:34]), 0)
    def test_missing_fragment_passed_through(self):
        _, fr = self.frags()
        out, c = run(C.defrag, [(1, i*1000, d, len(d)) for i, d in enumerate(fr[:2])], tso_repair=False)
        self.assertEqual(len(out), 2); self.assertEqual(c["frag_frames_passed_incomplete"], 2)
    def test_late_fragment_beyond_1s_not_reassembled(self):
        _, fr = self.frags()
        ts = [0, 1000, 1_000_000_001]
        out, c = run(C.defrag, [(1, t, d, len(d)) for t, d in zip(ts, fr)], tso_repair=False)
        self.assertEqual(c["frag_datagrams_reassembled"], 0); self.assertEqual(len(out), 3)
    def test_id_reuse_splits(self):
        _, fr = self.frags()
        seq = [fr[0], fr[0], fr[1], fr[2]]      # same offset 0 twice: second starts a new datagram
        out, c = run(C.defrag, [(1, i*1000, d, len(d)) for i, d in enumerate(seq)], tso_repair=False)
        self.assertEqual(c["frag_id_reuse_splits"], 1); self.assertEqual(c["frag_datagrams_reassembled"], 1); self.assertEqual(len(out), 2)
    def test_truncated_fragment_passed(self):
        _, fr = self.frags()
        cut = fr[1][:200]
        out, c = run(C.defrag, [(1, 0, fr[0], len(fr[0])), (1, 10, cut, len(fr[1])), (1, 20, fr[2], len(fr[2]))], tso_repair=False)
        self.assertEqual(c["frag_truncated_passed"], 1); self.assertEqual(c["frag_datagrams_reassembled"], 0)

class Pcapng(unittest.TestCase):
    def blk(self, t, body):
        L = 12 + len(body); return struct.pack("<II", t, L) + body + struct.pack("<I", L)
    def test_epb_ns_resolution(self):
        shb = self.blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        opt = struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0)        # if_tsresol = 10^-9
        idb = self.blk(1, struct.pack("<HHI", 1, 0, 65535) + opt)
        data = b"\x01" * 60; ts = 1_700_000_000_123_456_789
        epb = self.blk(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, 60, 60) + data)
        got = list(C.read_packets(io.BytesIO(shb + idb + epb)))
        self.assertEqual(got, [(1, ts, data, 60)])
    def test_epb_default_us(self):
        shb = self.blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        idb = self.blk(1, struct.pack("<HHI", 1, 0, 65535))
        epb = self.blk(6, struct.pack("<IIIII", 0, 0, 1_500_000, 4, 4) + b"abcd")
        self.assertEqual(list(C.read_packets(io.BytesIO(shb + idb + epb)))[0][1], 1_500_000_000)

class ClassicPcap(unittest.TestCase):
    def test_be_ns(self):
        b = struct.pack(">IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1) + struct.pack(">IIII", 5, 7, 3, 3) + b"abc"
        self.assertEqual(list(C.read_packets(io.BytesIO(b))), [(1, 5_000_000_007, b"abc", 3)])
    def test_writer_roundtrip(self):
        o = io.BytesIO(); w = C.PcapWriter(o, 1); w.write(1_234_567_890_123, b"xyz", 3)
        self.assertEqual(list(C.read_packets(io.BytesIO(o.getvalue()))), [(1, 1_234_567_890_123, b"xyz", 3)])

if __name__ == "__main__":
    unittest.main()
