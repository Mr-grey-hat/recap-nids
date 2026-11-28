"""Derive the byte recipe (recap_nids/recipe.py) of a recovered capture by aligning it against its publisher archive member,
then prove the recipe by rebuilding the capture and comparing sha256. The 338 recipes in recipes/CSE_CIC_IDS2018 were derived with this tool.
usage: make_recipe.py RECOVERED_PCAP ARCHIVE MEMBER OUT_JSON [--archive-name REL_PATH] [--unit-id ID] [--max-ahead-mb 1024]
  RECOVERED_PCAP  the recovered capture (a file made from the member by a recovery tool, using only bytes of the member)
  ARCHIVE         the publisher archive (.zip, or .rar read with bsdtar) holding MEMBER
  --archive-name  the publisher-relative archive path stored in the recipe (default: the file name of ARCHIVE)
  --unit-id       the catalogue unit_id stored in the recipe
Alignment: the recovered file is memory-mapped; the member is streamed with a look-ahead buffer. Matching runs are extended block by
block; at a mismatch the next 64 recovered bytes are searched forward in the member (up to --max-ahead-mb); if they are not found,
up to 256 recovered bytes are emitted as literal bytes and the search is retried. A file that cannot be aligned is reported and no
recipe is written."""
import sys, os, json, base64, hashlib, mmap, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from recap_nids.recipe import build, open_member, close_member

CHUNK = 1 << 22
PROBE = 64                                       # bytes of the recovered file searched for in the member after a mismatch


class Lookahead:
    """Archive member stream with an absolute-offset buffer: get(off, n), find(pattern, start, max_ahead), drop(before)."""

    def __init__(self, archive, member):
        self.z, self.f = open_member(archive, member)
        self.buf = bytearray(); self.base = 0; self.eof = False; self.eof_error = None

    def _fill_to(self, end):
        while not self.eof and self.base + len(self.buf) < end:
            try:
                b = self.f.read(CHUNK)
            except Exception as e:                      # cut member: CRC / EOF error at the damaged end
                self.eof, self.eof_error = True, f"{type(e).__name__}: {e}"
                break
            if not b:
                self.eof = True
                break
            self.buf += b

    def get(self, off, n):
        self._fill_to(off + n)
        i = off - self.base
        return bytes(self.buf[i:i + n])

    def find(self, pat, start, max_ahead):
        self._fill_to(start + max_ahead + len(pat))
        i = self.buf.find(pat, start - self.base, start - self.base + max_ahead + len(pat))
        return -1 if i < 0 else self.base + i

    def drop(self, before):
        # Release buffered member bytes that no later copy can need (offsets never decrease); done in 64 MiB steps.
        k = before - self.base
        if k > (64 << 20):
            del self.buf[:k]; self.base = before

    def close(self):
        close_member(self.z, self.f)


def first_mismatch(a, b):
    """Length of the common prefix of a and b (binary search on slice equality, fast for long equal runs)."""
    n = min(len(a), len(b)); lo, hi = 0, n          # invariant: a[:lo] == b[:lo]
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if a[:mid] == b[:mid]:
            lo = mid
        else:
            hi = mid - 1
    return lo


def align(derived, archive, member, max_ahead):
    """Recipe ops that rebuild the file `derived` from the archive member, plus alignment statistics."""
    ops = []
    with open(derived, "rb") as fd:
        D = mmap.mmap(fd.fileno(), 0, access=mmap.ACCESS_READ)
        dlen = len(D); src = Lookahead(archive, member)
        p = s = 0; lits = 0; resyncs = 0               # p: position in the recovered file, s: position in the member
        try:
            while p < dlen:
                # Extend the current matching run block by block.
                p0, s0 = p, s
                while p < dlen:
                    n = min(CHUNK, dlen - p)
                    a = D[p:p + n]; b = src.get(s, n)
                    if a == b:
                        p += n; s += n
                        continue
                    m = first_mismatch(a, b); p += m; s += m
                    break
                if p > p0:
                    # Merge with the previous copy when the member offsets are contiguous.
                    if ops and ops[-1][0] == "copy" and ops[-1][1] + ops[-1][2] == s0:
                        ops[-1][2] += p - p0
                    else:
                        ops.append(["copy", s0, p - p0])
                src.drop(s)
                if p >= dlen:
                    break
                # Resynchronise: find the next recovered bytes further on in the member (a gap the recovery tool skipped).
                resyncs += 1
                hit = -1
                for k in range(0, 257):
                    if p + k >= dlen:
                        break
                    probe = D[p + k:p + k + PROBE]
                    if len(probe) < 16:
                        break
                    hit = src.find(probe, s + (1 if k == 0 else 0), max_ahead if k == 0 else min(max_ahead, 64 << 20))
                    if hit >= 0:
                        if k:
                            ops.append(["lit", base64.b64encode(D[p:p + k]).decode()]); lits += k; p += k
                        s = hit
                        break
                if hit < 0:
                    rest = dlen - p
                    if rest <= 4096:
                        ops.append(["lit", base64.b64encode(D[p:]).decode()]); lits += rest; p = dlen
                    else:
                        raise RuntimeError(f"cannot resynchronise at recovered offset {p} (member offset {s}, member eof={src.eof} {src.eof_error})")
        finally:
            src.close(); D.close()
    return ops, {"resyncs": resyncs, "literal_bytes": lits, "member_bytes_needed": max((o[1] + o[2]) for o in ops if o[0] == "copy")}


def main():
    derived, archive, member, out = sys.argv[1:5]
    opt = lambda k, d: sys.argv[sys.argv.index(k) + 1] if k in sys.argv else d
    max_ahead = int(opt("--max-ahead-mb", "1024")) << 20
    if os.path.exists(out):
        sys.exit(f"refusing to overwrite {out}")
    t0 = time.time()
    ops, info = align(derived, archive, member, max_ahead)
    h = hashlib.sha256()
    with open(derived, "rb") as f:
        for b in iter(lambda: f.read(CHUNK), b""):
            h.update(b)
    want = h.hexdigest()
    rec = {"unit_id": opt("--unit-id", ""), "archive": opt("--archive-name", os.path.basename(archive)), "member": member, "sha256": want,
           "bytes": os.path.getsize(derived), "ops": ops}
    # Proof: rebuilding from the archive must give the recovered file exactly.
    with tempfile.NamedTemporaryFile(dir=os.environ.get("TMPDIR", "/tmp"), suffix=".pcap") as t:
        got = build(rec, archive, t.name)
    if got != want:
        sys.exit(f"rebuild sha256 {got} != recovered {want}: no recipe written")
    with open(out + ".tmp", "w") as f:
        json.dump(rec, f, separators=(",", ":"))
    os.rename(out + ".tmp", out)
    print(json.dumps({"recipe": out, "n_ops": len(ops), **info, "seconds": round(time.time() - t0, 1)}))


if __name__ == "__main__":
    main()
