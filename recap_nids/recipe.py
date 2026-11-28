"""Recovered-capture recipes (CSE-CIC-IDS2018 archive members that are truncated or damaged).

A recipe rebuilds one recovered capture from the publisher's archive member, byte for byte:
  {"unit_id", "archive" (publisher-relative path of the archive), "member", "sha256", "bytes",
   "ops": [["copy", source_offset, length] | ["lit", base64_bytes], ...]}
Ops are applied in order; copy offsets refer to the decompressed member stream and never decrease. The output must hash to "sha256".
The format allows literal bytes taken from the recovered file itself (e.g. a rewritten record header); the 338 shipped recipes use
copy operations only. The member is read only as far as the last copy needs, so a cut member's damaged tail (zip CRC / EOF errors)
is never reached."""
import base64, hashlib, os, shutil, subprocess, zipfile

CHUNK = 1 << 22


def open_member(archive, member):
    """(owner, stream) for a member of a .zip (zipfile) or .rar (libarchive bsdtar: PATH or $NIDS_BSDTAR)."""
    if str(archive).lower().endswith(".rar"):
        bsdtar = os.environ.get("NIDS_BSDTAR") or shutil.which("bsdtar")
        if not bsdtar:
            raise SystemExit("bsdtar (libarchive) not found: install it (environment.yml) or set NIDS_BSDTAR")
        # bsdtar -x -O streams the member to stdout; the large pipe buffer keeps the decompressor ahead of the reader.
        p = subprocess.Popen([bsdtar, "-xOf", str(archive), member], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=1 << 24)
        return p, p.stdout
    z = zipfile.ZipFile(archive)
    return z, z.open(member)


def close_member(owner, stream):
    try:
        stream.close()
    finally:
        if isinstance(owner, subprocess.Popen):
            owner.kill(); owner.wait()           # stopped before the end on purpose (cut member)
        else:
            owner.close()


class MemberStream:
    """Sequential reader over an archive member with absolute offsets; skip forward without keeping data."""

    def __init__(self, archive, member):
        self.z, self.f = open_member(archive, member)
        self.pos = 0

    def skip_to(self, off):
        # Compressed streams cannot seek: read and discard up to the requested offset.
        while self.pos < off:
            b = self.f.read(min(CHUNK, off - self.pos))
            if not b:
                raise EOFError(f"member ends at {self.pos}, recipe needs offset {off}")
            self.pos += len(b)

    def read_exact(self, n):
        out = []
        while n:
            b = self.f.read(min(CHUNK, n))
            if not b:
                raise EOFError(f"member ends at {self.pos}, recipe needs {n} more bytes")
            out.append(b); self.pos += len(b); n -= len(b)
        return b"".join(out)

    def close(self):
        close_member(self.z, self.f)


def build(recipe, archive_path, out_path):
    """Write the recovered capture to out_path; return its sha256 (caller compares with recipe['sha256'])."""
    h = hashlib.sha256(); n = 0
    src = MemberStream(archive_path, recipe["member"])
    try:
        with open(out_path, "wb") as o:
            for op in recipe["ops"]:
                if op[0] == "copy":
                    # ["copy", offset, length]: bytes [offset, offset + length) of the decompressed member.
                    _, off, ln = op
                    if off < src.pos:
                        raise ValueError(f"{recipe['unit_id']}: copy offset {off} is behind the member position {src.pos} (malformed recipe)")
                    src.skip_to(off)
                    while ln:
                        k = min(CHUNK, ln)
                        b = src.read_exact(k)
                        o.write(b); h.update(b); n += k; ln -= k
                elif op[0] == "lit":
                    # ["lit", base64]: bytes stored in the recipe itself.
                    b = base64.b64decode(op[1])
                    o.write(b); h.update(b); n += len(b)
                else:
                    raise ValueError(f"unknown recipe op {op[0]}")
    finally:
        src.close()
    if n != recipe["bytes"]:
        raise ValueError(f"{recipe['unit_id']}: built {n} bytes, recipe says {recipe['bytes']}")
    return h.hexdigest()
