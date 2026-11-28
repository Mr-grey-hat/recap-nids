"""Stream one capture (file, zip member or rar member), remove capture duplicates and reassemble IPv4 fragments
(recap_nids/capture.py), and write a nanosecond pcap.
usage: dedup.py SOURCE OUT CENSUS_JSON [--no-dedup] [--no-defrag] [--no-tso-repair]
  SOURCE  file:PATH | zip:ARCHIVE::MEMBER | bsdtar:ARCHIVE::MEMBER (rar archives, read with libarchive bsdtar: PATH or $NIDS_BSDTAR)
  OUT     path or FIFO (the extraction stage passes a FIFO read by NFStream)
--no-dedup copies every frame and --no-defrag skips IPv4 reassembly (control runs); --no-tso-repair skips the offload length repair.
The census JSON records frames in/out, drops by kind, unpaired SLL frames, fragment and repair counts, the input sha256 (of the bytes
as read from the source) and the first 200 dropped pairs (timestamps and key)."""
import sys, os, json, hashlib, zipfile, subprocess, shutil
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from recap_nids.capture import read_packets, dedup, defrag, PcapWriter

BSDTAR = os.environ.get("NIDS_BSDTAR") or shutil.which("bsdtar")

class Hashing:
    """File-like wrapper that hashes and counts every byte read, so the capture is verified in the same pass that parses it."""

    def __init__(self, f):
        self.f, self.h, self.n = f, hashlib.sha256(), 0

    def read(self, k=-1):
        b = self.f.read(k); self.h.update(b); self.n += len(b); return b


def open_source(spec):
    """(stream, owner) for a source spec; the owner is the zip file or the bsdtar process (None for a plain file)."""
    kind, _, rest = spec.partition(":")
    if kind == "file":
        return open(rest, "rb"), None
    arch, _, member = rest.partition("::")
    if kind == "zip":
        z = zipfile.ZipFile(arch)
        return z.open(member), z
    if kind == "bsdtar":
        if not BSDTAR:
            raise SystemExit("bsdtar (libarchive) not found: install it (environment.yml) or set NIDS_BSDTAR")
        p = subprocess.Popen([BSDTAR, "-xOf", arch, member], stdout=subprocess.PIPE, bufsize=1 << 24)
        return p.stdout, p
    raise SystemExit("unknown source kind " + kind)


def main():
    src, out, cen = sys.argv[1:4]
    nodedup = "--no-dedup" in sys.argv; nodefrag = "--no-defrag" in sys.argv
    census = {"source": src, "dedup": not nodedup, "defrag": not nodefrag, "tso_repair": "--no-tso-repair" not in sys.argv}
    rstat = {}
    # OUT is opened before the source: when OUT is the extraction FIFO, its reader (NFStream) blocks until a writer opens it, so a
    # source that fails to open (missing bsdtar, bad archive, missing member) must still open and close the FIFO, or the reader
    # would wait forever. Closing it on the error gives the reader an end of file, and the error reaches stages/extract.py.
    with open(out, "wb", buffering=1 << 22) as o:
        f, owner = open_source(src)
        hf = Hashing(f)
        # Generator chain: read -> remove capture duplicates -> reassemble fragments / repair offload lengths.
        pk = read_packets(hf, rstat)
        it = (x for x in pk) if nodedup else dedup(pk, census)
        if not nodefrag:
            it = defrag(it, census, tso_repair="--no-tso-repair" not in sys.argv)
        try:                     # FIFO: enlarge the pipe buffer (64 KiB default) so writer and NFStream do not alternate on every 64 KiB
            import fcntl, stat
            if stat.S_ISFIFO(os.fstat(o.fileno()).st_mode):
                cap = int(open("/proc/sys/fs/pipe-max-size").read())
                fcntl.fcntl(o.fileno(), getattr(fcntl, "F_SETPIPE_SZ", 1031), cap)
                census["pipe_buffer_bytes"] = fcntl.fcntl(o.fileno(), getattr(fcntl, "F_GETPIPE_SZ", 1032))
        except OSError as e:
            census["pipe_buffer_error"] = str(e)
        w = None; n = 0
        for lt, ts, d, ol in it:
            if w is None:
                w = PcapWriter(o, lt)          # the header needs the link type of the first frame
            w.write(ts, d, ol); n += 1
        if w is None:
            raise SystemExit("no packets in " + src)
    while hf.read(1 << 24):      # drain trailing bytes so the hash covers the whole source
        pass
    if isinstance(owner, subprocess.Popen) and owner.wait() != 0:
        raise SystemExit("bsdtar failed rc=%s" % owner.returncode)
    census.update({"truncated_tail_bytes": rstat.get("truncated_tail"), "frames_written": n, "source_bytes": hf.n, "source_sha256": hf.h.hexdigest()})
    if nodedup:
        census["frames_in"] = census["frames_out"] = n
    census["frames_after_defrag"] = n
    with open(cen, "w") as c:
        json.dump(census, c, indent=1)


if __name__ == "__main__":
    main()
