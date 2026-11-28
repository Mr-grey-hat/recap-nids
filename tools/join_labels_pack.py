"""Join, verify and extract the downloaded labels pack (standard library only, any OS).
usage: join_labels_pack.py DOWNLOAD_DIR [--extract LABELS_DIR] [--remove-pieces]
  DOWNLOAD_DIR   the folder with the files downloaded from Harvard Dataverse (recap_nids_labels_*.zip and the pieces *.zip.001, *.zip.002, ...)
  --extract      extract every archive into LABELS_DIR, which then holds recap_nids_labels/ (the --labels folder of run.py)
  --remove-pieces  delete the pieces of an archive once its joined archive matches its checksum
Joins the pieces of each split archive in order into recap_nids_labels_<DATASET>.zip (byte for byte, like cat), then checks the
sha256 of every archive in DOWNLOAD_DIR against docs/LABELS_PACK_SHA256SUMS. An archive already joined with the right sha256 is not
joined again. Exit 1 on a missing piece, a missing archive or a checksum mismatch."""
import argparse, hashlib, re, sys, zipfile
from pathlib import Path

SUMS = Path(__file__).resolve().parents[1] / "docs" / "LABELS_PACK_SHA256SUMS"
BUF = 16 << 20


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(BUF):
            h.update(b)
    return h.hexdigest()


def pieces_of(d):
    """{archive name: [piece paths in order]} for every split archive in d; exit if a piece number is missing."""
    groups = {}
    for p in d.iterdir():
        m = re.fullmatch(r"(recap_nids_labels_.+\.zip)\.(\d{3})", p.name)
        if m:
            groups.setdefault(m.group(1), {})[int(m.group(2))] = p
    out = {}
    for name, parts in groups.items():
        missing = [f"{name}.{i:03d}" for i in range(1, max(parts) + 1) if i not in parts]
        if missing:
            sys.exit(f"missing pieces of {name}: {', '.join(missing)}")
        out[name] = [parts[i] for i in sorted(parts)]
    return out


def join(target, parts):
    tmp = target.with_name(target.name + ".part")
    with open(tmp, "wb") as out:
        for p in parts:
            with open(p, "rb") as f:
                while b := f.read(BUF):
                    out.write(b)
    tmp.replace(target)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("download_dir", type=Path)
    ap.add_argument("--extract", type=Path, metavar="LABELS_DIR")
    ap.add_argument("--remove-pieces", action="store_true")
    a = ap.parse_args(argv)
    d = a.download_dir
    want = dict(reversed(line.split()) for line in SUMS.read_text().splitlines() if line.strip())
    split = pieces_of(d)
    bad = []
    for name in sorted(want):
        target = d / name
        if name in split:
            if target.exists() and sha256(target) == want[name]:
                print(f"{name}: already joined")
            else:
                print(f"{name}: joining {len(split[name])} pieces", flush=True)
                join(target, split[name])
        if not target.exists():
            bad.append(f"{name}: not downloaded")
            continue
        ok = sha256(target) == want[name]
        print(f"{name}: sha256 {'OK' if ok else 'MISMATCH'}", flush=True)
        if not ok:
            bad.append(f"{name}: sha256 mismatch")
        elif a.remove_pieces:
            for p in split.get(name, []):
                p.unlink()
    if bad:
        sys.exit("FAIL " + "; ".join(bad))
    if a.extract:
        a.extract.mkdir(parents=True, exist_ok=True)
        for name in sorted(want):
            print(f"extracting {name}", flush=True)
            with zipfile.ZipFile(d / name) as z:
                z.extractall(a.extract)
        print(f"labels pack ready: {a.extract / 'recap_nids_labels'}  (pass it to run.py --labels)")
    print(f"all {len(want)} archives match docs/LABELS_PACK_SHA256SUMS")


if __name__ == "__main__":
    main()
