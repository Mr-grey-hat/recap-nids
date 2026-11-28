"""Locate the capture files of one dataset in the download directory and write WORK/sources/<DATASET>.json (unit_id -> source spec).
usage: resolve_sources.py DATASET DOWNLOAD_DIR [--check-size] [--units I,J,...]
Each catalogue unit names a publisher-relative path (catalog/CATALOG.csv column path, e.g.
'Original Network Traffic and Log data/Friday-02-03-2018/pcap.zip'). Files are matched on the longest common path suffix, so the local
folder layout may differ from the publisher's. Ambiguous or missing files are reported and the tool exits 1.
Units of kind 'recovered' (338 CSE-CIC-IDS2018 captures whose archive members are truncated or damaged) point to
WORK/recovered/<DATASET>/<day>__<member>.pcap, built beforehand by tools/build_recovered.py.
The sha256 of every capture is verified when it is read (stages/extract.py), so a wrong match cannot go unnoticed.
--check-size  also require a direct file's size to equal the catalogue's expected_bytes (an early check before extraction).
--units       resolve only these unit_index values (a partial run)."""
import sys, os, json
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from recap_nids.common import catalog, work_root
from recap_nids.locate import Index


def main():
    ds, root = sys.argv[1], Path(sys.argv[2]).resolve()
    rows = catalog(ds)
    if "--units" in sys.argv:
        keep = {int(x) for x in sys.argv[sys.argv.index("--units") + 1].split(",")}
        rows = [r for r in rows if r["unit_index"] in keep]
    W = work_root()
    find = Index(root).find
    out, problems = {}, {}
    for r in rows:
        if r["kind"] == "recovered":
            p = W / "recovered" / ds / f"{Path(r['path']).stem}.pcap"        # named like its recipe (tools/build_recovered.py)
            if not p.exists():
                problems[r["unit_id"]] = f"recovered capture missing: run tools/build_recovered.py {root}"
                continue
            out[r["unit_id"]] = f"file:{p}"
            continue
        hits = find(r["path"])
        if len(hits) != 1:
            problems[r["unit_id"]] = f"{'no file' if not hits else f'{len(hits)} candidates'} for {r['path']}"
            continue
        # Source spec read by stages/dedup.py: a plain file, a zip member, or a rar member read with bsdtar.
        if r["kind"] == "file":
            if "--check-size" in sys.argv and hits[0].stat().st_size != r["expected_bytes"]:
                problems[r["unit_id"]] = f"size {hits[0].stat().st_size} != {r['expected_bytes']} for {hits[0]}"
                continue
            out[r["unit_id"]] = f"file:{hits[0]}"
        else:
            out[r["unit_id"]] = f"{'bsdtar' if r['kind'] == 'rar' else 'zip'}:{hits[0]}::{r['member']}"
    (W / "sources").mkdir(parents=True, exist_ok=True)
    (W / "sources" / f"{ds}.json").write_text(json.dumps(out, indent=1, sort_keys=True))
    print(json.dumps({"dataset": ds, "units": len(rows), "resolved": len(out), "problems": len(problems)}))
    if problems:
        for u, m in sorted(problems.items())[:20]:
            print(f"  {u}: {m}")
        sys.exit(1)


if __name__ == "__main__":
    main()
