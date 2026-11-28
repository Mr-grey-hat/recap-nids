"""Rebuild the recovered CSE-CIC-IDS2018 captures (archive members that are truncated or damaged) from the publisher's archives.
usage: build_recovered.py DOWNLOAD_DIR [--units I,J,...]
For every catalogue unit of kind 'recovered', applies its recipe (recipes/CSE_CIC_IDS2018/<day>__<member>.json, recap_nids/recipe.py)
to the publisher archive found under DOWNLOAD_DIR and writes WORK/recovered/CSE_CIC_IDS2018/<day>__<member>.pcap (named like its recipe).
Each file is verified against the recipe's sha256. On a mismatch, the faulty file is kept as <day>__<member>.pcap.bad, the downloaded
archives are left unchanged, and the tool exits with status 1. Existing verified files are skipped. The 20-02-2018 day requires
bsdtar (libarchive), because the publisher distributes it as pcap.rar."""
import sys, os, json
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from recap_nids.common import catalog, work_root, sha256_file, REPO
from recap_nids.locate import Index
from recap_nids.recipe import build

DS = "CSE_CIC_IDS2018"


def main():
    root = sys.argv[1]
    keep = {int(x) for x in sys.argv[sys.argv.index("--units") + 1].split(",")} if "--units" in sys.argv else None
    rows = [r for r in catalog(DS) if r["kind"] == "recovered" and (keep is None or r["unit_index"] in keep)]
    od = work_root() / "recovered" / DS
    od.mkdir(parents=True, exist_ok=True)
    idx = Index(root)
    ok = skipped = 0; bad = {}
    for r in rows:
        rec = json.loads((REPO / r["path"]).read_text())        # the catalogue path of a recovered unit is its recipe
        name = Path(r["path"]).stem                              # <day>__<member>, the recipe's name
        out = od / f"{name}.pcap"
        if out.exists() and out.stat().st_size == rec["bytes"] and sha256_file(out) == rec["sha256"]:
            skipped += 1
            continue
        hits = idx.find(rec["archive"])
        if len(hits) != 1:
            bad[r["unit_id"]] = f"{'no' if not hits else len(hits)} archive match for {rec['archive']}"
            continue
        # Build into a hidden temporary file; only a verified file takes the final name.
        tmp = od / f".{name}.pcap.tmp"
        try:
            got = build(rec, hits[0], tmp)
        except Exception as e:
            bad[r["unit_id"]] = f"{type(e).__name__}: {e}"
            tmp.unlink(missing_ok=True)
            continue
        if got != rec["sha256"]:
            os.replace(tmp, od / f"{name}.pcap.bad")
            bad[r["unit_id"]] = f"sha256 {got} != {rec['sha256']}"
            continue
        os.replace(tmp, out); ok += 1
        print(f"[{ok + skipped + len(bad)}/{len(rows)}] {name} OK", flush=True)
    print(json.dumps({"recovered_units": len(rows), "built": ok, "already_verified": skipped, "failed": len(bad)}))
    for u, m in sorted(bad.items())[:20]:
        print(f"  {u}: {m}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
