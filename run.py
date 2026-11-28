"""Rebuild one dataset (or all five) end to end and attach the labels pack.
usage: python run.py --work WORK --download DIR --labels LABELS_DIR [--dataset NAME|all] [--units I,J,...] [--workers N] [--threads N] [--mem-gb G]
  --work      directory for every product (requires about two to three times the size of the captures being rebuilt)
  --download  directory holding the publisher downloads (any folder layout; files are matched by name, see tools/resolve_sources.py)
  --labels    the unzipped labels pack (the recap_nids_labels directory of the recap_nids_labels_*.zip files)
  --units     a subset of unit_index values (a partial run: context only for complete chronologies, assemble --partial)
  --workers   capture units extracted in parallel (each uses about 2 cores); default: half of --threads
  --threads   total cores to use (DuckDB threads, worker default); default: all cores
  --mem-gb    memory budget for DuckDB steps
Steps per dataset (each skipped when its output already exists, so a stopped run resumes):
  1 CSE-CIC-IDS2018 only: tools/build_recovered.py   2 tools/resolve_sources.py   3 stages/extract.py per unit (flow pass and IP-layer pass)
  4 stages/features.py   5 stages/context.py   6 stages/l3.py   7 stages/assemble.py (verifies every flow against the labels pack)
Result: WORK/release/<DATASET>/ with the identity, labels, splits and feature blocks."""
import argparse, glob, json, os, sys, subprocess, concurrent.futures as cf, time
REPO = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, REPO)
from recap_nids.common import DATASETS


def sh(args, env):
    """Run one step (a script of this repository) and stop the whole run if it fails."""
    print("+", " ".join(args), flush=True)
    r = subprocess.run([sys.executable] + args, cwd=REPO, env=env)
    if r.returncode:
        sys.exit(f"step failed (rc={r.returncode}): {' '.join(args)}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True); ap.add_argument("--download", required=True); ap.add_argument("--labels", required=True)
    ap.add_argument("--dataset", default="all"); ap.add_argument("--units", default="")
    ap.add_argument("--threads", type=int, default=os.cpu_count() or 4); ap.add_argument("--workers", type=int, default=0)
    ap.add_argument("--mem-gb", type=float, default=0)
    a = ap.parse_args()
    # Every step reads its settings from the environment; OMP_NUM_THREADS=1 keeps each extraction worker on its own cores.
    env = dict(os.environ, NIDS_WORK=os.path.abspath(a.work), NIDS_THREADS=str(a.threads), OMP_NUM_THREADS="1", POLARS_MAX_THREADS=str(a.threads))
    if a.mem_gb:
        env["NIDS_MEM_GB"] = str(a.mem_gb)
    os.environ.update(env)
    from recap_nids.common import catalog
    workers = a.workers or max(1, a.threads // 2)
    # Argument checks before any work starts.
    if a.dataset != "all" and a.dataset not in DATASETS:
        sys.exit(f"unknown dataset {a.dataset!r}; one of {', '.join(DATASETS)} or all")
    if a.units and a.dataset == "all":
        sys.exit("--units needs a single --dataset (unit indices are per dataset)")
    for p, what in ((a.download, "--download"), (a.labels, "--labels")):
        if not os.path.isdir(p):
            sys.exit(f"{what} {p} is not a directory")
    dss = DATASETS if a.dataset == "all" else [a.dataset]
    W = os.path.abspath(a.work)
    for ds in dss:
        t0 = time.time()
        units = catalog(ds)
        if a.units:
            try:
                keep = {int(x) for x in a.units.split(",")}
            except ValueError:
                sys.exit(f"--units must be comma-separated unit_index numbers, got {a.units!r}")
            unknown = keep - {u["unit_index"] for u in units}
            if unknown:
                sys.exit(f"{ds}: unit_index not in catalog/CATALOG.csv: {sorted(unknown)[:10]}")
            units = [u for u in units if u["unit_index"] in keep]
        sel = ["--units", ",".join(str(u["unit_index"]) for u in units)] if a.units else []
        # Steps 1-2: rebuild the recovered CSE-CIC-IDS2018 captures, then locate every capture in the download folder.
        if ds == "CSE_CIC_IDS2018" and any(u["kind"] == "recovered" for u in units):
            sh(["tools/build_recovered.py", a.download] + sel, env)
        sh(["tools/resolve_sources.py", ds, a.download] + sel, env)
        # Step 3: two extraction passes per unit (link-layer flow features, then IP-layer lengths), units in parallel.
        for l3 in (False, True):
            todo = [u for u in units if not os.path.exists(f"{W}/{'units_l3' if l3 else 'units'}/{ds}/{u['unit_index']:04d}/RECEIPT.json")]
            print(f"{ds} {'L3' if l3 else 'flow'} pass: {len(todo)} of {len(units)} units to extract, {workers} workers", flush=True)

            def one(u):
                r = subprocess.run([sys.executable, "stages/extract.py", ds, u["unit_id"]] + (["--l3"] if l3 else []), cwd=REPO, env=env,
                                   capture_output=True, text=True)
                return u, r
            fails = []
            with cf.ThreadPoolExecutor(workers) as ex:
                # Largest captures first, so a long unit does not start last and hold up the pass.
                for i, fut in enumerate(cf.as_completed([ex.submit(one, u) for u in sorted(todo, key=lambda u: -u["expected_bytes"])]), 1):
                    u, r = fut.result()
                    print(f"  [{i}/{len(todo)}] unit {u['unit_index']:04d} {'OK' if r.returncode == 0 else 'FAIL'}", flush=True)
                    if r.returncode:
                        fails.append((u["unit_index"], r.stderr[-1500:]))
                    else:
                        for line in r.stderr.splitlines():
                            if line.startswith("WARNING"):
                                print("    " + line, flush=True)
            if fails:
                for i, e in fails[:5]:
                    print(f"unit {i:04d}:\n{e}", file=sys.stderr)
                sys.exit(f"{ds}: {len(fails)} units failed")
        # A dataset-level block built by an earlier run over a different set of units is stale: stop instead of reusing it.
        n_units = len(glob.glob(f"{W}/units/{ds}/*/flows.parquet"))
        for out in (f"features/common_flow/{ds}", f"features/common_flow_ext/{ds}", f"l3/{ds}"):
            receipt = f"{W}/{out}/RECEIPT.json"
            if os.path.exists(receipt):
                built = json.load(open(receipt)).get("inputs", {}).get("units")
                if built is not None and built != n_units:
                    sys.exit(f"{ds}: {out} was built from {built} extraction units, but {n_units} are extracted now (an earlier partial "
                             f"run). Remove {W}/features/common_flow/{ds}, {W}/features/common_flow_ext/{ds}, {W}/context/{ds}, "
                             f"{W}/l3/{ds} and {W}/release/{ds}, then rerun.")
        # Steps 4-6: dataset-level feature blocks.
        for step, out in (("stages/features.py", f"features/common_flow_ext/{ds}"), ("stages/context.py", f"context/{ds}"), ("stages/l3.py", f"l3/{ds}")):
            if not os.path.exists(f"{W}/{out}/RECEIPT.json"):
                sh([step, ds], env)
        # Step 7: verify against the labels pack and assemble.
        if not os.path.exists(f"{W}/release/{ds}/RECEIPT.json"):
            sh(["stages/assemble.py", ds, "--labels", os.path.abspath(a.labels)] + (["--partial"] if a.units else []), env)
        print(f"{ds}: done in {time.time() - t0:.0f} s -> {W}/release/{ds}", flush=True)


if __name__ == "__main__":
    main()
