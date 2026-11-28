"""Compare a rebuilt dataset with a reference rebuild of the same dataset, block by block, value by value.
usage: compare_rebuild.py REBUILT_DIR REFERENCE_DIR OUT_JSON
  REBUILT_DIR, REFERENCE_DIR   two WORK/release/<DATASET> directories (for example a partial run and an earlier complete run)
For each block, the rebuilt rows must equal the reference rows with the same canonical_flow_id exactly (EXCEPT ALL in both directions
over every column), and both must have the same columns. Blocks a partial run could not build (context without a complete
chronology) are reported, not compared. Exit 1 on any difference."""
import sys, os, json, glob
import duckdb

BLOCKS = ["identity", "labels", "splits", "common_flow", "common_flow_ext", "context", "l3_length"]


def main():
    new, ref, out = sys.argv[1:4]
    con = duckdb.connect()
    con.execute(f"PRAGMA threads={os.environ.get('NIDS_THREADS', '4')}")
    if os.environ.get("NIDS_MEM_GB"):
        con.execute(f"SET memory_limit='{int(float(os.environ['NIDS_MEM_GB']) * 0.8)}GB'")
    res = {"rebuilt": new, "reference": ref, "blocks": {}}; ok = True
    for blk in BLOCKS:
        if not glob.glob(f"{new}/{blk}/*.parquet"):
            m = json.load(open(f"{new}/MANIFEST.json"))
            if not (m["partial"] and m["blocks"].get(blk, {}).get("rows") == 0):
                raise SystemExit(f"{blk}: block empty in a complete run")
            res["blocks"][blk] = {"rows_rebuilt": 0, "identical": None, "note": "not rebuilt: partial run, no complete chronology"}
            print(json.dumps({blk: res["blocks"][blk]}), flush=True)
            continue
        A = f"read_parquet('{new}/{blk}/*.parquet', union_by_name=true)"
        R = f"read_parquet('{ref}/{blk}/*.parquet', union_by_name=true)"
        ca = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM {A}").fetchall()]
        cr = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM {R}").fetchall()]
        cols_ok = set(ca) == set(cr)
        shared = [c for c in cr if c in ca]
        sel = ", ".join(f'"{c}"' for c in shared)
        # The reference is restricted to the flows that were rebuilt (a partial run covers a subset of the units).
        con.execute(f"CREATE OR REPLACE TEMP TABLE a AS SELECT {sel} FROM {A}")
        con.execute(f"CREATE OR REPLACE TEMP TABLE r AS SELECT {sel} FROM {R} x SEMI JOIN a USING (canonical_flow_id)")
        na, nr = con.execute("SELECT (SELECT count(*) FROM a), (SELECT count(*) FROM r)").fetchone()
        only_a = con.execute("SELECT count(*) FROM (SELECT * FROM a EXCEPT ALL SELECT * FROM r)").fetchone()[0]
        only_r = con.execute("SELECT count(*) FROM (SELECT * FROM r EXCEPT ALL SELECT * FROM a)").fetchone()[0]
        g = {"rows_rebuilt": na, "rows_reference_same_ids": nr, "rebuilt_not_in_reference": only_a, "reference_not_rebuilt": only_r,
             "columns_compared": len(shared), "columns_ok": cols_ok}
        if only_a or only_r:
            # Name the columns that differ, to make a failure easy to trace.
            diffcols = []
            for c in [c for c in shared if c != "canonical_flow_id"]:
                k = con.execute(f'SELECT count(*) FROM a JOIN r USING (canonical_flow_id) WHERE a."{c}" IS DISTINCT FROM r."{c}"').fetchone()[0]
                if k:
                    diffcols.append([c, k])
            g["differing_columns"] = diffcols[:20]
        g["identical"] = na == nr and only_a == 0 and only_r == 0 and cols_ok
        ok &= g["identical"]
        res["blocks"][blk] = g
        print(json.dumps({blk: g}), flush=True)
    res["identical"] = ok
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w") as f:
        json.dump(res, f, indent=1)
    print(json.dumps({"identical": ok}))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
