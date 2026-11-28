"""Assemble one dataset from the rebuilt flows and the labels pack, verifying every flow.
usage: assemble.py DATASET --labels LABELS_DIR [--partial]
  LABELS_DIR   the unzipped labels pack (contains <DATASET>/identity, <DATASET>/labels, <DATASET>/splits)
  --partial    accept a run over a subset of the capture units (checks and output restricted to the units extracted)
Output WORK/release/<DATASET>/{identity,labels,splits,common_flow,common_flow_ext,context,l3_length}/*.parquet and MANIFEST.json.
Gates (any failure stops):
  G1 the rebuilt identity (canonical_flow_id, unit_id, nfstream_id, src/dst ip+port, protocol, start/end us, duration, expiration id) equals the
     pack identity row for row, for every unit extracted (a full run: every unit of the dataset)
  G2 every block holds exactly the identity id set; context: exactly the flows of the complete chronologies (context.py)"""
import sys, os, json, glob
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from recap_nids.common import Stage, connect, work_root, catalog, require

IDCOLS = ["canonical_flow_id", "dataset", "unit_id", "nfstream_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
          "start_time_us", "end_time_us", "bidirectional_duration_ms", "expiration_id"]


def main():
    ds = sys.argv[1]
    lab = os.path.abspath(sys.argv[sys.argv.index("--labels") + 1])
    partial = "--partial" in sys.argv
    if "'" in lab:
        raise SystemExit(f"the labels path must not contain a single quote (used in SQL path literals): {lab}")
    for blk in ("identity", "labels", "splits"):
        if not glob.glob(f"{lab}/{ds}/{blk}/*.parquet"):
            raise SystemExit(f"labels pack incomplete or wrong path: no {lab}/{ds}/{blk}/*.parquet (pass the unzipped recap_nids_labels directory)")
    W = work_root()
    units = sorted(glob.glob(f"{W}/units/{ds}/*/flows.parquet"))
    require(units, f"no extraction units under {W}/units/{ds}")
    cat = catalog(ds)
    have = {os.path.basename(os.path.dirname(p)) for p in units}
    missing = [r["unit_id"] for r in cat if f"{r['unit_index']:04d}" not in have]
    if missing and not partial:
        raise SystemExit(f"{ds}: {len(missing)} of {len(cat)} units not extracted (use --partial for a subset run)")
    present = [r["unit_id"] for r in cat if f"{r['unit_index']:04d}" in have]
    st = Stage(f"release/{ds}", ["recap_nids/common.py", "stages/assemble.py"], {"dataset": ds, "labels_pack": lab, "partial": partial,
                                                                                  "units_extracted": len(present), "units_in_catalog": len(cat)})
    con = connect(st.work)
    con.execute("CREATE TABLE pu(unit_id VARCHAR)"); con.executemany("INSERT INTO pu VALUES (?)", [(u,) for u in present])
    d = st.work
    # Identity block of the rebuilt flows (NFStream millisecond times stored as microseconds, as in the pack).
    (d / "identity").mkdir()
    con.execute(f"""COPY (SELECT canonical_flow_id, dataset, unit_id, id AS nfstream_id, src_ip, src_port, dst_ip, dst_port, protocol,
                     bidirectional_first_seen_ms * 1000 AS start_time_us, bidirectional_last_seen_ms * 1000 AS end_time_us, bidirectional_duration_ms, expiration_id
                     FROM read_parquet({units!r}, union_by_name=true)) TO '{d}/identity' (FORMAT parquet, PER_THREAD_OUTPUT, COMPRESSION zstd)""")
    I = f"read_parquet('{d}/identity/*.parquet')"
    P = f"(SELECT p.* FROM read_parquet('{lab}/{ds}/identity/*.parquet') p JOIN pu USING (unit_id))"
    n, nd = con.execute(f"SELECT count(*), count(DISTINCT canonical_flow_id) FROM {I}").fetchone()
    require(n == nd, ds, "rebuilt identity ids not unique", n, nd)
    # G1: multiset difference in both directions over every identity column must be empty.
    cols = ", ".join(IDCOLS)
    only_new = con.execute(f"SELECT count(*) FROM (SELECT {cols} FROM {I} EXCEPT ALL SELECT {cols} FROM {P})").fetchone()[0]
    only_pack = con.execute(f"SELECT count(*) FROM (SELECT {cols} FROM {P} EXCEPT ALL SELECT {cols} FROM {I})").fetchone()[0]
    npack = con.execute(f"SELECT count(*) FROM {P}").fetchone()[0]
    g1 = {"rebuilt_rows": n, "pack_rows_for_units": npack, "rebuilt_not_in_pack": only_new, "pack_not_rebuilt": only_pack}
    if only_new or only_pack or n != npack:
        raise SystemExit(f"G1 FAIL {ds}: rebuilt flows differ from the released identity {g1}")
    print(json.dumps({"G1": g1}), flush=True)
    # The other blocks: labels and splits from the pack, features from this run; each restricted to the rebuilt identity.
    src = {"labels": f"{lab}/{ds}/labels/*.parquet", "splits": f"{lab}/{ds}/splits/*.parquet",
           "common_flow": f"{W}/features/common_flow/{ds}/data/*.parquet", "common_flow_ext": f"{W}/features/common_flow_ext/{ds}/data/*.parquet",
           "context": f"{W}/context/{ds}/parts/*/*.parquet", "l3_length": f"{W}/l3/{ds}/data/*.parquet"}
    man = {"dataset": ds, "partial": partial, "units_extracted": len(present), "units_in_catalog": len(cat), "G1": g1, "blocks": {}}
    for blk, pat in src.items():
        (d / blk).mkdir()
        if blk == "context" and not glob.glob(pat):
            # A partial run may have no complete chronology; a complete run must have context rows.
            ctx = json.loads(open(f"{W}/context/{ds}/RECEIPT.json").read())
            if not partial or not ctx.get("skipped_incomplete_chronologies"):
                raise SystemExit(f"{ds}: no context rows although the run is complete")
            man["blocks"][blk] = {"rows": 0, "skipped_incomplete_chronologies": ctx["skipped_incomplete_chronologies"]}
            continue
        if not glob.glob(pat):
            raise SystemExit(f"{ds}: block {blk} missing ({pat})")
        con.execute(f"""COPY (SELECT b.* FROM read_parquet('{pat}', union_by_name=true) b SEMI JOIN {I} i USING (canonical_flow_id))
                        TO '{d}/{blk}' (FORMAT parquet, PER_THREAD_OUTPUT, COMPRESSION zstd)""")
        B = f"read_parquet('{d}/{blk}/*.parquet', union_by_name=true)"
        r, rd = con.execute(f"SELECT count(*), count(DISTINCT canonical_flow_id) FROM {B}").fetchone()
        miss = con.execute(f"SELECT count(*) FROM (SELECT canonical_flow_id FROM {I}) ANTI JOIN (SELECT canonical_flow_id FROM {B}) USING (canonical_flow_id)").fetchone()[0]
        gate = {"rows": r, "distinct": rd, "identity_ids_missing": miss}
        # G2: one row per identity flow (context: flows of incomplete chronologies may be missing in a partial run).
        if blk == "context":
            ctx = json.loads(open(f"{W}/context/{ds}/RECEIPT.json").read())
            gate["skipped_incomplete_chronologies"] = ctx.get("skipped_incomplete_chronologies", {})
            # Only the flows of skipped chronologies may lack a context row: every flow of a computed chronology must have one.
            done = set(ctx.get("chronologies", {}))
            con.execute("CREATE OR REPLACE TABLE cu(unit_id VARCHAR)")
            con.executemany("INSERT INTO cu VALUES (?)", [(c["unit_id"],) for c in cat if c["chron"] in done])
            gate["identity_ids_missing_in_computed_chronologies"] = con.execute(
                f"SELECT count(*) FROM (SELECT canonical_flow_id FROM {I} JOIN cu USING (unit_id)) "
                f"ANTI JOIN (SELECT canonical_flow_id FROM {B}) USING (canonical_flow_id)").fetchone()[0]
            ok = r == rd and gate["identity_ids_missing_in_computed_chronologies"] == 0 and (miss == 0 or gate["skipped_incomplete_chronologies"])
        else:
            ok = r == rd == n and miss == 0
        if not ok:
            raise SystemExit(f"G2 FAIL {ds} {blk}: {gate}")
        man["blocks"][blk] = gate
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    st.finish(extra={"row_counts": {"flows": n}, "gates": {"G1": g1, "G2": man["blocks"]}})
    print(json.dumps({ds: {"flows": n, "partial": partial}}))


if __name__ == "__main__":
    main()
