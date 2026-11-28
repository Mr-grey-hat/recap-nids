"""Causal 60-second host and pair context (contracts/context.yaml) for the flows of one dataset (recap_nids/context_stream.run_chronology).
usage: context.py DATASET      -> WORK/context/DATASET/parts/<chronology>/part.parquet
Chronologies (catalogue column chron): CIC-IDS2017 and CSE-CIC-IDS2018 capture day (CSE: every host capture of the day in one chronology),
CIC-DDoS2019 capture day group (01-12 / 03-11), UNSW-NB15 capture date, CIC-IoT2023 each capture. Duplicate captures
(is_duplicate_capture) get context rows but are excluded from the history of the other flows.
Context depends on every flow of a chronology, so a chronology is computed only when all of its catalogue units were extracted;
chronologies with missing units are listed in RECEIPT.json (skipped_incomplete_chronologies) and get no context rows.
Inputs per flow: src/dst ip, dst port, start/end us, packets, bytes, syn+rst (TCP only), duration ms (from the common_flow block)."""
import sys, os, json, glob, re
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from recap_nids.common import Stage, connect, no_nl_join, work_root, catalog, require
from recap_nids.context_stream import run_chronology


def main():
    ds = sys.argv[1]
    W = work_root()
    cat = catalog(ds)
    units = sorted(glob.glob(f"{W}/units/{ds}/*/flows.parquet"))
    have = {os.path.basename(os.path.dirname(p)) for p in units}
    # Group the catalogue units by chronology and keep the chronologies whose units were all extracted.
    chron_units = {}
    for r in cat:
        chron_units.setdefault(r["chron"], []).append(f"{r['unit_index']:04d}")
    complete = sorted(c for c, us in chron_units.items() if all(u in have for u in us))
    skipped = {c: f"{sum(u in have for u in us)}/{len(us)} units" for c, us in chron_units.items() if c not in complete and any(u in have for u in us)}
    if not complete:                      # partial run: no context rows, recorded in the receipt
        st = Stage(f"context/{ds}", ["recap_nids/common.py", "recap_nids/context_stream.py", "stages/context.py"], {"dataset": ds, "window_us": 60_000_000})
        (st.work / "parts").mkdir()
        st.finish(extra={"row_counts": {"rows": 0, "chronologies": 0}, "chronologies": {}, "skipped_incomplete_chronologies": skipped})
        print(json.dumps({"dataset": ds, "context_rows": 0, "skipped_incomplete_chronologies": len(skipped)}))
        return
    files = [p for p in units if os.path.basename(os.path.dirname(p)) in {u for c in complete for u in chron_units[c]}]
    st = Stage(f"context/{ds}", ["recap_nids/common.py", "recap_nids/context_stream.py", "stages/context.py"], {"dataset": ds, "window_us": 60_000_000})
    cff = f"{W}/features/common_flow/{ds}/data/*.parquet"
    con = connect(st.work)
    # Per unit: its chronology and whether it is a duplicate capture (history excluded).
    con.execute("CREATE TABLE u(unit_id VARCHAR, chron VARCHAR, hx BOOLEAN)")
    con.executemany("INSERT INTO u VALUES (?, ?, ?)", [(r["unit_id"], r["chron"], r["is_duplicate_capture"]) for r in cat if r["chron"] in complete])
    # The stream inputs: flow keys and times from the extraction units, volumes and flags from the common_flow block.
    no_nl_join(con, f"""CREATE TABLE j AS SELECT x.canonical_flow_id, u.chron, x.src_ip, x.dst_ip, x.dst_port, x.bidirectional_first_seen_ms * 1000 AS start_us,
        x.bidirectional_last_seen_ms * 1000 AS end_us, f.src2dst_packets + f.dst2src_packets AS packets, f.src2dst_bytes + f.dst2src_bytes AS bytes,
        CASE WHEN f.protocol = 6 THEN f.src2dst_syn_count + f.dst2src_syn_count ELSE 0 END AS syn,
        CASE WHEN f.protocol = 6 THEN f.src2dst_rst_count + f.dst2src_rst_count ELSE 0 END AS rst, f.bidirectional_duration_ms AS dur_ms, u.hx AS hist_excluded
        FROM read_parquet({files!r}, union_by_name=true) x JOIN u ON u.unit_id = x.unit_id JOIN read_parquet('{cff}') f ON f.canonical_flow_id = x.canonical_flow_id""")
    n, nd, nflows = con.execute("SELECT count(*), count(DISTINCT canonical_flow_id), (SELECT count(*) FROM read_parquet(" + repr(files) + ", union_by_name=true)) FROM j").fetchone()
    require(n == nd == nflows, "context input rows / distinct ids / flows differ:", n, nd, nflows)
    (st.work / "input").mkdir(); (st.work / "parts").mkdir()
    res = {}
    for ch in complete:
        # Write each chronology sorted by (start, id) and stream it; the sorted input file is removed afterwards.
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", ch)
        inp = st.work / "input" / f"{safe}.parquet"
        con.execute(f"COPY (SELECT * FROM j WHERE chron = ? ORDER BY start_us, canonical_flow_id) TO '{inp}' (FORMAT parquet)", [ch])
        (st.work / "parts" / safe).mkdir()
        res[ch] = run_chronology(str(inp), str(st.work / "parts" / safe / "part.parquet"), ch)
        os.unlink(inp)
        print(json.dumps({"chron": ch, **res[ch]}), flush=True)
    (st.work / "input").rmdir()
    tot = sum(r["rows"] for r in res.values())
    require(tot == n, "context rows written differ from input rows:", tot, n)
    st.finish(extra={"gates": "one context row per flow of every complete chronology", "row_counts": {"rows": tot, "chronologies": len(res)},
                     "chronologies": res, "skipped_incomplete_chronologies": skipped})


if __name__ == "__main__":
    main()
