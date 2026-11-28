"""IP-layer length block (contracts/l3_length.yaml) of the flows of one dataset.
usage: l3.py DATASET      -> WORK/l3/DATASET
The IP-layer pass (extract.py --l3: same source, same de-duplication, same TCP split, NFStream IP-layer packet sizes) reads the same
packets in the same order, so NFStream flow ids are expected to coincide unit by unit. Join per unit on id; every joined pair must agree on
directed 5-tuple, first/last ms and bidirectional packets. A unit where any pair disagrees, or flow counts differ, is not attached:
its flows get l3_availability = UNAVAILABLE_ID_MISMATCH (reported per unit). IPv6 convention: the IP size excludes the 40-byte fixed header.
Output data/*.parquet: canonical_flow_id, l3_availability, the 15 *_l3 columns; UNITS.csv; SUMMARY.json."""
import sys, os, json, glob
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from recap_nids.common import Stage, connect, no_nl_join, work_root, require

# Output column -> NFStream column of the IP-layer pass (bytes, and min/max/mean/std packet size per direction).
SC = ("bidirectional", "src2dst", "dst2src")
MAP = {}
for s in SC:
    MAP[f"{s}_bytes_l3"] = f"{s}_bytes"
    for k, nk in (("min", "min_ps"), ("max", "max_ps"), ("mean", "mean_ps"), ("std", "stddev_ps")):
        MAP[f"{s}_packet_len_{k}_l3"] = f"{s}_{nk}"


def main():
    ds = sys.argv[1]
    W = work_root()
    a = sorted(glob.glob(f"{W}/units/{ds}/*/flows.parquet")); b = sorted(glob.glob(f"{W}/units_l3/{ds}/*/flows.parquet"))
    require(a and b, f"need both passes: {W}/units/{ds} and {W}/units_l3/{ds}")
    st = Stage(f"l3/{ds}", ["recap_nids/common.py", "stages/l3.py"], {"dataset": ds, "join": "per unit on NFStream id, identity asserted"})
    st.receipt["inputs"] = {"units": len(a), "units_l3": len(b)}
    con = connect(st.work)
    con.execute(f"CREATE VIEW A AS SELECT * FROM read_parquet({a!r}, union_by_name=true)")
    con.execute(f"CREATE VIEW B AS SELECT * FROM read_parquet({b!r}, union_by_name=true)")
    # Per unit: flow counts of both passes, the number of id-joined pairs, and the number of those pairs that disagree on the flow identity.
    # A unit is attached only if every flow found its partner (joined = na = nb) and no pair disagrees.
    ident = ["src_ip", "src_port", "dst_ip", "dst_port", "protocol", "bidirectional_first_seen_ms", "bidirectional_last_seen_ms", "bidirectional_packets"]
    neq = " OR ".join(f"a.{c} IS DISTINCT FROM b.{c}" for c in ident)
    no_nl_join(con, f"""CREATE TABLE u AS SELECT coalesce(x.unit_id, y.unit_id) unit_id, x.n na, y.n nb, coalesce(z.bad, 0) bad,
        coalesce(z.joined, 0) joined FROM
        (SELECT unit_id, count(*) n FROM A GROUP BY 1) x FULL JOIN (SELECT unit_id, count(*) n FROM B GROUP BY 1) y USING (unit_id)
        LEFT JOIN (SELECT a.unit_id, count(*) joined, count(*) FILTER (WHERE {neq}) bad FROM A a JOIN B b ON a.unit_id = b.unit_id AND a.id = b.id
                   GROUP BY 1) z USING (unit_id)""")
    con.execute("CREATE TABLE ok AS SELECT unit_id FROM u WHERE na = nb AND joined = na AND bad = 0")
    cols = ", ".join(f"CASE WHEN ok.unit_id IS NOT NULL THEN b.{v} END AS {k}" for k, v in MAP.items())
    (st.work / "data").mkdir()
    # pure equi-joins (unit_id, id): an extra non-equality term in the ON clause makes DuckDB fall back to a nested-loop join (quadratic per unit)
    no_nl_join(con, f"""COPY (SELECT a.canonical_flow_id, CASE WHEN ok.unit_id IS NOT NULL THEN 'AVAILABLE' ELSE 'UNAVAILABLE_ID_MISMATCH' END AS l3_availability, {cols}
                     FROM A a LEFT JOIN ok ON ok.unit_id = a.unit_id LEFT JOIN B b ON b.unit_id = a.unit_id AND b.id = a.id)
                    TO '{st.work}/data' (FORMAT parquet, PER_THREAD_OUTPUT, COMPRESSION zstd)""")
    con.execute(f"COPY u TO '{st.work}/UNITS.csv' (HEADER)")
    D = f"read_parquet('{st.work}/data/*.parquet')"
    n, nd, na = con.execute(f"SELECT count(*), count(DISTINCT canonical_flow_id), (SELECT count(*) FROM A) FROM {D}").fetchone()
    require(n == nd == na, "l3 rows / distinct ids / flows differ:", n, nd, na)
    summ = {"rows": n, "availability": dict(con.execute(f"SELECT l3_availability, count(*) FROM {D} GROUP BY 1").fetchall()),
            "units": con.execute("SELECT count(*) FROM u").fetchone()[0], "units_mismatch": con.execute("SELECT count(*) FROM u WHERE NOT (na = nb AND joined = na AND bad = 0) OR na IS NULL OR nb IS NULL").fetchone()[0]}
    (st.work / "SUMMARY.json").write_text(json.dumps(summ, indent=1))
    st.finish(extra={"gates": "ID_ALIGNED per unit, identity of every pair asserted", "row_counts": summ})
    print(json.dumps(summ))


if __name__ == "__main__":
    main()
