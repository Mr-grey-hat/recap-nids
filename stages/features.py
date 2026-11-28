"""Standardised (35) and extended (13 columns: 11 features and 2 application-name text columns) flow features of one dataset, from the NFStream columns of the extraction units
(WORK/units/<DATASET>/*/flows.parquet), as defined in contracts/common_flow.yaml and contracts/common_flow_ext.yaml:
  UNSW-NB15 (Linux cooked capture, 16-byte header): bytes -= 2 * packets(dir); packet_len min/max/mean -= 2 when packets(dir) > 0; std, IAT,
  flags unchanged (link_layer_source LINUX_SLL_CORRECTED_TO_ETHERNET); every other dataset ETHERNET_NATIVE.
  TCP flag counts (incl. cwr/ece) NULL for non-TCP flows. Gates: integral int64 features, no negative / non-finite values, no NULL outside
  the flag counts, one row per flow.
usage: features.py DATASET      -> WORK/features/common_flow/DATASET, WORK/features/common_flow_ext/DATASET"""
import sys, os, json, glob
import yaml
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from recap_nids.common import Stage, connect, work_root, REPO, require

FLAGS = ("syn", "ack", "fin", "rst", "psh", "urg", "cwr", "ece")
T = {"int64": "BIGINT", "double": "DOUBLE", "string": "VARCHAR"}


def is_flag(nm):
    """True for the TCP flag counters, e.g. src2dst_syn_count."""
    return nm.endswith("_count") and nm.split("_")[1] in FLAGS


def expr(f, sll):
    """SQL expression for one feature from its NFStream source column, with the UNSW-NB15 link-layer correction and the flag rule."""
    nm, nf = f["name"], f["nfstream_field"]
    if f["dtype"] == "string":
        return f"CAST({nf} AS VARCHAR)"
    if nm == "protocol":
        return f"CAST({nf} AS {T[f['dtype']]})"
    d = nm.split("_")[0]
    pk = "(src2dst_packets + dst2src_packets)" if d == "bidirectional" else f"{d}_packets"
    x = f"CAST({nf} AS DOUBLE)"
    # Linux cooked capture: a 16-byte header instead of Ethernet's 14 bytes, so every packet is 2 bytes longer.
    if sll and nm.endswith("_bytes"):
        x = f"({x} - 2 * {pk})"
    elif sll and nm.endswith(("_packet_len_min", "_packet_len_max", "_packet_len_mean")):
        x = f"(CASE WHEN {pk} > 0 THEN {x} - 2 ELSE {x} END)"
    if is_flag(nm):
        x = f"(CASE WHEN protocol = 6 THEN {x} END)"
    if f["dtype"] == "int64":     # integrality gate: a non-integral value fails (becomes -1, caught below) instead of being rounded
        return f"(CASE WHEN {x} IS NULL THEN NULL WHEN {x} = round({x}) THEN CAST({x} AS BIGINT) ELSE CAST(-1 AS BIGINT) END)"
    return f"CAST({x} AS DOUBLE)"


def value_counts(con, view, feats):
    """One pass over a feature view: per feature, the count of negative and non-finite values ({neg_|nonfinite_}<name>: n) and of
    NULLs (<name>: n), each only where non-zero. count_if is 0, never NULL, when a feature is NULL in every row (for example the TCP
    flag counts of a run whose flows are all non-TCP)."""
    chk = []
    for f in feats:
        nm = f["name"]
        chk.append(f"count_if({nm} IS NULL) AS null_{nm}")
        if f["dtype"] in ("int64", "double"):
            chk.append(f"count_if({nm} < 0) AS neg_{nm}")
        if f["dtype"] == "double":
            chk.append(f"count_if(isnan({nm}) OR isinf({nm})) AS nonfinite_{nm}")
    cur = con.execute(f"SELECT {', '.join(chk)} FROM {view}")
    r = dict(zip([c[0] for c in cur.description], cur.fetchone()))
    bad = {k: int(v) for k, v in r.items() if k.startswith(("neg_", "nonfinite_")) and v}
    nulls = {k[5:]: int(v) for k, v in r.items() if k.startswith("null_") and v}
    return bad, nulls


def project(ds, block, contract, n_expected):
    """Write one feature block (common_flow or common_flow_ext) of a dataset; return its row count."""
    feats = yaml.safe_load((REPO / "contracts" / contract).read_text())["features"]
    require(len(feats) == n_expected, contract, "defines", len(feats), "features, expected", n_expected)
    sll = ds == "UNSW_NB15"
    done = work_root() / "features" / block / ds / "RECEIPT.json"
    if done.exists():                     # resumed run: this block was finished earlier
        return json.loads(done.read_text())["row_counts"]["rows"]
    unit_files = sorted(glob.glob(f"{work_root()}/units/{ds}/*/flows.parquet"))
    require(unit_files, f"no extraction units under {work_root()}/units/{ds}")
    st = Stage(f"features/{block}/{ds}", ["recap_nids/common.py", "stages/features.py", f"contracts/{contract}"],
               {"dataset": ds, "contract": contract, "link_layer": "LINUX_SLL_CORRECTED_TO_ETHERNET" if sll else "ETHERNET_NATIVE"})
    st.receipt["inputs"]["units"] = len(unit_files)
    con = connect(st.work)
    con.execute(f"CREATE VIEW src AS SELECT * FROM read_parquet({unit_files!r}, union_by_name=true)")
    raw = ",\n".join(f"{expr(f, sll)} AS {f['name']}" for f in feats)
    con.execute(f"CREATE VIEW raw AS SELECT canonical_flow_id, {raw} FROM src")
    bad, nulls = value_counts(con, "raw", feats)
    nonflag = {k: v for k, v in nulls.items() if not is_flag(k)}
    if bad or nonflag:
        raise SystemExit(f"FAIL {block} {ds}: violations {bad} unexpected NULLs {nonflag}")
    link = "LINUX_SLL_CORRECTED_TO_ETHERNET" if sll else "ETHERNET_NATIVE"
    (st.work / "data").mkdir()
    con.execute(f"""COPY (SELECT canonical_flow_id, 'AVAILABLE' AS feature_availability, '{link}' AS link_layer_source, * EXCLUDE (canonical_flow_id) FROM raw
                    ORDER BY canonical_flow_id) TO '{st.work}/data' (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 500000, FILE_SIZE_BYTES '1GB')""")
    # Exactly one feature row per extracted flow.
    n, nd = con.execute(f"SELECT count(*), count(DISTINCT canonical_flow_id) FROM read_parquet('{st.work}/data/*.parquet')").fetchone()
    ns = con.execute("SELECT count(*) FROM src").fetchone()[0]
    require(n == nd == ns, block, ds, "feature rows / distinct ids / flows differ:", n, nd, ns)
    st.finish(extra={"gates": "integral, non-negative, finite, NULL only in flag counts of non-TCP, 1:1 with flows", "row_counts": {"rows": n}, "null_counts": nulls})
    return n


def main():
    ds = sys.argv[1]
    a = project(ds, "common_flow", "common_flow.yaml", 35)
    b = project(ds, "common_flow_ext", "common_flow_ext.yaml", 13)
    print(json.dumps({"dataset": ds, "common_flow": a, "common_flow_ext": b}))


if __name__ == "__main__":
    main()
