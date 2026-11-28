"""Streaming causal context (contracts/context.yaml) for one chronology. Input rows must be sorted by (start_us, canonical_flow_id).

State per window family:
  STARTED  : deque in start order; per-src / per-dst / per-pair counters (unique sets via nested count dicts)
  COMPLETED: min-heap of (end_us, ...) for flows seen (start < t); popped when end < t into an end-ordered deque with
             per-entity sums; expired when end < t - W.
Rows sharing a start time are queried first and inserted afterwards, so equal-timestamp flows never see each other.
"""
from __future__ import annotations
import heapq
from collections import deque
import numpy as np
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq

W = 60_000_000                       # window length: 60 s in microseconds
FEATURES = [
    "ctx60_st_src_flow_count", "ctx60_st_src_unique_dst_ip_count", "ctx60_st_src_unique_dst_port_count",
    "ctx60_st_dst_flow_count", "ctx60_st_dst_unique_src_ip_count", "ctx60_st_pair_flow_count", "ctx60_st_pair_last_start_gap_ms",
    "ctx60_ce_src_flow_count", "ctx60_ce_src_packet_count", "ctx60_ce_src_byte_count", "ctx60_ce_src_syn_count", "ctx60_ce_src_rst_count",
    "ctx60_ce_dst_flow_count", "ctx60_ce_dst_packet_count", "ctx60_ce_dst_byte_count", "ctx60_ce_dst_syn_count", "ctx60_ce_dst_rst_count",
    "ctx60_ce_pair_flow_count", "ctx60_ce_pair_packet_count", "ctx60_ce_pair_byte_count", "ctx60_ce_pair_duration_mean_ms",
]
NCOL = len(FEATURES)
NULLABLE = {"ctx60_st_pair_last_start_gap_ms", "ctx60_ce_pair_duration_mean_ms"}


def run_chronology(in_path: str, out_path: str, chron: str, batch_rows: int = 1_000_000) -> dict:
    """Compute the 21 context features for every row of in_path and write them to out_path; return row counts for the receipt."""
    pf = pq.ParquetFile(in_path)
    # Addresses are mapped to small integers once, so the window state is keyed by ints instead of strings.
    ids: dict = {}
    def gid(v):
        i = ids.get(v)
        if i is None:
            i = len(ids); ids[v] = i
        return i
    # started structures
    sq = deque()                      # (start, s, d, port)
    st_src_cnt: dict = {}; st_src_dst: dict = {}; st_src_port: dict = {}
    st_dst_cnt: dict = {}; st_dst_src: dict = {}
    st_pair_cnt: dict = {}; st_pair_last: dict = {}
    # completed structures
    hp: list = []; cq = deque()
    c_src: dict = {}; c_dst: dict = {}; c_pair: dict = {}   # src/dst -> [n, pk, by, syn, rst]; pair -> [n, pk, by, dur_sum]
    M = 1 << 32                       # pair key = src_id * M + dst_id
    schema = pa.schema([("canonical_flow_id", pa.string())] + [(n, pa.float64() if n.endswith("_ms") else pa.int64()) for n in FEATURES]
                       + [("ctx_availability", pa.string()), ("ctx_history_truncated", pa.bool_()), ("ctx_chronology_id", pa.string())])
    writer = pq.ParquetWriter(out_path, schema, compression="zstd")
    first_start = None; total = 0; seq = 0; cur_t = None; pending: list = []
    n_trunc = 0

    def insert(rows):
        """Add flows to the STARTED counters and push them on the heap of not-yet-completed flows."""
        nonlocal seq
        for (start, end, s, d, port, pk, by, syn, rst, dur) in rows:
            sq.append((start, s, d, port))
            st_src_cnt[s] = st_src_cnt.get(s, 0) + 1
            m = st_src_dst.get(s)
            if m is None: m = st_src_dst[s] = {}
            m[d] = m.get(d, 0) + 1
            if port >= 0:
                m = st_src_port.get(s)
                if m is None: m = st_src_port[s] = {}
                m[port] = m.get(port, 0) + 1
            st_dst_cnt[d] = st_dst_cnt.get(d, 0) + 1
            m = st_dst_src.get(d)
            if m is None: m = st_dst_src[d] = {}
            m[s] = m.get(s, 0) + 1
            k = s * M + d
            st_pair_cnt[k] = st_pair_cnt.get(k, 0) + 1
            st_pair_last[k] = start
            seq += 1                  # tie-breaker so heap entries with equal end times never compare the payload
            heapq.heappush(hp, (end, seq, s, d, pk, by, syn, rst, dur))

    def dec(dct, key):
        v = dct[key] - 1
        if v: dct[key] = v
        else: del dct[key]

    for batch in pf.iter_batches(batch_size=batch_rows):
        n = batch.num_rows
        cid = batch.column("canonical_flow_id")
        # Dictionary-encode the address columns so gid() runs once per distinct address of the batch.
        srcd = pc.dictionary_encode(batch.column("src_ip")); dstd = pc.dictionary_encode(batch.column("dst_ip"))
        smap = [gid(v) for v in srcd.dictionary.to_pylist()]; dmap = [gid(v) for v in dstd.dictionary.to_pylist()]
        sidx = srcd.indices.to_numpy(zero_copy_only=False); didx = dstd.indices.to_numpy(zero_copy_only=False)
        smap = np.asarray(smap, dtype=np.int64); dmap = np.asarray(dmap, dtype=np.int64)
        S = smap[sidx].tolist(); D = dmap[didx].tolist()
        start = batch.column("start_us").to_numpy(zero_copy_only=False).tolist()
        end = batch.column("end_us").to_numpy(zero_copy_only=False).tolist()
        port = pc.fill_null(batch.column("dst_port"), -1).to_numpy(zero_copy_only=False).tolist()   # NULL port -> -1: not counted as a distinct port
        pk = batch.column("packets").to_numpy(zero_copy_only=False).tolist()
        by = batch.column("bytes").to_numpy(zero_copy_only=False).tolist()
        syn = batch.column("syn").to_numpy(zero_copy_only=False).tolist()
        rst = batch.column("rst").to_numpy(zero_copy_only=False).tolist()
        dur = batch.column("dur_ms").to_numpy(zero_copy_only=False).tolist()
        hx = batch.column("hist_excluded").to_numpy(zero_copy_only=False).tolist()
        out = np.zeros((n, NCOL), dtype=np.float64)
        nullmask = np.zeros((n, 2), dtype=bool)
        trunc = np.zeros(n, dtype=bool)
        for i in range(n):
            t = start[i]
            if first_start is None: first_start = t
            if cur_t is not None and t < cur_t:
                raise ValueError("input not sorted by start_us")
            if t != cur_t:
                # A new start time: the flows that started at the previous time become visible, then the windows move to t.
                if pending: insert(pending); pending = []
                cur_t = t
                lo = t - W
                # STARTED window: drop flows that started before t - W.
                while sq and sq[0][0] < lo:
                    _, s0, d0, p0 = sq.popleft()
                    dec(st_src_cnt, s0); m = st_src_dst[s0]; dec(m, d0)
                    if not m: del st_src_dst[s0]
                    if p0 >= 0:
                        m = st_src_port[s0]; dec(m, p0)
                        if not m: del st_src_port[s0]
                    dec(st_dst_cnt, d0); m = st_dst_src[d0]; dec(m, s0)
                    if not m: del st_dst_src[d0]
                    k0 = s0 * M + d0
                    v = st_pair_cnt[k0] - 1
                    if v: st_pair_cnt[k0] = v
                    else: del st_pair_cnt[k0]; del st_pair_last[k0]
                # COMPLETED window, step 1: flows that ended before t move from the heap into the window (if they ended after t - W).
                while hp and hp[0][0] < t:
                    e, _, s0, d0, pk0, by0, syn0, rst0, dur0 = heapq.heappop(hp)
                    if e >= lo:
                        cq.append((e, s0, d0, pk0, by0, syn0, rst0, dur0))
                        a = c_src.get(s0)
                        if a is None: c_src[s0] = [1, pk0, by0, syn0, rst0]
                        else: a[0] += 1; a[1] += pk0; a[2] += by0; a[3] += syn0; a[4] += rst0
                        a = c_dst.get(d0)
                        if a is None: c_dst[d0] = [1, pk0, by0, syn0, rst0]
                        else: a[0] += 1; a[1] += pk0; a[2] += by0; a[3] += syn0; a[4] += rst0
                        kk = s0 * M + d0
                        a = c_pair.get(kk)
                        if a is None: c_pair[kk] = [1, pk0, by0, dur0]
                        else: a[0] += 1; a[1] += pk0; a[2] += by0; a[3] += dur0
                # COMPLETED window, step 2: remove flows that ended before t - W and subtract their totals.
                while cq and cq[0][0] < lo:
                    e, s0, d0, pk0, by0, syn0, rst0, dur0 = cq.popleft()
                    a = c_src[s0]; a[0] -= 1; a[1] -= pk0; a[2] -= by0; a[3] -= syn0; a[4] -= rst0
                    if a[0] == 0: del c_src[s0]
                    a = c_dst[d0]; a[0] -= 1; a[1] -= pk0; a[2] -= by0; a[3] -= syn0; a[4] -= rst0
                    if a[0] == 0: del c_dst[d0]
                    kk = s0 * M + d0
                    a = c_pair[kk]; a[0] -= 1; a[1] -= pk0; a[2] -= by0; a[3] -= dur0
                    if a[0] == 0: del c_pair[kk]
            # Read the features of this flow from the current window state (column order as FEATURES).
            s = S[i]; d = D[i]; k = s * M + d
            r = out[i]
            r[0] = st_src_cnt.get(s, 0)
            m = st_src_dst.get(s); r[1] = len(m) if m else 0
            m = st_src_port.get(s); r[2] = len(m) if m else 0
            r[3] = st_dst_cnt.get(d, 0)
            m = st_dst_src.get(d); r[4] = len(m) if m else 0
            pc_ = st_pair_cnt.get(k, 0); r[5] = pc_
            if pc_: r[6] = (t - st_pair_last[k]) / 1000.0
            else: nullmask[i, 0] = True
            a = c_src.get(s)
            if a: r[7] = a[0]; r[8] = a[1]; r[9] = a[2]; r[10] = a[3]; r[11] = a[4]
            a = c_dst.get(d)
            if a: r[12] = a[0]; r[13] = a[1]; r[14] = a[2]; r[15] = a[3]; r[16] = a[4]
            a = c_pair.get(k)
            if a: r[17] = a[0]; r[18] = a[1]; r[19] = a[2]; r[20] = a[3] / a[0]
            else: nullmask[i, 1] = True
            trunc[i] = (t - first_start) < W
            # Duplicate-capture copies get a context row but never enter the history of other flows.
            if not hx[i]:
                pending.append((t, end[i], s, d, port[i], pk[i], by[i], syn[i], rst[i], dur[i]))
        # note: pending carries across batches (same t may continue in next batch)
        cols = {"canonical_flow_id": cid}
        for j, name in enumerate(FEATURES):
            if name.endswith("_ms"):
                col = pa.array(out[:, j], type=pa.float64(), mask=nullmask[:, 0 if "st_pair" in name else 1])
            else:
                col = pa.array(out[:, j].astype(np.int64), type=pa.int64())
            cols[name] = col
        cols["ctx_availability"] = pa.array(["AVAILABLE"] * n)
        cols["ctx_history_truncated"] = pa.array(trunc)
        cols["ctx_chronology_id"] = pa.array([chron] * n)
        writer.write_table(pa.table(cols, schema=schema))
        total += n; n_trunc += int(trunc.sum())
    writer.close()
    return {"rows": total, "history_truncated_rows": n_trunc, "distinct_ip_ids": len(ids), "first_start_us": first_start,
            "heap_final": len(hp)}
