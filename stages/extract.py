"""NFStream flows of one capture unit, de-duplicated, IPv4 fragments reassembled, with TCP connection semantics.

usage: extract.py DATASET UNIT_ID [--l3]
  The unit's source comes from WORK/sources/<DATASET>.json (tools/resolve_sources.py); its snaplen and the expected sha256 of the
  capture bytes come from catalog/CATALOG.csv. The run fails if the bytes read do not hash to the expected value.
  --l3   the IP-layer length pass (NFStream accounting_mode 1); output under WORK/units_l3 instead of WORK/units.
The offload-frame length repair (recap_nids.capture.defrag, tso_repair) is applied to CSE-CIC-IDS2018 only, the one dataset whose
captures contain such frames; the labels pack was built the same way.
Pipeline: stages/dedup.py (own process) -> FIFO -> NFStream 6.5.3 (n_meters=1, idle 120 s, active 1800 s, decode_tunnels,
statistical_analysis, n_dissections 20) with recap_nids.capture.install_tcp_connection_split.
Output WORK/units[_l3]/<DATASET>/<unit_index>/: flows.parquet (every NFStream column + dataset, unit_id,
canonical_flow_id = sha256(dataset 0x1f unit_id 0x1f str(NFStream id))), DEDUP.json, RECEIPT.json."""
import sys, os, json, time, tempfile, subprocess, hashlib
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
from recap_nids.common import Stage, catalog, sources_map
from recap_nids.capture import install_tcp_connection_split

PY = sys.executable


def main():
    ds, unit = sys.argv[1], sys.argv[2]
    l3 = "--l3" in sys.argv
    row = {r["unit_id"]: r for r in catalog(ds)}.get(unit)
    if row is None:
        raise SystemExit(f"{ds} unit {unit} not in catalog/CATALOG.csv")
    src = sources_map(ds).get(unit)
    if src is None:
        raise SystemExit(f"{ds} unit {unit}: no resolved source (tools/resolve_sources.py)")
    # NFStream settings shared by both passes; accounting_mode selects link-layer (0) or IP-layer (1) packet sizes.
    params = dict(decode_tunnels=True, idle_timeout=120, active_timeout=1800, statistical_analysis=True, n_dissections=20, splt_analysis=0,
                  accounting_mode=1 if l3 else 0, n_meters=1)
    if row["snaplen"]:
        params["snapshot_length"] = row["snaplen"]
    tso = ds == "CSE_CIC_IDS2018"
    rel = f"{'units_l3' if l3 else 'units'}/{ds}/{row['unit_index']:04d}"
    st = Stage(rel, ["recap_nids/common.py", "recap_nids/capture.py", "stages/dedup.py", "stages/extract.py"],
               {"dataset": ds, "unit_id": unit, "nfstream": params, "dedup": True, "ipv4_reassembly": True, "tso_length_repair": tso, "tcp_connection_split": True})
    import nfstream, nfstream.streamer as S, nfstream.meter as M
    import pandas as pd, pyarrow as pa, pyarrow.parquet as pq
    # The flow ids (and so the labels join) depend on the order in which NFStream emits flows: only 6.5.3 reproduces them.
    if nfstream.__version__ != "6.5.3":
        raise SystemExit(f"NFStream {nfstream.__version__} found; the flow ids are defined by NFStream 6.5.3 (see environment.yml)")
    S.set_affinity = M.set_affinity = (lambda idx: None)        # CPU pinning changes no flow value
    S.isfile = os.path.exists                                   # accept the FIFO as a single file source (libpcap reads it sequentially)
    install_tcp_connection_split()
    # The repaired packet stream reaches NFStream through a named pipe, so no repaired copy of the capture is written to disk.
    tmp = tempfile.mkdtemp(prefix="nidsx_", dir=os.environ.get("TMPDIR", "/tmp"))
    fifo = os.path.join(tmp, "dedup.pcap"); os.mkfifo(fifo)
    cen = str(st.work / "DEDUP.json")
    t0 = time.time()
    dd = subprocess.Popen([PY, os.path.join(REPO, "stages/dedup.py"), src, fifo, cen] + ([] if tso else ["--no-tso-repair"]))
    out = st.work / "flows.parquet"
    writer = None; n = 0; exp = {}; pk = 0; batch = []; cols = None
    try:
        for f in nfstream.NFStreamer(source=fifo, **params):
            if cols is None:
                cols = list(f.keys())
            batch.append(f.values()); n += 1
            exp[f.expiration_id] = exp.get(f.expiration_id, 0) + 1
            pk += f.bidirectional_packets
            if len(batch) >= 500_000:
                writer = _flush(batch, cols, ds, unit, out, writer, pd, pa, pq); batch = []
        if batch or writer is None:
            writer = _flush(batch, cols or ["id"], ds, unit, out, writer, pd, pa, pq)
        writer.close()
    except BaseException as err:
        # NFStream failed: stop the de-duplication writer, which may still be blocked opening or writing the FIFO.
        dd.kill()
        # If the writer had already failed (for example it could not open the source), its error is the cause: report it.
        if dd.wait() > 0:
            raise SystemExit(f"{ds} {unit}: dedup failed rc={dd.returncode} (its error is printed above)") from err
        raise
    finally:
        rc = dd.wait()
        os.unlink(fifo); os.rmdir(tmp)
    if rc != 0:
        raise SystemExit(f"dedup failed rc={rc}")
    # The census holds the sha256 of the capture bytes actually read: it must match the catalogue.
    census = json.load(open(cen))
    if census.get("source_sha256") != row["expected_sha256"] or census.get("source_bytes") != row["expected_bytes"]:
        raise SystemExit(f"{ds} {unit}: capture bytes differ from the catalogue (read {census.get('source_bytes')} bytes sha256 "
                         f"{census.get('source_sha256')}, expected {row['expected_bytes']} / {row['expected_sha256']}); wrong or damaged download")
    res = {"flows": n, "expiration_id_counts": {str(k): v for k, v in sorted(exp.items())}, "packets_in_flows": pk,
           "frames_after_dedup": census.get("frames_out"), "frames_after_defrag": census.get("frames_after_defrag"),
           "runtime_seconds": round(time.time() - t0, 1), "source_sha256": census.get("source_sha256"), "source_bytes": census.get("source_bytes")}
    res["frames_not_in_flows"] = (census.get("frames_after_defrag") or census.get("frames_out") or 0) - pk
    # A capture the catalogue lists as complete should not end inside a record (the census in the receipt records the cut):
    # warn, and run.py prints the warning.
    cut = census.get("truncated_tail_bytes")
    if cut and row["integrity_class"] == "COMPLETE":
        print(f"WARNING {ds} {unit}: capture listed as COMPLETE ends inside a record ({cut} bytes of a partial last record "
              f"were not read)", file=sys.stderr)
    st.finish(extra={"row_counts": {"flows": n}, "result": res, "dedup_census": {k: v for k, v in census.items() if k != "dropped_samples"}})
    print(json.dumps(res))


def _flush(batch, cols, ds, unit, out, writer, pd, pa, pq):
    """Append a batch of NFStream flows to flows.parquet, with the dataset, unit and canonical_flow_id columns in front."""
    df = pd.DataFrame(batch, columns=cols)
    df.insert(0, "unit_id", unit); df.insert(0, "dataset", ds)
    ids = df["id"].astype(str) if "id" in df else pd.Series([], dtype=str)
    # 0x1f (unit separator) cannot occur in the parts, so the id is unambiguous.
    df.insert(0, "canonical_flow_id", [hashlib.sha256(f"{ds}\x1f{unit}\x1f{i}".encode()).hexdigest() for i in ids])
    t = pa.Table.from_pandas(df, preserve_index=False)
    if writer is None:
        writer = pq.ParquetWriter(str(out), t.schema, compression="zstd")
    elif t.schema != writer.schema:
        writer = _promote_null_columns(writer, t.schema, out, pa, pq)
    # Later batches can infer a different type for an all-NULL column: cast them to the schema of the first batch.
    writer.write_table(t.cast(writer.schema) if t.schema != writer.schema else t)
    return writer


def _promote_null_columns(writer, schema, out, pa, pq):
    """A column that was all NULL in the first batch was written with type null, to which a later batch's values cannot be cast.
    Rewrite the batches written so far with that column's type from the later batch, and continue with the new writer.
    Runs only in that case, so every other file is written exactly as before."""
    fields = [schema.field(f.name) if pa.types.is_null(f.type) and not pa.types.is_null(schema.field(f.name).type) else f
              for f in writer.schema]
    if all(a.equals(b) for a, b in zip(fields, writer.schema)):
        return writer
    writer.close()
    new = pa.schema(fields, metadata=writer.schema.metadata)
    tmp = f"{out}.promote"
    nw = pq.ParquetWriter(tmp, new, compression="zstd")
    for b in pq.ParquetFile(str(out)).iter_batches(batch_size=500_000):
        nw.write_table(pa.Table.from_batches([b]).cast(new))
    os.replace(tmp, str(out))           # the open writer keeps appending to the renamed file
    return nw


if __name__ == "__main__":
    main()
