"""Shared helpers: work directory, catalogue, receipts, atomic stage directories and DuckDB connections.

Every product is written under one work directory (environment variable NIDS_WORK, set by run.py from --work).
A stage writes into '.<name>.work' next to its final directory and renames it on success, so a final directory is
either complete or absent. An existing final directory is never overwritten.
"""
import csv, hashlib, json, os, platform, shutil, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DATASETS = ["CICIDS2017", "CSE_CIC_IDS2018", "CIC_DDoS2019", "UNSW_NB15", "CIC_IoT2023"]


def work_root():
    """The work directory as an absolute path; stops with a clear message when it is not set."""
    w = os.environ.get("NIDS_WORK")
    if not w:
        raise SystemExit("set NIDS_WORK (or pass --work to run.py): the directory that receives every product")
    p = Path(w).resolve()
    # Paths are embedded in SQL string literals (DuckDB COPY / read_parquet), so a single quote would break the statement.
    if "'" in str(p):
        raise SystemExit(f"NIDS_WORK must not contain a single quote (used in SQL path literals): {p}")
    return p


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(p, bs=1 << 22):
    """sha256 of a file, read in 4 MiB blocks so large captures never sit in memory."""
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(bs), b""):
            h.update(b)
    return h.hexdigest()


def catalog(ds=None):
    """catalog/CATALOG.csv as a list of dicts, one per capture unit (optionally of one dataset), with typed numeric fields.

    Columns: dataset, unit_index, unit_id, kind (file | zip | rar | recovered), path (publisher-relative file or archive;
    for recovered units the recipe file), member (archive member), expected_sha256 and expected_bytes (of the capture bytes
    as read), snaplen, is_duplicate_capture, chron (context chronology) and integrity_class."""
    rows = []
    with open(REPO / "catalog" / "CATALOG.csv", newline="") as f:
        for r in csv.DictReader(f):
            if ds and r["dataset"] != ds:
                continue
            # CSV values are strings: convert the fields that the stages compare or format as numbers / booleans.
            r["unit_index"] = int(r["unit_index"]); r["snaplen"] = int(r["snaplen"] or 0)
            r["expected_bytes"] = int(r["expected_bytes"]); r["is_duplicate_capture"] = r["is_duplicate_capture"] == "true"
            rows.append(r)
    return rows


def sources_map(ds):
    """WORK/sources/<DATASET>.json written by tools/resolve_sources.py: unit_id -> source spec (file: / zip: / bsdtar:) on this machine."""
    p = work_root() / "sources" / f"{ds}.json"
    if not p.exists():
        raise SystemExit(f"{p} missing: run tools/resolve_sources.py {ds} <download dir> first")
    return json.loads(p.read_text())


def connect(stage_dir, threads=None, mem=None):
    """A DuckDB connection with the thread count and memory budget of the run, spilling to a scratch folder inside the stage."""
    import duckdb
    con = duckdb.connect()
    threads = threads or int(os.environ.get("NIDS_THREADS") or os.cpu_count() or 4)
    con.execute(f"PRAGMA threads={threads}")
    # Keep 15 % of the budget free for Python and the Parquet writers.
    mem = mem or (f"{int(float(os.environ['NIDS_MEM_GB']) * 0.85)}GB" if os.environ.get("NIDS_MEM_GB") else None)
    if mem:
        con.execute(f"SET memory_limit='{mem}'")
    tmp = Path(stage_dir) / "_duck_tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    con.execute(f"SET temp_directory='{tmp}'")
    return con


def require(ok, *detail):
    """A gate: stop the stage with a message when ok is false. Unlike assert, it also runs under python -O / PYTHONOPTIMIZE."""
    if not ok:
        raise SystemExit("check failed: " + " ".join(str(x) for x in detail))


NL_JOINS = ("NESTED_LOOP_JOIN", "BLOCKWISE_NL_JOIN", "CROSS_PRODUCT")


def no_nl_join(con, sql):
    """Execute sql only if its plan has no nested-loop join or cross product (those are quadratic on a full capture day)."""
    plan = "\n".join(str(r[1]) for r in con.execute("EXPLAIN " + sql).fetchall())
    bad = [k for k in NL_JOINS if k in plan]
    require(not bad, "query plan has a nested-loop join; rewrite it as an equi-join", bad, " ".join(sql.split())[:400])
    return con.execute(sql)


class Stage:
    """Work dir '.<name>.work' next to the final dir; atomic rename on finish; never overwrite. Writes RECEIPT.json.

    The receipt records the host, start and finish times, the parameters, the sha256 of the code files that produced the
    output, and the size and sha256 of every output file."""

    def __init__(self, rel, code_files, parameters=None):
        self.final = work_root() / rel
        self.work = self.final.parent / ("." + self.final.name + ".work")
        if self.final.exists():
            raise FileExistsError(f"refusing to overwrite {self.final}")
        if self.work.exists():
            shutil.rmtree(self.work)          # this stage's own scratch from a failed earlier attempt
        self.work.mkdir(parents=True)
        self.receipt = {"stage": rel, "host": platform.node(), "started_utc": utcnow(), "parameters": parameters or {},
                        "code_sha256": {c: sha256_file(REPO / c) for c in code_files}, "inputs": {}, "outputs": {}, "row_counts": {}}

    def finish(self, extra=None):
        # Hash every output file (the DuckDB spill folder is scratch and is removed, not recorded).
        for p in sorted(self.work.rglob("*")):
            if p.is_file() and p.name != "RECEIPT.json" and "_duck_tmp" not in p.parts:
                self.receipt["outputs"][str(p.relative_to(self.work))] = {"bytes": p.stat().st_size, "sha256": sha256_file(p)}
        shutil.rmtree(self.work / "_duck_tmp", ignore_errors=True)
        if extra:
            self.receipt.update(extra)
        self.receipt["finished_utc"] = utcnow()
        (self.work / "RECEIPT.json").write_text(json.dumps(self.receipt, indent=1, sort_keys=True))
        # The rename is atomic on one file system: readers see either no directory or a complete one.
        os.rename(self.work, self.final)
        return self.final
