#!/usr/bin/env bash
# Integration edge cases on real captures: every case runs in its own new directory under BASE and must either succeed or fail
# with the expected message.
# usage: tests/edge_cases.sh BASE LABELS_DIR DOWNLOADS REFERENCE
#   BASE        new scratch directory for the cases
#   LABELS_DIR  the unzipped labels pack (recap_nids_labels)
#   DOWNLOADS   a folder with one download folder per dataset: DOWNLOADS/CIC_IoT2023, DOWNLOADS/CSE_CIC_IDS2018, DOWNLOADS/UNSW_NB15
#   REFERENCE   the work directory of an earlier complete rebuild (REFERENCE/release/<DATASET>); successful cases are compared
#               with it value by value (tools/compare_rebuild.py)
# Environment: NIDS_THREADS (default 4) and NIDS_MEM_GB (default 8).
set -uo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
BASE=$1; LAB=$2; DL=$3; REF=$4
T=${NIDS_THREADS:-4}; M=${NIDS_MEM_GB:-8}
IOT=$DL/CIC_IoT2023; CSE=$DL/CSE_CIC_IDS2018; UNSW=$DL/UNSW_NB15
mkdir -p "$BASE"; PASS=0; FAILS=()

# helpers: run the pipeline, compare with the reference, and record a case that must succeed or must fail with a message
run() { python "$REPO/run.py" --threads "$T" --workers 2 --mem-gb "$M" "$@"; }
cmp_ref() { NIDS_THREADS=$T NIDS_MEM_GB=$M python "$REPO/tools/compare_rebuild.py" "$1/release/$2" "$REF/release/$2" "$1/compare_$2.json"; }
expect_ok() { local name=$1; shift; local log="$BASE/$name.log"
  if "$@" > "$log" 2>&1; then echo "PASS $name"; PASS=$((PASS+1)); else echo "FAIL $name (expected success; see $log)"; tail -5 "$log"; FAILS+=("$name"); fi; }
expect_fail() { local name=$1 pat=$2; shift 2; local log="$BASE/$name.log"
  if "$@" > "$log" 2>&1; then echo "FAIL $name (expected an error matching '$pat', got success)"; FAILS+=("$name")
  elif grep -q -- "$pat" "$log"; then echo "PASS $name (failed as expected: $pat)"; PASS=$((PASS+1))
  else echo "FAIL $name (failed, but without '$pat'; see $log)"; tail -5 "$log"; FAILS+=("$name"); fi; }
# catalogue lookups: a column of one unit, and where a unit's capture file sits in a download folder
cat_field() { python -c "import csv,sys;print([r[sys.argv[3]] for r in csv.DictReader(open('$REPO/catalog/CATALOG.csv')) if r['dataset']==sys.argv[1] and r['unit_index']==sys.argv[2]][0])" "$@"; }
locate() { python -c "import sys;sys.path.insert(0,'$REPO');from recap_nids.locate import Index;h=Index(sys.argv[1]).find(sys.argv[2]);assert len(h)==1,h;print(h[0])" "$@"; }

# CIC-IoT2023 unit 7 (a small capture) is the test unit of most cases
IOT_FILE=$(cat_field CIC_IoT2023 7 path); IOT_ID=$(cat_field CIC_IoT2023 7 unit_id); IOT_SRC=$(locate "$IOT" "$IOT_FILE")
export T M REPO LAB REF IOT CSE UNSW BASE

# E01 normal partial run, then value-by-value comparison with the reference
expect_ok E01_normal_partial_run bash -c "$(declare -f run); run --work '$BASE/e01' --download '$IOT' --labels '$LAB' --dataset CIC_IoT2023 --units 7"
expect_ok E01b_identical_to_reference bash -c "$(declare -f cmp_ref); cmp_ref '$BASE/e01' CIC_IoT2023"
# E02 resume: rerunning the same command skips every finished step
expect_ok E02_resume_is_noop bash -c "$(declare -f run); run --work '$BASE/e01' --download '$IOT' --labels '$LAB' --dataset CIC_IoT2023 --units 7 | tee /dev/stderr | grep -q '0 of 1 units to extract'"
# E03 a damaged download: one byte flipped
mkdir -p "$BASE/e03_dl/$(dirname "$IOT_FILE")"; cp "$IOT_SRC" "$BASE/e03_dl/$IOT_FILE"
python -c "import sys;p=sys.argv[1];b=bytearray(open(p,'rb').read());b[5000]^=0xFF;open(p,'wb').write(b)" "$BASE/e03_dl/$IOT_FILE"
expect_fail E03_corrupted_capture "capture bytes differ" bash -c "$(declare -f run); run --work '$BASE/e03' --download '$BASE/e03_dl' --labels '$LAB' --dataset CIC_IoT2023 --units 7"
# E04 the capture is not in the download folder
mkdir -p "$BASE/e04_dl"
expect_fail E04_missing_capture "no file for" bash -c "$(declare -f run); run --work '$BASE/e04' --download '$BASE/e04_dl' --labels '$LAB' --dataset CIC_IoT2023 --units 7"
# E05 two equally good candidates
for k in a b; do mkdir -p "$BASE/e05_dl/$k/$(dirname "$IOT_FILE")"; cp "$IOT_SRC" "$BASE/e05_dl/$k/$IOT_FILE"; done
expect_fail E05_ambiguous_capture "2 candidates" bash -c "$(declare -f run); run --work '$BASE/e05' --download '$BASE/e05_dl' --labels '$LAB' --dataset CIC_IoT2023 --units 7"
# E06 wrong labels path (an existing directory that is not the pack)
mkdir -p "$BASE/e06_notpack"
expect_fail E06_wrong_labels_path "labels pack incomplete or wrong path" bash -c "$(declare -f run); run --work '$BASE/e06' --download '$IOT' --labels '$BASE/e06_notpack' --dataset CIC_IoT2023 --units 7"
# E07 a labels pack whose identity disagrees with the captures (one port changed)
mkdir -p "$BASE/e07_pack/CIC_IoT2023/identity"
ln -s "$LAB/CIC_IoT2023/labels" "$BASE/e07_pack/CIC_IoT2023/labels"; ln -s "$LAB/CIC_IoT2023/splits" "$BASE/e07_pack/CIC_IoT2023/splits"
python - "$LAB" "$BASE/e07_pack" "$T" "$M" "$IOT_ID" <<'EOF'
# only the rows of the unit under test are needed: assemble.py compares the pack identity of the extracted units
import sys, duckdb
lab, out, t, m, unit = sys.argv[1:6]
c = duckdb.connect(); c.execute(f"PRAGMA threads={t}"); c.execute(f"SET memory_limit='{max(1, int(float(m) * 0.5))}GB'")
c.execute(f"CREATE TABLE u AS SELECT * FROM read_parquet('{lab}/CIC_IoT2023/identity/*.parquet') WHERE unit_id = ?", [unit])
c.execute(f"""COPY (SELECT * REPLACE (CASE WHEN canonical_flow_id = (SELECT min(canonical_flow_id) FROM u) THEN src_port + 1 ELSE src_port END AS src_port) FROM u)
             TO '{out}/CIC_IoT2023/identity/part-0.parquet' (FORMAT parquet)""")
print("tampered identity rows:", c.execute("SELECT count(*) FROM u").fetchone()[0])
EOF
expect_fail E07_tampered_labels_pack "G1 FAIL" bash -c "$(declare -f run); run --work '$BASE/e07' --download '$IOT' --labels '$BASE/e07_pack' --dataset CIC_IoT2023 --units 7"
# E08 a subset assembled without --partial is refused
expect_fail E08_subset_without_partial "units not extracted" env NIDS_WORK="$BASE/e07" NIDS_THREADS=$T python "$REPO/stages/assemble.py" CIC_IoT2023 --labels "$LAB"
# E09-E11 argument errors
expect_fail E09_unknown_dataset "unknown dataset" bash -c "$(declare -f run); run --work '$BASE/e09' --download '$IOT' --labels '$LAB' --dataset CICIDS2018"
expect_fail E10_unknown_unit "unit_index not in catalog" bash -c "$(declare -f run); run --work '$BASE/e10' --download '$IOT' --labels '$LAB' --dataset CIC_IoT2023 --units 7,99999"
expect_fail E11_units_with_all "needs a single --dataset" bash -c "$(declare -f run); run --work '$BASE/e11' --download '$IOT' --labels '$LAB' --dataset all --units 7"
# E12 another NFStream version is refused (a stand-in package reporting 6.5.2)
mkdir -p "$BASE/e12_shim/nfstream"; printf '__version__ = "6.5.2"\n' > "$BASE/e12_shim/nfstream/__init__.py"
touch "$BASE/e12_shim/nfstream/streamer.py" "$BASE/e12_shim/nfstream/meter.py"
NIDS_WORK="$BASE/e12" python "$REPO/tools/resolve_sources.py" CIC_IoT2023 "$IOT" --units 7 > "$BASE/E12_resolve.log" 2>&1
expect_fail E12_wrong_nfstream_version "NFStream 6.5.2 found" env NIDS_WORK="$BASE/e12" PYTHONPATH="$BASE/e12_shim" python "$REPO/stages/extract.py" CIC_IoT2023 "$IOT_ID"
# E13 a recovered CSE-CIC-IDS2018 capture (recipe) end to end, compared with the reference
expect_ok E13_recovered_capture bash -c "$(declare -f run); run --work '$BASE/e13' --download '$CSE' --labels '$LAB' --dataset CSE_CIC_IDS2018 --units 3104"
expect_ok E13b_identical_to_reference bash -c "$(declare -f cmp_ref); cmp_ref '$BASE/e13' CSE_CIC_IDS2018"
# E14 a damaged recipe (one copy offset shifted) is caught, the bad output kept as .bad
cp -r "$REPO" "$BASE/e14_repo"
RP=$(cat_field CSE_CIC_IDS2018 3104 path)
python -c "import json,sys;p=sys.argv[1];j=json.load(open(p));j['ops'][0][1]+=1;json.dump(j,open(p,'w'))" "$BASE/e14_repo/$RP"
expect_fail E14_damaged_recipe "sha256" env NIDS_WORK="$BASE/e14" python "$BASE/e14_repo/tools/build_recovered.py" "$CSE" --units 3104
expect_ok E14b_bad_file_kept test -f "$BASE/e14/recovered/CSE_CIC_IDS2018/$(basename "$RP" .json).pcap.bad"
# E15 rebuilding an already verified recovered capture is skipped
expect_ok E15_recovered_rerun_skips bash -c "NIDS_WORK='$BASE/e13' python '$REPO/tools/build_recovered.py' '$CSE' --units 3104 | grep -q '\"already_verified\": 1'"
# E16 a work directory with spaces, plus a stale scratch directory left by a killed run
mkdir -p "$BASE/e16 work dir/units/CIC_IoT2023/.0007.work"; echo junk > "$BASE/e16 work dir/units/CIC_IoT2023/.0007.work/flows.parquet"
expect_ok E16_spaces_and_stale_scratch bash -c "$(declare -f run); run --work '$BASE/e16 work dir' --download '$IOT' --labels '$LAB' --dataset CIC_IoT2023 --units 7"
expect_ok E16b_identical_to_reference bash -c "$(declare -f cmp_ref); cmp_ref '$BASE/e16 work dir' CIC_IoT2023"
# E17 the download folder reached through a symbolic link
mkdir -p "$BASE/e17_dl"; ln -s "$(dirname "$IOT_SRC")" "$BASE/e17_dl/linked"
expect_ok E17_symlinked_download bash -c "$(declare -f run); run --work '$BASE/e17' --download '$BASE/e17_dl' --labels '$LAB' --dataset CIC_IoT2023 --units 7"
# E18 a CSE-CIC-IDS2018 duplicate capture (byte-identical copy, unit 2768) together with its original
DUP=$(python -c "
import csv; r=[x for x in csv.DictReader(open('$REPO/catalog/CATALOG.csv')) if x['dataset']=='CSE_CIC_IDS2018']
d=[x for x in r if x['unit_index']=='2768'][0]; o=[x for x in r if x['expected_sha256']==d['expected_sha256'] and x['is_duplicate_capture']=='false'][0]
print(o['unit_index']+',2768')")
expect_ok E18_duplicate_capture bash -c "$(declare -f run); run --work '$BASE/e18' --download '$CSE' --labels '$LAB' --dataset CSE_CIC_IDS2018 --units $DUP"
expect_ok E18b_identical_to_reference bash -c "$(declare -f cmp_ref); cmp_ref '$BASE/e18' CSE_CIC_IDS2018"
# E19 one UNSW-NB15 capture of a multi-capture day (incomplete chronology: no context rows, still assembled), the cut capture 27.pcap
expect_ok E19_incomplete_chronology bash -c "$(declare -f run); run --work '$BASE/e19' --download '$UNSW' --labels '$LAB' --dataset UNSW_NB15 --units 61"
expect_ok E19b_identical_to_reference bash -c "$(declare -f cmp_ref); cmp_ref '$BASE/e19' UNSW_NB15"

echo "edge cases: $PASS passed, ${#FAILS[@]} failed ${FAILS[*]:-}"
[ ${#FAILS[@]} -eq 0 ]
