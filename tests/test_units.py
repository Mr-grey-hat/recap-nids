"""Unit tests (standard library only): python -m unittest discover -s tests -v
Covers the recipe builder and aligner, file matching, the offload-repair switch, truncated captures, the no-overwrite rule, the catalogue
and the recipes."""
import base64, csv, hashlib, io, os, random, shutil, struct, sys, tempfile, unittest, zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO)); sys.path.insert(0, str(REPO / "tools"))
from recap_nids import recipe, locate, capture

rng = random.Random(20261012)
SRC = bytes(rng.getrandbits(8) for _ in range(40000))           # random member: every 64-byte probe is unique


def mkzip(d, name="pcap.zip", member="pcap/m", data=SRC):
    p = Path(d) / name
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(member, data)
    return p


def rec(ops, data):
    return {"unit_id": "u", "member": "pcap/m", "ops": ops, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


class RecipeBuild(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.z = mkzip(self.d); self.out = Path(self.d) / "out.pcap"

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_copy_and_literal(self):
        want = SRC[0:100] + b"XYZ" + SRC[500:1500] + SRC[39000:]
        r = rec([["copy", 0, 100], ["lit", base64.b64encode(b"XYZ").decode()], ["copy", 500, 1000], ["copy", 39000, 1000]], want)
        self.assertEqual(recipe.build(r, self.z, self.out), r["sha256"])
        self.assertEqual(self.out.read_bytes(), want)

    def test_backwards_offset_rejected(self):
        r = rec([["copy", 1000, 10], ["copy", 0, 10]], SRC[1000:1010] + SRC[0:10])
        with self.assertRaises(ValueError):
            recipe.build(r, self.z, self.out)

    def test_past_end_of_member(self):
        r = rec([["copy", 39990, 100]], b"x" * 100)
        with self.assertRaises(EOFError):
            recipe.build(r, self.z, self.out)

    def test_wrong_size_detected(self):
        r = rec([["copy", 0, 10]], SRC[0:10]); r["bytes"] = 11
        with self.assertRaises(ValueError):
            recipe.build(r, self.z, self.out)

    def test_unknown_op(self):
        r = rec([["move", 0, 10]], SRC[0:10])
        with self.assertRaises(ValueError):
            recipe.build(r, self.z, self.out)

    @unittest.skipUnless(os.environ.get("NIDS_BSDTAR") or shutil.which("bsdtar"), "bsdtar not installed")
    def test_rar_path_via_bsdtar(self):
        # bsdtar detects the archive format from its content, so a zip named .rar exercises the libarchive path
        z = mkzip(self.d, name="pcap.rar")
        want = SRC[10:2000]
        r = rec([["copy", 10, 1990]], want)
        self.assertEqual(recipe.build(r, z, self.out), r["sha256"])


class RecipeAlign(unittest.TestCase):
    def setUp(self):
        from make_recipe import align
        self.align = align
        self.d = tempfile.mkdtemp(); self.z = mkzip(self.d)

    def tearDown(self):
        shutil.rmtree(self.d)

    def check(self, derived, expect_lit=0):
        p = Path(self.d) / "derived.pcap"; p.write_bytes(derived)
        ops, info = self.align(str(p), str(self.z), "pcap/m", 1 << 20)
        self.assertEqual(info["literal_bytes"], expect_lit)
        out = Path(self.d) / "rebuilt.pcap"
        got = recipe.build(rec(ops, derived), self.z, out)
        self.assertEqual(got, hashlib.sha256(derived).hexdigest())
        return ops

    def test_prefix(self):
        self.assertEqual(self.check(SRC[:15000]), [["copy", 0, 15000]])

    def test_whole_member(self):
        self.assertEqual(self.check(SRC), [["copy", 0, len(SRC)]])

    def test_gaps(self):
        ops = self.check(SRC[0:3000] + SRC[5000:8000] + SRC[20000:30000])
        self.assertEqual(ops, [["copy", 0, 3000], ["copy", 5000, 3000], ["copy", 20000, 10000]])

    def test_literal_bytes(self):
        self.check(SRC[0:3000] + SRC[5000:8000] + b"REWRITTEN_HEADER" + SRC[9000:12000], expect_lit=16)

    def test_short_literal_tail(self):
        self.check(SRC[0:3000] + b"tail", expect_lit=4)

    def test_unalignable(self):
        p = Path(self.d) / "derived.pcap"; p.write_bytes(SRC[0:100] + bytes(rng.getrandbits(8) for _ in range(10000)))
        with self.assertRaises(RuntimeError):
            self.align(str(p), str(self.z), "pcap/m", 1 << 20)


class Locate(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        for rel in ("dl/Wednesday-14-02-2018/pcap.zip", "dl/Thursday-15-02-2018/pcap.zip", "x/pcaps 17-2-2015/27.pcap"):
            (self.d / rel).parent.mkdir(parents=True, exist_ok=True); (self.d / rel).write_bytes(b"x")
        (self.d / "elsewhere/real").mkdir(parents=True); (self.d / "elsewhere/real/linked.pcap").write_bytes(b"x")
        os.symlink(self.d / "elsewhere/real", self.d / "dl/link")

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_unique_by_parent(self):
        hits = locate.Index(self.d / "dl").find("Original Network Traffic and Log data/Thursday-15-02-2018/pcap.zip")
        self.assertEqual([h.parent.name for h in hits], ["Thursday-15-02-2018"])

    def test_ambiguous(self):
        self.assertEqual(len(locate.Index(self.d / "dl").find("other/pcap.zip")), 2)

    def test_spaces_and_missing(self):
        idx = locate.Index(self.d)
        self.assertEqual(len(idx.find("pcap files/pcaps 17-2-2015/27.pcap")), 1)
        self.assertEqual(idx.find("missing.pcap"), [])

    def test_symlinked_folder(self):
        self.assertEqual(len(locate.Index(self.d / "dl").find("real/linked.pcap")), 1)


def tso_frame(payload=2000, total_len=0):
    ip = bytearray(20); ip[0] = 0x45; ip[2:4] = struct.pack(">H", total_len); ip[8] = 64; ip[9] = 6
    ip[12:16] = bytes([10, 0, 0, 1]); ip[16:20] = bytes([10, 0, 0, 2])
    return b"\x00" * 12 + b"\x08\x00" + bytes(ip) + bytes(payload)


class OffloadRepairSwitch(unittest.TestCase):
    def run_defrag(self, frames, tso):
        c = {}
        out = list(capture.defrag(iter([(1, i * 1000, d, len(d)) for i, d in enumerate(frames)]), c, tso_repair=tso))
        return out, c

    def test_repair_on(self):
        f = tso_frame()
        out, c = self.run_defrag([f], True)
        d = out[0][2]
        self.assertEqual(c["tso_len_repaired_v4"], 1)
        self.assertEqual(struct.unpack(">H", d[16:18])[0], len(f) - 14)
        self.assertEqual(capture._ip_checksum(d[14:34]), 0)          # a valid header checksums to zero
        self.assertEqual(d[34:], f[34:])

    def test_repair_off_is_identity(self):
        f = tso_frame()
        out, c = self.run_defrag([f], False)
        self.assertEqual(out[0][2], f)
        self.assertEqual(c["tso_len_repaired_v4"], 0)

    def test_normal_frame_untouched_both_ways(self):
        f = tso_frame(payload=1000, total_len=1020)
        for tso in (True, False):
            out, c = self.run_defrag([f], tso)
            self.assertEqual(out[0][2], f); self.assertEqual(c["tso_len_repaired_v4"], 0)

    def test_small_zero_length_frame_not_repaired(self):
        f = tso_frame(payload=1000, total_len=0)                  # not larger than the MTU: no offload frame
        out, c = self.run_defrag([f], True)
        self.assertEqual(c["tso_len_repaired_v4"], 0)


class TruncatedCapture(unittest.TestCase):
    def pcap(self, frames):
        b = io.BytesIO(); b.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, d in enumerate(frames):
            b.write(struct.pack("<IIII", i, 0, len(d), len(d))); b.write(d)
        return b.getvalue()

    def test_cut_mid_record(self):
        data = self.pcap([b"a" * 100, b"b" * 100])
        st = {}
        got = list(capture.read_packets(io.BytesIO(data[:-30]), st))
        self.assertEqual(len(got), 1); self.assertEqual(st["truncated_tail"], 16 + 70)

    def test_cut_in_record_header(self):
        data = self.pcap([b"a" * 100])
        st = {}
        got = list(capture.read_packets(io.BytesIO(data + b"\x00" * 7), st))
        self.assertEqual(len(got), 1); self.assertEqual(st["truncated_tail"], 7)

    def test_empty_input(self):
        with self.assertRaises(capture.PcapError):
            list(capture.read_packets(io.BytesIO(b"")))

    def test_corrupt_record_length_is_an_error_not_a_cut(self):
        # A corrupt captured length mid-file must not end the capture quietly as a truncated tail.
        good = self.pcap([b"a" * 100] * 3)
        bogus = struct.pack("<IIII", 9, 0, 3_000_000_000, 100) + b"c" * 100
        with self.assertRaises(capture.PcapError):
            list(capture.read_packets(io.BytesIO(good + bogus + good[24:])))

    def test_pcapng_block_shorter_than_12_bytes(self):
        shb = b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 28) + b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1) + struct.pack("<I", 28)
        with self.assertRaises(capture.PcapError):
            list(capture.read_packets(io.BytesIO(shb + struct.pack("<II", 6, 4) + b"\x00" * 64)))


class StageRules(unittest.TestCase):
    def test_never_overwrite_and_quote_guard(self):
        d = tempfile.mkdtemp()
        try:
            os.environ["NIDS_WORK"] = d
            from recap_nids.common import Stage, work_root
            st = Stage("a/b", ["recap_nids/common.py"]); (st.work / "x").write_text("1"); st.finish()
            self.assertTrue((Path(d) / "a/b/RECEIPT.json").exists())
            with self.assertRaises(FileExistsError):
                Stage("a/b", ["recap_nids/common.py"])
            os.environ["NIDS_WORK"] = os.path.join(d, "it's")
            with self.assertRaises(SystemExit):
                work_root()
        finally:
            os.environ.pop("NIDS_WORK", None); shutil.rmtree(d)


class Catalog(unittest.TestCase):
    def test_integrity(self):
        with open(REPO / "catalog/CATALOG.csv", newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 5815)
        per = {}
        for r in rows:
            per[r["dataset"]] = per.get(r["dataset"], 0) + 1
            self.assertIn(r["kind"], ("file", "zip", "rar", "recovered"))
            self.assertRegex(r["expected_sha256"], r"^[0-9a-f]{64}$")
            self.assertGreater(int(r["expected_bytes"]), 0)
            self.assertTrue(r["chron"])
            if r["kind"] in ("zip", "rar"):
                self.assertTrue(r["member"])
        self.assertEqual(per, {"CICIDS2017": 5, "CSE_CIC_IDS2018": 4456, "CIC_DDoS2019": 965, "UNSW_NB15": 80, "CIC_IoT2023": 309})
        for ds in per:
            idx = sorted(int(r["unit_index"]) for r in rows if r["dataset"] == ds)
            self.assertEqual(idx, list(range(len(idx))))
        self.assertEqual(len({(r["dataset"], r["unit_id"]) for r in rows}), len(rows))

    def test_every_recovered_unit_has_a_recipe(self):
        with open(REPO / "catalog/CATALOG.csv", newline="") as f:
            rows = [r for r in csv.DictReader(f) if r["kind"] == "recovered"]
        self.assertEqual(len(rows), 338)
        for r in rows:
            j = __import__("json").loads((REPO / r["path"]).read_text())
            self.assertEqual((j["sha256"], j["bytes"]), (r["expected_sha256"], int(r["expected_bytes"])))
            offs = [o[1] for o in j["ops"] if o[0] == "copy"]
            self.assertEqual(offs, sorted(offs))
            # recipes are named after the capture day and the archive member they rebuild
            self.assertEqual(Path(r["path"]).name, f"{j['archive'].split('/')[-2]}__{j['member'].split('/')[-1]}.json")


if __name__ == "__main__":
    unittest.main()
