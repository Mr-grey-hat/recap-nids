"""Unit tests of tools/join_labels_pack.py (standard library only), on small synthetic archives."""
import hashlib, importlib.util, io, random, tempfile, unittest, zipfile
from contextlib import redirect_stdout
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("join_labels_pack", REPO / "tools" / "join_labels_pack.py")
jl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jl)


def archive(name, payload):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_STORED) as z:
        z.writestr(f"recap_nids_labels/{name}/part-0.parquet", payload)
    return b.getvalue()


class Join(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.dl, self.out = root / "download", root / "labels"
        self.dl.mkdir()
        rng = random.Random(20261123)
        self.small = archive("A", bytes(rng.getrandbits(8) for _ in range(3000)))
        self.big = archive("B", bytes(rng.getrandbits(8) for _ in range(10000)))
        self.sums = root / "SHA256SUMS"
        self.sums.write_text(f"{hashlib.sha256(self.small).hexdigest()}  recap_nids_labels_A.zip\n"
                             f"{hashlib.sha256(self.big).hexdigest()}  recap_nids_labels_B.zip\n")
        jl.SUMS = self.sums
        (self.dl / "recap_nids_labels_A.zip").write_bytes(self.small)
        for i in range(0, len(self.big), 4096):        # pieces .001, .002, ... like split -b
            (self.dl / f"recap_nids_labels_B.zip.{i // 4096 + 1:03d}").write_bytes(self.big[i:i + 4096])

    def tearDown(self):
        self.tmp.cleanup()

    def run_tool(self, *args):
        with redirect_stdout(io.StringIO()) as o:
            jl.main([str(self.dl), *args])
        return o.getvalue()

    def test_join_verify_extract(self):
        self.run_tool("--extract", str(self.out))
        self.assertEqual((self.dl / "recap_nids_labels_B.zip").read_bytes(), self.big)
        self.assertTrue((self.out / "recap_nids_labels" / "A" / "part-0.parquet").exists())
        self.assertTrue((self.out / "recap_nids_labels" / "B" / "part-0.parquet").exists())
        self.assertIn("already joined", self.run_tool())  # a rerun does not join again

    def test_missing_piece(self):
        (self.dl / "recap_nids_labels_B.zip.002").unlink()
        with self.assertRaises(SystemExit) as e:
            self.run_tool()
        self.assertIn("recap_nids_labels_B.zip.002", str(e.exception))

    def test_corrupt_piece(self):
        p = self.dl / "recap_nids_labels_B.zip.001"
        p.write_bytes(b"x" + p.read_bytes()[1:])
        with self.assertRaises(SystemExit) as e:
            self.run_tool()
        self.assertIn("recap_nids_labels_B.zip: sha256 mismatch", str(e.exception))

    def test_remove_pieces(self):
        self.run_tool("--remove-pieces")
        self.assertEqual(list(self.dl.glob("*.zip.0*")), [])
        self.assertEqual((self.dl / "recap_nids_labels_B.zip").read_bytes(), self.big)


if __name__ == "__main__":
    unittest.main()
