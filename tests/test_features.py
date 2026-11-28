"""Unit tests of the feature value gate (stages/features.py). They need duckdb and pyyaml (environment.yml) and are skipped without them."""
import importlib.util, sys, unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
HAVE = all(importlib.util.find_spec(m) for m in ("duckdb", "yaml"))


def load_features():
    spec = importlib.util.spec_from_file_location("features_stage", REPO / "stages" / "features.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


FEATS = [{"name": "src2dst_syn_count", "dtype": "int64"}, {"name": "bidirectional_bytes", "dtype": "int64"},
         {"name": "src2dst_mean_ps", "dtype": "double"}]


@unittest.skipUnless(HAVE, "needs duckdb and pyyaml")
class ValueGate(unittest.TestCase):
    def setUp(self):
        import duckdb
        self.f = load_features()
        self.con = duckdb.connect()

    def view(self, rows):
        self.con.execute("CREATE OR REPLACE TABLE t (src2dst_syn_count BIGINT, bidirectional_bytes BIGINT, src2dst_mean_ps DOUBLE)")
        if rows:
            self.con.executemany("INSERT INTO t VALUES (?, ?, ?)", rows)

    def test_flag_null_in_every_row(self):
        # A run whose flows are all non-TCP: the flag count is NULL everywhere; the gate must count, not fail.
        self.view([(None, 120, 60.0), (None, 80, 40.0)])
        bad, nulls = self.f.value_counts(self.con, "t", FEATS)
        self.assertEqual(bad, {})
        self.assertEqual(nulls, {"src2dst_syn_count": 2})

    def test_violations_counted(self):
        self.view([(1, -5, float("nan")), (0, 10, float("inf")), (None, 3, -1.0)])
        bad, nulls = self.f.value_counts(self.con, "t", FEATS)
        self.assertEqual(bad, {"neg_bidirectional_bytes": 1, "neg_src2dst_mean_ps": 1, "nonfinite_src2dst_mean_ps": 2})
        self.assertEqual(nulls, {"src2dst_syn_count": 1})

    def test_no_rows(self):
        self.view([])
        self.assertEqual(self.f.value_counts(self.con, "t", FEATS), ({}, {}))


if __name__ == "__main__":
    unittest.main()
