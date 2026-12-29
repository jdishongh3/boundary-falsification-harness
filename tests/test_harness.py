import tempfile
import unittest
from pathlib import Path
from boundary_falsification.polydispersity_assay import main, simulate_compaction_regimes, verify_trace_ledger


class TestBoundaryFalsificationHarness(unittest.TestCase):
    def test_five_regimes_and_ratchet(self) -> None:
        res = simulate_compaction_regimes()
        self.assertTrue(res["ostwald_shadow_price"]["monolith_exceeds_polydisperse"])
        self.assertTrue(res["fenced_gateway"]["stale_worker_rejected"])
        for row in res["crowding_sweep"]:
            self.assertEqual(row["regime_dh_predicate_survival"], 1.0)
            self.assertTrue(row["same_cardinality_replay_blocked"])

    def test_ledger_and_sarif_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trace_p = Path(tmp) / "trace_v8.jsonl"
            sarif_p = Path(tmp) / "gate.sarif"
            rc = main(["--self-test", "--out", str(trace_p), "--sarif", str(sarif_p)])
            self.assertEqual(rc, 0)
            self.assertTrue(verify_trace_ledger(trace_p))
            self.assertTrue(sarif_p.exists())


if __name__ == "__main__":
    unittest.main()
