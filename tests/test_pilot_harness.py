"""R2 Rule 9: pilot metric definitions (hand-checked) + synthetic harness smoke.
The harness smoke asserts SYNTHETIC labelling only - it is not pilot evidence."""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pilot_harness


class TestPilotMetrics(unittest.TestCase):
    def test_metrics_hand_calculated(self):
        m = pilot_harness.compute_metrics(tp=2, fp=1, fn=1, interventions=9, workflows=3,
                                          reviewer_minutes=90, extraction_correct=3, extraction_total=4,
                                          completed=3, total_workflows=3, failures=2, recoveries=1, total_seconds=30.0)
        self.assertAlmostEqual(m["exception_precision"], 2 / 3)
        self.assertAlmostEqual(m["exception_recall"], 2 / 3)
        self.assertEqual(m["human_interventions_per_client_period"], 3.0)
        self.assertEqual(m["avg_reviewer_minutes_per_client_period"], 30.0)
        self.assertEqual(m["extraction_accuracy"], 0.75)
        self.assertEqual(m["workflow_completion_rate"], 1.0)
        self.assertEqual(m["recovery_rate"], 0.5)
        self.assertEqual(m["avg_seconds_per_workflow"], 10.0)

    def test_synthetic_run_is_labelled_and_completes(self):
        tmp = tempfile.mkdtemp()
        report = pilot_harness.run_synthetic(out_path=os.path.join(tmp, "r.json"), workdir=tmp)
        self.assertIn("SYNTHETIC", report["dataset_label"])
        self.assertFalse(report["phase7_complete"])
        self.assertEqual(report["aggregate"]["workflow_completion_rate"], 1.0)
        self.assertEqual(len(report["scenarios"]), 3)
        # R9 WS9: no proxy-derived reviewer fields anywhere; measured fields present and separate
        self.assertIsNone(report["estimated_time_saved"])
        for s in report["scenarios"]:
            self.assertNotIn("reviewer_minutes", s)
            self.assertIn("audit_gap_proxy_minutes", s)
            self.assertIn("measured_staff_active_seconds", s)
            self.assertIn("measured_ca_review_seconds", s)
        self.assertNotIn("minutes", report["totals"])
        self.assertIn("audit_gap_proxy_minutes", report["totals"])
        # measured CA time aggregate is derived from explicit timing, not the proxy:
        _ca_secs = sum(s["measured_ca_review_seconds"] for s in report["scenarios"])
        self.assertAlmostEqual(report["aggregate"]["measured_ca_review_seconds_total"], _ca_secs, places=6)


if __name__ == "__main__":
    unittest.main()
