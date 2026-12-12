"""R3 s.17: bounded AI worker - allowlist, validation, confidence gating, audit."""
import os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
import ai_worker
from test_api import Client, CA

ACME = "job-cl-acme-2026-11"


class FakeProvider:
    name = "fake-test"
    def __init__(self, out):
        self.out = out
    def complete(self, task, context):
        return self.out


class TestAIWorkerUnit(unittest.TestCase):
    def test_tool_allowlist_blocks_financial_actions(self):
        w = ai_worker.AIWorker(ai_worker.LocalTemplateProvider())
        for tool in ("approve", "resolve_exception", "record_filing", "submit_return"):
            with self.assertRaises(PermissionError):
                w.execute_tool(tool, {})

    def test_low_confidence_and_missing_citations_fallback(self):
        exc = {"type": "MISSING_IN_2B", "invoice_no": "Z-1", "explanation": "not in 2B",
               "recommended_action": "follow up", "evidence": "books:Z-1"}
        w = ai_worker.AIWorker(FakeProvider({"explanation": "maybe something", "citations": ["gst-act-s16"], "confidence": 0.3, "next_action": "wait"}))
        out = w.execute_tool("explain_exception", {"exception": exc})
        self.assertTrue(out["accepted"]); self.assertTrue(out["needs_human_review"])
        w2 = ai_worker.AIWorker(FakeProvider({"explanation": "no citations here", "citations": [], "confidence": 0.99}))
        out2 = w2.execute_tool("explain_exception", {"exception": exc})
        self.assertFalse(out2["accepted"]); self.assertTrue(out2["needs_human_review"])
        self.assertIn("not in 2B", out2["explanation"])  # deterministic fallback retained

    def test_local_provider_cites_evidence_and_rule(self):
        exc = {"type": "MISSING_IN_2B", "invoice_no": "Z-1", "explanation": "not in 2B",
               "recommended_action": "follow up", "evidence": "books:Z-1 vs gstr2b:absent"}
        out = ai_worker.AIWorker(ai_worker.LocalTemplateProvider()).execute_tool("explain_exception", {"exception": exc})
        self.assertTrue(out["accepted"])
        self.assertTrue(any("evidence:" in c for c in out["citations"]))
        self.assertTrue(any("16" in c for c in out["citations"]))


class TestAIIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ca = Client(cls.port); cls.ca.login(*CA)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def test_reconciliation_records_ai_decisions_and_explanations(self):
        _, d = self.ca.call("GET", f"/api/jobs/{ACME}")
        explained = [e for e in d["exceptions"] if e["status"] == "open" and e.get("ai_explanation")]
        self.assertTrue(explained)
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM ai_decisions WHERE job_id=?", (ACME,)).fetchone()["n"]
        c.close()
        self.assertGreaterEqual(n, 1)
        # on-demand endpoint returns structured output and records another decision
        e = explained[0]
        code, data = self.ca.call("POST", f"/api/jobs/{ACME}/ai/explain", {"exception_id": e["id"]})
        self.assertEqual(code, 200, data)
        self.assertIn("citations", data["ai"])
        self.assertEqual(data["ai"]["provider"], "local-template")


if __name__ == "__main__":
    unittest.main()
