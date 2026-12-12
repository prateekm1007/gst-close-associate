"""R5 WS6: citation resolution - fabricated/unknown/stale rejected, HTTPS-only,
PII redaction before provider calls, registry retrieval."""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import ai_worker


class Fake:
    name = "fake"
    def __init__(self, out):
        self.out = out
        self.seen_context = None
    def complete(self, task, context):
        self.seen_context = context
        return self.out


EXC = {"type": "MISSING_IN_2B", "invoice_no": "Z-1", "explanation": "not in 2B",
       "recommended_action": "follow up", "evidence": "books:Z-1 gstin 27AAKCS1234A1ZS mail a@b.in"}


class TestCitations(unittest.TestCase):
    def test_fabricated_citation_rejected_to_fallback(self):
        w = ai_worker.AIWorker(Fake({"explanation": "trust me", "citations": ["Section 999 imaginary"], "confidence": 0.99}))
        out = w.execute_tool("explain_exception", {"exception": EXC})
        self.assertFalse(out["accepted"])
        self.assertTrue(out["needs_human_review"])

    def test_registered_citation_accepted_internal_deferred_to_server(self):
        # Worker level: only registered legal IDs + exact extractor IDs resolve.
        # Internal evidence/exception refs are resolved server-side against the DB
        # (server._validate_ai_citations) - prefix-only acceptance is gone everywhere.
        w = ai_worker.AIWorker(Fake({"explanation": "s.16 conditions", "citations": ["gst-act-s16"], "confidence": 0.9, "next_action": "follow up"}))
        out = w.execute_tool("explain_exception", {"exception": EXC})
        self.assertTrue(out["accepted"])
        w2 = ai_worker.AIWorker(Fake({"explanation": "internal only", "citations": ["evidence:books:Z-1"], "confidence": 0.9}))
        out2 = w2.execute_tool("explain_exception", {"exception": EXC})
        self.assertFalse(out2["accepted"])  # worker cannot DB-resolve internal refs -> fallback

    def test_future_effective_source_is_stale_rejected(self):
        ai_worker.SOURCE_REGISTRY.append({"id": "future-source", "title": "Future", "publisher": "x", "effective": "2999-01-01"})
        try:
            w = ai_worker.AIWorker(Fake({"explanation": "future law", "citations": ["future-source"], "confidence": 0.95}))
            out = w.execute_tool("explain_exception", {"exception": EXC})
            self.assertFalse(out["accepted"])
        finally:
            ai_worker.SOURCE_REGISTRY.pop()

    def test_http_provider_rejected(self):
        p = ai_worker.HttpProvider(url="http://insecure.example/chat")
        with self.assertRaises(ValueError):
            p.complete("explain_exception", {})

    def test_pii_redacted_before_provider(self):
        fake = Fake(None)
        w = ai_worker.AIWorker(fake)
        w.execute_tool("explain_exception", {"exception": EXC})
        seen = str(fake.seen_context)
        self.assertNotIn("27AAKCS1234A1ZS", seen)
        self.assertNotIn("a@b.in", seen)
        self.assertIn("[GSTIN]", seen)

    def test_retrieve_rules_returns_registered_sources(self):
        hits = ai_worker.retrieve_rules("section 17 blocked credits")
        self.assertTrue(any(h["id"] == "gst-act-s17-5" for h in hits))


class TestServerCitations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import tempfile, threading
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import server as _srv
        from test_api import Client, CA, upload_verified_evidence
        cls._srv = _srv
        cls._uve = staticmethod(upload_verified_evidence)
        _tmp = tempfile.mkdtemp()
        _srv.DB_PATH = os.path.join(_tmp, "test.db")
        _srv.DATA_DIR = os.path.join(_tmp, "data")
        c = _srv.conn(); _srv.migrate(c); _srv.seed_demo(c, demo_mode=True); c.close()
        cls.srv = _srv.ThreadingHTTPServer(("127.0.0.1", 0), _srv.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ca = Client(cls.port); cls.ca.login(*CA)
        from test_api import STAFF as _STAFF
        cls.staff = Client(cls.port); cls.staff.login(*_STAFF)
        cls._orig_worker = _srv.AI_WORKER

    @classmethod
    def tearDownClass(cls):
        cls._srv.AI_WORKER = cls._orig_worker
        cls.srv.shutdown(); cls.srv.server_close()

    def test_fabricated_extractor_suffix_rejected_at_server(self):
        self._srv.AI_WORKER = ai_worker.AIWorker(Fake(
            {"explanation": "x", "citations": ["deterministic-extractor:evil.fake"], "confidence": 0.95, "next_action": "y"}))
        _, d = self.ca.call("GET", "/api/jobs/job-cl-acme-2026-11")
        exc = next(e for e in d["exceptions"] if e["status"] == "open")
        code, data = self.ca.call("POST", "/api/jobs/job-cl-acme-2026-11/ai/explain", {"exception_id": exc["id"]})
        self.assertEqual(code, 200, data)
        self.assertFalse(data["ai"]["accepted"])

    def test_tampered_evidence_doc_citation_rejected(self):
        _, d = self.ca.call("GET", "/api/jobs/job-cl-acme-2026-11")
        exc = next(e for e in d["exceptions"] if e["status"] == "open" and e["type"] == "MISSING_IN_2B")
        doc_id = self._uve(self.staff, "job-cl-acme-2026-11", exc["id"], verifier=self.ca)
        self._srv.AI_WORKER = ai_worker.AIWorker(Fake(
            {"explanation": "x", "citations": [f"evidence-doc:{doc_id}"], "confidence": 0.95, "next_action": "y"}))
        code, data = self.ca.call("POST", "/api/jobs/job-cl-acme-2026-11/ai/explain", {"exception_id": exc["id"]})
        self.assertEqual(code, 200, data)
        # worker cannot resolve evidence-doc (no DB) -> fallback accepted via server resolver path:
        # local-template fallback citations are validated server-side; tamper then re-explain
        c = self._srv.conn()
        path = c.execute("SELECT storage_path FROM evidence_documents WHERE id=?", (doc_id,)).fetchone()[0]
        c.close()
        with open(os.path.join(self._srv.DATA_DIR, path), "wb") as f:
            f.write(b"tampered-after-verification")
        # server validation of the (fallback) output must still pass via exception evidence ref;
        # directly assert the resolver rejects the tampered doc id:
        from test_api import Client as _C  # noqa
        srv = self._srv
        cc = srv.conn()
        job = dict(srv.job_or_none(cc, srv.conn().execute("SELECT * FROM users WHERE email='ca@sharmaca.in'").fetchone(), "job-cl-acme-2026-11"))
        bad = srv._validate_ai_citations(cc, "firm-sharma", job, [f"evidence-doc:{doc_id}"])
        cc.close()
        self.assertEqual(bad, f"evidence-doc:{doc_id}")


if __name__ == "__main__":
    unittest.main()
