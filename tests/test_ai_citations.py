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


if __name__ == "__main__":
    unittest.main()
