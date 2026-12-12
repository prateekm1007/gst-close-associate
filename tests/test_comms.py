"""R2 Rule 7: consent gate, signed provider delivery, dead-lettering,
HMAC inbound webhook (dedupe + attachment validation), reply != resolution."""
import hashlib, hmac, json, os, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA

ACME = "job-cl-acme-2026-11"
VERDE = "job-cl-verde-2026-11"

captured = []
provider_mode = {"fail": False}


class FakeProvider(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        captured.append({"body": body, "sig": self.headers.get("X-Signature")})
        if provider_mode["fail"]:
            self.send_response(500); self.end_headers(); self.wfile.write(b"provider down")
        else:
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.end_headers(); self.wfile.write(b'{"id":"prov-msg-1","status":"DELIVERED"}')


class TestComms(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.provider = ThreadingHTTPServer(("127.0.0.1", 0), FakeProvider)
        cls.pport = cls.provider.server_address[1]
        threading.Thread(target=cls.provider.serve_forever, daemon=True).start()
        server.PROVIDER_URLS["whatsapp"] = f"http://127.0.0.1:{cls.pport}/send"
        server.PROVIDER_URLS["email"] = f"http://127.0.0.1:{cls.pport}/send"
        server.PROVIDER_SECRET = "provider-secret"
        server.WEBHOOK_SECRET = "webhook-secret"
        cls.ca = Client(cls.port); cls.ca.login(*CA)

    @classmethod
    def tearDownClass(cls):
        server.PROVIDER_URLS.update({"whatsapp": "", "email": ""})
        server.PROVIDER_SECRET = ""; server.WEBHOOK_SECRET = ""
        cls.provider.shutdown(); cls.provider.server_close(); cls.srv.shutdown(); cls.srv.server_close()

    def _webhook(self, payload, sign_with="webhook-secret", raw=None):
        raw = raw if raw is not None else json.dumps(payload).encode()
        sig = hmac.new(sign_with.encode(), raw, hashlib.sha256).hexdigest()
        return self.ca.call("POST", "/api/webhooks/inbound",
                            json.loads(raw), csrf=False,
                            extra_headers={"X-Webhook-Signature": sig}) \
            if raw == json.dumps(payload).encode() else (None, None)

    def test_a_consent_gate_blocks_whatsapp(self):
        code, data = self.ca.call("POST", f"/api/jobs/{VERDE}/request-documents", {"channel": "whatsapp"})
        self.assertEqual(code, 409); self.assertEqual(data.get("code"), "CONSENT_REQUIRED")

    def test_b_signed_delivery_to_provider(self):
        code, data = self.ca.call("POST", f"/api/jobs/{ACME}/request-documents", {"channel": "whatsapp"})
        self.assertEqual(code, 200, data); self.assertTrue(data["queued"]); self.assertFalse(data["delivered"])
        before = len(captured)
        code, data = self.ca.call("POST", "/api/comms/process-queue", {"limit": 5})
        self.assertEqual(code, 200, data); self.assertGreaterEqual(data["delivered"], 1)
        self.assertEqual(len(captured), before + data["delivered"])
        sent = captured[-1]
        expect = hmac.new(b"provider-secret", sent["body"], hashlib.sha256).hexdigest()
        self.assertEqual(sent["sig"], expect)
        _, detail = self.ca.call("GET", f"/api/jobs/{ACME}")
        delivered = [c for c in detail["communications"] if c["status"] == "delivered"]
        self.assertTrue(delivered); self.assertEqual(delivered[0]["provider_message_id"], "prov-msg-1")

    def test_c_webhook_valid_reply_awaiting_verification_and_duplicate(self):
        payload = {"firm_id": "firm-sharma", "job_id": ACME, "event_id": "evt-w1", "provider": "whatsapp",
                   "from_addr": "accounts@acmeretail.example",
                   "note": "Supplier confirmed; invoice attached", "evidence_ref": "evidence://inv.pdf",
                   "attachments": [{"filename": "invoice.pdf", "content_type": "application/pdf",
                                    "size_bytes": 12000, "sha256": "abc123"}]}
        raw = json.dumps(payload).encode()
        sig = hmac.new(b"webhook-secret", raw, hashlib.sha256).hexdigest()
        code, data = self._webhook(payload)
        self.assertEqual(code, 200, data); self.assertGreaterEqual(data["awaiting_verification"], 1)
        self.assertEqual(data["resolved"], 0)
        code, data = self._webhook(payload)
        self.assertEqual(code, 200); self.assertTrue(data.get("duplicate_event"))

    def test_d_webhook_bad_signature_and_bad_attachment(self):
        payload = {"firm_id": "firm-sharma", "job_id": ACME, "event_id": "evt-bad-sig", "note": "x"}
        code, _ = self._webhook(payload, sign_with="wrong-secret")
        self.assertEqual(code, 401)
        payload2 = {"firm_id": "firm-sharma", "job_id": ACME, "event_id": "evt-bad-att", "note": "x",
                    "attachments": [{"filename": "evil.exe", "content_type": "application/octet-stream", "size_bytes": 10}]}
        code, _ = self._webhook(payload2)
        self.assertEqual(code, 422)

    def test_e_dead_letter_after_max_attempts(self):
        provider_mode["fail"] = True
        try:
            code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/request-documents", {"channel": "email"})
            self.assertEqual(code, 200)
            for _ in range(3):
                self.ca.call("POST", "/api/comms/process-queue", {"limit": 5})
        finally:
            provider_mode["fail"] = False
        _, detail = self.ca.call("GET", f"/api/jobs/{VERDE}")
        dead = [c for c in detail["communications"] if c["status"] == "dead_letter"]
        self.assertTrue(dead); self.assertEqual(dead[-1]["attempts"], 3)

    def test_f_no_provider_stays_queued_honestly(self):
        saved = server.PROVIDER_URLS["whatsapp"]
        server.PROVIDER_URLS["whatsapp"] = ""
        try:
            code, _ = self.ca.call("POST", f"/api/jobs/{ACME}/request-documents", {"channel": "whatsapp"})
            self.assertEqual(code, 200)
            code, data = self.ca.call("POST", "/api/comms/process-queue", {"limit": 5})
            self.assertEqual(code, 200)
            self.assertGreaterEqual(data["skipped_no_provider"], 1)
            _, detail = self.ca.call("GET", f"/api/jobs/{ACME}")
            queued = [c for c in detail["communications"] if c["channel"] == "whatsapp" and c["status"] == "queued"]
            self.assertTrue(queued)
        finally:
            server.PROVIDER_URLS["whatsapp"] = saved


if __name__ == "__main__":
    unittest.main()
