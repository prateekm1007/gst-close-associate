"""Codex findings at 23b576c: retention recheck race, GSTIN case-insensitive
redaction, ENC1 gating to reset messages, recovery-code invalidation on MFA reset."""
import json, os, sys, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import ai_worker
import server
from test_api import Client, CA, STAFF


class TestGstinCaseUnit(unittest.TestCase):
    def test_lowercase_gstin_redacted_and_fields(self):
        out = ai_worker.redact_pii("supplier 27aakcs1234a1zs reported tax")
        self.assertNotIn("27aakcs1234a1zs", out)
        self.assertIn("[GSTIN]", out)
        self.assertEqual(ai_worker.redact_pii({"supplier_gstin": "27AAKCS1234A1ZS"})["supplier_gstin"], "[REDACTED_FIELD]")
        self.assertEqual(ai_worker.redact_pii({"recipient_gstin": "29AAKCB9012C3ZR"})["recipient_gstin"], "[REDACTED_FIELD]")


captured = []


class FakeProvider(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        captured.append({"body": body})
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(b'{"id":"p1","status":"DELIVERED"}')


class TestCorrective7API(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.DATA_DIR = os.path.join(cls.tmp, "data")
        cls._saved = {
            "GST_RESET_ENCRYPTION_KEY": os.environ.get("GST_RESET_ENCRYPTION_KEY"),
            "PROVIDER_SECRET": server.PROVIDER_SECRET,
            "RESET_TOKEN_EXPOSED_FOR_TESTS": server.RESET_TOKEN_EXPOSED_FOR_TESTS,
            "PRODUCTION_MODE": server.PRODUCTION_MODE,
            "urls": dict(server.PROVIDER_URLS),
        }
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = False
        server.PROVIDER_SECRET = "provider-secret"
        server.PRODUCTION_MODE = False
        os.environ["GST_RESET_ENCRYPTION_KEY"] = "00112233445566778899aabbccddeeff" * 2
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.provider = ThreadingHTTPServer(("127.0.0.1", 0), FakeProvider)
        cls.pport = cls.provider.server_address[1]
        threading.Thread(target=cls.provider.serve_forever, daemon=True).start()
        server.PROVIDER_URLS["email"] = f"http://127.0.0.1:{cls.pport}/send"
        server.PROVIDER_URLS["whatsapp"] = f"http://127.0.0.1:{cls.pport}/send"
        cls.ca = Client(cls.port); cls.ca.login(*CA)
        cls.staff = Client(cls.port); cls.staff.login(*STAFF)

    @classmethod
    def tearDownClass(cls):
        server.PROVIDER_URLS.update(cls._saved["urls"])
        server.PROVIDER_SECRET = cls._saved["PROVIDER_SECRET"]
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = cls._saved["RESET_TOKEN_EXPOSED_FOR_TESTS"]
        server.PRODUCTION_MODE = cls._saved["PRODUCTION_MODE"]
        if cls._saved["GST_RESET_ENCRYPTION_KEY"] is None:
            os.environ.pop("GST_RESET_ENCRYPTION_KEY", None)
        else:
            os.environ["GST_RESET_ENCRYPTION_KEY"] = cls._saved["GST_RESET_ENCRYPTION_KEY"]
        cls.provider.shutdown(); cls.provider.server_close()
        cls.srv.shutdown(); cls.srv.server_close()

    def _secret(self, email):
        c = server.conn()
        row = c.execute("SELECT mfa_secret FROM users WHERE email=?", (email,)).fetchone()
        c.close()
        return row["mfa_secret"]

    def test_a_retention_recheck_preserves_evidence_on_extension(self):
        # Closed deletable job + expired evidence; simulate a statutory extension
        # landing after the sweep's deletable cache is built (recheck must save it).
        c = server.conn()
        c.execute("INSERT INTO clients(id,firm_id,name,gstin,state_code,contact_email,active)"
                  " VALUES('cl-c7-ret','firm-sharma','Ret7','27AABCZ7777G1Z7','27','r@x.in',1)")
        c.execute("INSERT INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                  " VALUES('job-c7-ret','firm-sharma','cl-c7-ret','2010-01','closed','2010-01-28',datetime('now'))")
        rel = os.path.join("evidence", "c7-ev.txt")
        full = os.path.join(server.DATA_DIR, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(b"protected evidence bytes")
        import hashlib
        c.execute("INSERT INTO evidence_documents(id,firm_id,client_id,job_id,filename,content_type,size_bytes,sha256,storage_path,uploaded_by,retention_until,created_at)"
                  " VALUES('ev-c7-ret','firm-sharma','cl-c7-ret','job-c7-ret','e.txt','text/plain',24,?,?,'t','2020-01-01',datetime('now'))",
                  (hashlib.sha256(b"protected evidence bytes").hexdigest(), rel))
        c.commit(); c.close()
        real = server._job_deletable
        calls = {"n": 0}
        def flaky(c_, job):
            calls["n"] += 1
            if calls["n"] == 1:
                return True  # cache build: deletable
            return False      # recheck: extension landed -> protected
        server._job_deletable = flaky
        try:
            c = server.conn(); out = server.retention_sweep(c); c.close()
        finally:
            server._job_deletable = real
        self.assertTrue(os.path.exists(full))  # evidence bytes survive
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM evidence_documents WHERE id='ev-c7-ret'").fetchone()["n"]
        c.close()
        self.assertEqual(n, 1)

    def test_b_enc1_literal_in_ordinary_message_delivered_verbatim(self):
        job = "job-cl-acme-2026-11"
        code, data = self.ca.call("POST", f"/api/jobs/{job}/request-documents",
                                  {"channel": "whatsapp", "message": "Please quote reference ENC1:not-a-token please"})
        self.assertEqual(code, 200, data)
        before = len(captured)
        c = server.conn(); server.dispatch_communications_once(c); c.close()
        mine = [json.loads(x["body"]) for x in captured[before:] if "ENC1:not-a-token" in x["body"].decode(errors="ignore")]
        self.assertGreaterEqual(len(mine), 1)  # delivered normally, not dead-lettered by decrypt gate
        c = server.conn()
        row = c.execute("SELECT status FROM communications WHERE job_id=? AND body LIKE '%ENC1:not-a-token%' ORDER BY created_at DESC LIMIT 1", (job,)).fetchone()
        c.close()
        self.assertIn(row["status"], ("delivered", "provider_accepted"))

    def test_c_mfa_reset_invalidates_recovery_codes(self):
        # target staff user with an unused recovery code
        c = server.conn()
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash) VALUES('u-c7-staff','firm-sharma','c7staff@sharmaca.in','S','staff',?)",
                  (server.hash_password("StaffPw@12345"),))
        c.execute("INSERT INTO mfa_recovery_codes(id,user_id,code_hash,used_at,created_at) VALUES('rc-c7-1','u-c7-staff',?, '',datetime('now'))",
                  (server.sha256_hex("OLD-RECOVERY-CODE"),))
        c.commit(); c.close()
        code, data = self.ca.call("POST", "/api/admin/reset-mfa",
                                  {"user_id": "u-c7-staff", "reason": "lost authenticator",
                                   "password": CA[1],
                                   "totp": server._totp_code(self._secret(CA[0]), int(time.time() // 30) + 1)})
        self.assertEqual(code, 200, data)
        c = server.conn()
        row = c.execute("SELECT used_at FROM mfa_recovery_codes WHERE id='rc-c7-1'").fetchone()
        c.close()
        self.assertTrue(row["used_at"])  # pre-reset code invalidated


if __name__ == "__main__":
    unittest.main()
