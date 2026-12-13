"""Gate 2 (Round 8): legacy pwreset migration must be bound to a genuine
password_resets record + recipient, never to a caller-controlled event
prefix. Forged markers stay ordinary; genuine legacy rows migrate and
dispatch; tampered payloads stay ordinary; dispatcher binds firm+recipient."""
import json, os, secrets, sys, tempfile, threading, unittest
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF

captured = []


class FakeProvider(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        captured.append({"body": body})
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(b'{"id":"p1","status":"DELIVERED"}')


class TestCorrective10Gate2(unittest.TestCase):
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

    def _staff_id(self):
        c = server.conn()
        try:
            return c.execute("SELECT id FROM users WHERE email=?", (STAFF[0],)).fetchone()["id"]
        finally:
            c.close()

    def _insert_comm(self, cid, firm, job_id, channel, to_addr, body, event_id, msg_type="message"):
        c = server.conn()
        try:
            c.execute("INSERT INTO communications(id,firm_id,job_id,channel,to_addr,subject,body,status,event_id,direction,attempts,msg_type,created_at)"
                      " VALUES(?,?,?,?,?,?,?,?,?,'out',0,?,datetime('now'))",
                      (cid, firm, job_id, channel, to_addr, "subject", body, "queued", event_id, msg_type))
            c.commit()
        finally:
            c.close()

    def _insert_reset(self, token, user_id):
        c = server.conn()
        try:
            expires = (server.utcnow() + timedelta(minutes=30)).strftime("%Y-%m-%d %H:%M:%S")
            c.execute("INSERT INTO password_resets(token_hash,user_id,expires_at,used_at,ip,created_at) VALUES(?,?,?,?,?,datetime('now'))",
                      (server.sha256_hex(token), user_id, expires, "", "127.0.0.1"))
            c.commit()
        finally:
            c.close()

    def _msg_type(self, cid):
        c = server.conn()
        try:
            r = c.execute("SELECT msg_type,status,last_error FROM communications WHERE id=?", (cid,)).fetchone()
            return r["msg_type"], r["status"], r["last_error"]
        finally:
            c.close()

    def _migrate(self):
        c = server.conn()
        try:
            server.migrate(c)
        finally:
            c.close()

    def test_a_forged_legacy_pwreset_stays_ordinary_and_delivers_verbatim(self):
        self._insert_comm("comm-forge-1", "firm-sharma", "job-cl-acme-2026-11", "whatsapp",
                          "+91 98200 11111", "Reference ENC1:forged-literal-token please",
                          "pwreset:deadbeefdeadbeef")
        self._migrate()
        msg_type, status, _ = self._msg_type("comm-forge-1")
        self.assertEqual(msg_type, "message")  # marker alone never promotes
        before = len(captured)
        c = server.conn(); server.dispatch_communications_once(c); c.close()
        wires = [x["body"] for x in captured[before:]]
        self.assertTrue(any(b"ENC1:forged-literal-token" in w for w in wires))  # verbatim ordinary delivery
        self.assertFalse(any(b"forged-literal-token" in w and b"single-use password reset token" in w for w in wires))
        msg_type, status, _ = self._msg_type("comm-forge-1")
        self.assertIn(status, ("delivered", "provider_accepted"))
        self.assertEqual(msg_type, "message")

    def test_b_genuine_legacy_reset_migrates_and_dispatches(self):
        token = secrets.token_urlsafe(32)
        self._insert_reset(token, self._staff_id())
        body = server._encrypt_reset_payload(token)
        self.assertIsNotNone(body)
        self._insert_comm("comm-genuine-1", "firm-sharma", "", "email", STAFF[0], body,
                          f"pwreset:{server.sha256_hex(token)[:16]}")
        self._migrate()
        msg_type, status, _ = self._msg_type("comm-genuine-1")
        self.assertEqual(msg_type, "password_reset")  # genuine link promoted
        before = len(captured)
        c = server.conn(); server.dispatch_communications_once(c); c.close()
        wires = [x["body"].decode("utf-8", "replace") for x in captured[before:]]
        self.assertTrue(any(token in w for w in wires), wires)  # decrypted in memory at dispatch
        msg_type, status, _ = self._msg_type("comm-genuine-1")
        self.assertIn(status, ("delivered", "provider_accepted"))

    def test_c_tampered_legacy_payload_stays_ordinary(self):
        token_real = secrets.token_urlsafe(32)
        token_other = secrets.token_urlsafe(32)
        self._insert_reset(token_real, self._staff_id())
        body = server._encrypt_reset_payload(token_other)  # decryptable but WRONG token
        self._insert_comm("comm-tamper-1", "firm-sharma", "", "email", STAFF[0], body,
                          f"pwreset:{server.sha256_hex(token_real)[:16]}")
        self._migrate()
        msg_type, status, _ = self._msg_type("comm-tamper-1")
        self.assertEqual(msg_type, "message")  # full payload verification failed -> never promoted
        before = len(captured)
        c = server.conn(); server.dispatch_communications_once(c); c.close()
        wires = [x["body"].decode("utf-8", "replace") for x in captured[before:]]
        # ordinary delivery of the ciphertext body; neither token ever sent in clear
        self.assertFalse(any(token_real in w or token_other in w for w in wires))

    def test_d_dispatcher_refuses_unbound_recipient(self):
        token = secrets.token_urlsafe(32)
        self._insert_reset(token, self._staff_id())
        body = server._encrypt_reset_payload(token)
        # directly forged password_reset row: right firm, WRONG recipient
        self._insert_comm("comm-unbound-1", "firm-sharma", "", "email", "other@x.in", body,
                          f"pwreset:{server.sha256_hex(token)[:16]}", msg_type="password_reset")
        before = len(captured)
        c = server.conn(); server.dispatch_communications_once(c); c.close()
        wires = [x["body"].decode("utf-8", "replace") for x in captured[before:]]
        self.assertFalse(any(token in w for w in wires))  # token never delivered
        _, status, last_error = self._msg_type("comm-unbound-1")
        self.assertIn(status, ("failed", "dead_letter"))
        self.assertIn("unbound", last_error)


if __name__ == "__main__":
    unittest.main()
