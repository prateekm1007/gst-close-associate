"""R2 Rule 4: MFA, password reset, persistent throttling, session revocation.
Self-contained per test (N-2/T-1): tests that need the post-reset staff
password set it explicitly via _set_staff_password instead of depending on
test_2 having run first."""
import base64, hashlib, hmac, os, struct, sys, tempfile, threading, time, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF

STAFF_NEW_PW = "NewStaff@456"


def independent_totp(secret_b32, counter):
    """Test-side TOTP computed independently of server.totp_verify internals."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[off:off+4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


class TestAuthR2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = True
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ca = Client(cls.port); cls.ca.login(*CA)
        cls.staff = Client(cls.port); cls.staff.login(*STAFF)

    @classmethod
    def tearDownClass(cls):
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = False
        cls.srv.shutdown(); cls.srv.server_close()

    def _set_staff_password(self, pw):
        """Self-contained fixture (N-2): set staff password directly so tests
        needing the post-reset password do not depend on test_2 ordering."""
        c = server.conn()
        try:
            c.execute("UPDATE users SET password_hash=? WHERE email=?",
                      (server.hash_password(pw), STAFF[0]))
            c.commit()
        finally:
            c.close()

    def test_1_mfa_enroll_login_and_replay_rejection(self):
        code, data = self.staff.call("POST", "/api/auth/mfa/enroll", {})
        self.assertEqual(code, 200)
        secret = data["secret"]
        counter = int(time.time() // 30)
        # confirm with the previous window's code (accepted, consumes counter-1),
        # then log in with the current window's code (consumes counter)
        code, data = self.staff.call("POST", "/api/auth/mfa/confirm", {"code": independent_totp(secret, counter - 1)})
        self.assertEqual(code, 200, data)
        self.staff.call("POST", "/api/auth/logout", {})
        fresh = Client(self.port)
        code, data = fresh.call("POST", "/api/auth/login", {"email": STAFF[0], "password": STAFF[1]}, csrf=False)
        self.assertEqual(code, 200); self.assertTrue(data.get("mfa_required"))
        code, _ = fresh.call("GET", "/api/auth/me")
        self.assertEqual(code, 401)  # challenge issued no session
        code, _ = fresh.call("POST", "/api/auth/login",
                             {"email": STAFF[0], "password": STAFF[1], "totp": "000000"}, csrf=False)
        self.assertEqual(code, 401)
        code, data = fresh.call("POST", "/api/auth/login",
                                {"email": STAFF[0], "password": STAFF[1], "totp": independent_totp(secret, counter)}, csrf=False)
        self.assertEqual(code, 200, data)
        fresh.csrf = fresh.call("GET", "/api/auth/me")[1]["csrf_token"]
        # replaying the just-accepted code must fail
        fresh.call("POST", "/api/auth/logout", {})
        code, _ = fresh.call("POST", "/api/auth/login",
                             {"email": STAFF[0], "password": STAFF[1], "totp": independent_totp(secret, counter)}, csrf=False)
        self.assertEqual(code, 401)

    def test_2_password_reset_single_use_revokes_sessions_no_enumeration(self):
        anon = Client(self.port)
        code, data = anon.call("POST", "/api/auth/reset-request", {"email": "nobody@nowhere.in"}, csrf=False)
        self.assertEqual(code, 200); self.assertTrue(data["sent"]); self.assertNotIn("reset_token_demo", data)
        code, data = anon.call("POST", "/api/auth/reset-request", {"email": STAFF[0]}, csrf=False)
        self.assertEqual(code, 200)
        token = data["reset_token_demo"]
        # staff must MFA on login anyway; reset flow is independent of MFA state
        code, _ = anon.call("POST", "/api/auth/reset-confirm", {"token": token, "password": STAFF_NEW_PW}, csrf=False)
        self.assertEqual(code, 200)
        code, _ = anon.call("POST", "/api/auth/reset-confirm", {"token": token, "password": "Another@123"}, csrf=False)
        self.assertEqual(code, 400)  # single use
        code, _ = self.staff.call("GET", "/api/auth/me")
        self.assertEqual(code, 401)  # all prior sessions revoked

    def test_3_persistent_throttling(self):
        anon = Client(self.port)
        for _ in range(10):
            code, _ = anon.call("POST", "/api/auth/login", {"email": "brute@test.in", "password": "wrong"}, csrf=False)
            self.assertEqual(code, 401)
        code, _ = anon.call("POST", "/api/auth/login", {"email": "brute@test.in", "password": "wrong"}, csrf=False)
        self.assertEqual(code, 429)
        code, _ = anon.call("POST", "/api/auth/login", {"email": "brute@test.in", "password": "wrong"}, csrf=False)
        self.assertEqual(code, 429)  # persists (DB-backed), not a fresh window per client
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM login_attempts WHERE email='brute@test.in' AND success=0").fetchone()["n"]
        c.close()
        self.assertGreaterEqual(n, 10)

    def test_4_admin_session_revocation(self):
        # Self-contained (N-2): set the post-reset password explicitly rather
        # than depending on test_2; MFA secret/counter come from the DB.
        self._set_staff_password(STAFF_NEW_PW)
        # TOTP replay protection consumes accepted counters, so wait until the current
        # 30s counter has advanced beyond the last accepted one (test_1 consumed a future code).
        c = server.conn()
        secret = c.execute("SELECT mfa_secret FROM users WHERE email=?", (STAFF[0],)).fetchone()["mfa_secret"]
        staff_id = c.execute("SELECT id FROM users WHERE email=?", (STAFF[0],)).fetchone()["id"]
        last_counter = c.execute("SELECT mfa_last_counter FROM users WHERE email=?", (STAFF[0],)).fetchone()[0]
        c.close()
        for _ in range(80):
            if int(time.time() // 30) > last_counter:
                break
            time.sleep(0.5)
        cl = Client(self.port)
        code, data = cl.call("POST", "/api/auth/login",
                             {"email": STAFF[0], "password": STAFF_NEW_PW,
                              "totp": independent_totp(secret, int(time.time() // 30))}, csrf=False)
        self.assertEqual(code, 200, data)
        cl.csrf = cl.call("GET", "/api/auth/me")[1]["csrf_token"]
        code, data = self.ca.call("POST", "/api/admin/revoke-sessions", {"user_id": staff_id})
        self.assertEqual(code, 200, data); self.assertGreaterEqual(data["revoked"], 1)
        code, _ = cl.call("GET", "/api/auth/me")
        self.assertEqual(code, 401)


    def test_5_ca_mfa_reset_recovers_lost_authenticator(self):
        # R10 §7 (supersedes R2 behaviour): MFA reset now REQUIRES fresh step-up
        # (password + TOTP/recovery). Password-only reset must be refused.
        c = server.conn()
        staff_id = c.execute("SELECT id FROM users WHERE email=?", (STAFF[0],)).fetchone()["id"]
        ca_secret = c.execute("SELECT mfa_secret FROM users WHERE email=?", (CA[0],)).fetchone()["mfa_secret"]
        c.close()
        code, data = self.ca.call("POST", "/api/admin/reset-mfa", {"user_id": staff_id, "reason": "lost authenticator"})
        self.assertEqual(code, 403, data); self.assertEqual(data.get("code"), "STEPUP_REQUIRED")
        stepup = {"password": CA[1], "totp": server._totp_code(ca_secret, int(time.time() // 30) + 1),
                  "reason": "lost authenticator"}
        code, data = self.ca.call("POST", "/api/admin/reset-mfa", {"user_id": staff_id, **stepup})
        self.assertEqual(code, 200, data)
        # Self-contained (N-2): the login below uses the post-reset password;
        # set it explicitly instead of depending on test_2 having run first.
        self._set_staff_password(STAFF_NEW_PW)
        cl = Client(self.port)
        code, data = cl.call("POST", "/api/auth/login", {"email": STAFF[0], "password": STAFF_NEW_PW}, csrf=False)
        self.assertEqual(code, 200, data)
        self.assertNotIn("mfa_required", data)


if __name__ == "__main__":
    unittest.main()
