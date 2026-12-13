"""Round-7 priorities: retention race-safety (two-connection serialization,
fs failure + crash recovery), server-controlled reset classification
(spoofing), webhook-secret migration, recovery-code replay, parallel throttle."""
import base64, hashlib, json, os, sqlite3, sys, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF, valid_pdf_bytes

MH = "27AAKCS1234A1ZS"
SECRET_B32 = "JBSWY3DPEHPK3PXP"


def _wait_next_window():
    cur = int(time.time() // 30)
    while int(time.time() // 30) == cur:
        time.sleep(0.3)


captured = []


class FakeProvider(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        captured.append({"body": body})
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(b'{"id":"p1","status":"DELIVERED"}')


class TestCorrective8API(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.DATA_DIR = os.path.join(cls.tmp, "data")
        cls._saved = {
            "GST_RESET_ENCRYPTION_KEY": os.environ.get("GST_RESET_ENCRYPTION_KEY"),
            "GST_WEBHOOK_SECRET_ENCRYPTION_KEY": os.environ.get("GST_WEBHOOK_SECRET_ENCRYPTION_KEY"),
            "WEBHOOK_SECRET": server.WEBHOOK_SECRET,
            "PROVIDER_SECRET": server.PROVIDER_SECRET,
            "RESET_TOKEN_EXPOSED_FOR_TESTS": server.RESET_TOKEN_EXPOSED_FOR_TESTS,
            "PRODUCTION_MODE": server.PRODUCTION_MODE,
            "urls": dict(server.PROVIDER_URLS),
        }
        server.WEBHOOK_SECRET = "global-secret"
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = False
        server.PROVIDER_SECRET = "provider-secret"
        server.PRODUCTION_MODE = False
        os.environ["GST_RESET_ENCRYPTION_KEY"] = "00112233445566778899aabbccddeeff" * 2
        os.environ.pop("GST_WEBHOOK_SECRET_ENCRYPTION_KEY", None)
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
        cls.ca2 = Client(cls.port); cls.ca2.login("ca2@sharmaca.in", "SharmaCA2@123")

    @classmethod
    def tearDownClass(cls):
        server.PROVIDER_URLS.update(cls._saved["urls"])
        server.PROVIDER_SECRET = cls._saved["PROVIDER_SECRET"]
        server.WEBHOOK_SECRET = cls._saved["WEBHOOK_SECRET"]
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = cls._saved["RESET_TOKEN_EXPOSED_FOR_TESTS"]
        server.PRODUCTION_MODE = cls._saved["PRODUCTION_MODE"]
        for k in ("GST_RESET_ENCRYPTION_KEY", "GST_WEBHOOK_SECRET_ENCRYPTION_KEY"):
            if cls._saved[k] is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = cls._saved[k]
        cls.provider.shutdown(); cls.provider.server_close()
        cls.srv.shutdown(); cls.srv.server_close()

    def _secret(self, email):
        c = server.conn()
        row = c.execute("SELECT mfa_secret FROM users WHERE email=?", (email,)).fetchone()
        c.close()
        return row["mfa_secret"]

    def _stepup(self, email, pw):
        return {"password": pw, "totp": server._totp_code(self._secret(email), int(time.time() // 30) + 1)}

    def _mk_retention_job(self, cid, jid, period="2010-01", ev_id=None):
        ev_id = ev_id or f"ev-{jid}"
        c = server.conn()
        c.execute("INSERT INTO clients(id,firm_id,name,gstin,state_code,contact_email,active)"
                  " VALUES(?,?,?,?,?,'x@example.in',1)", (cid, "firm-sharma", cid, "27AABCZ8888H1Z8", "27"))
        c.execute("INSERT INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                  " VALUES(?,?,?,?,?,'2010-01-28',datetime('now'))", (jid, "firm-sharma", cid, period, "closed"))
        rel = os.path.join("evidence", f"{ev_id}.txt")
        full = os.path.join(server.DATA_DIR, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        data = b"retention race evidence bytes"
        with open(full, "wb") as f:
            f.write(data)
        c.execute("INSERT INTO evidence_documents(id,firm_id,client_id,job_id,filename,content_type,size_bytes,sha256,storage_path,uploaded_by,retention_until,created_at)"
                  " VALUES(?,?,?,?,?,?,?,?,?,?, '2020-01-01',datetime('now'))",
                  (ev_id, "firm-sharma", cid, jid, "e.txt", "text/plain", len(data),
                   hashlib.sha256(data).hexdigest(), rel, "test"))
        c.commit(); c.close()
        return ev_id, full

    # -- P0: extension wins (recheck under lock sees it) ------------------------------
    def test_a_extension_after_cache_preserves_evidence(self):
        _ev, full = self._mk_retention_job("cl-race-a", "job-race-a")
        real = server._job_deletable
        calls = {"n": 0}
        def wrapped(c_, job):
            calls["n"] += 1
            if calls["n"] == 2:
                # statutory extension lands after cache, before recheck delete
                c_.execute("INSERT INTO statutory_dates(id,firm_id,client_id,fy_start,kind,date_value,created_by,created_at)"
                           " VALUES('sd-race-a','firm-sharma','cl-race-a',2009,'proceedings_disposal','2099-01-01','test',datetime('now'))"
                           " ON CONFLICT(client_id,fy_start,kind) DO UPDATE SET date_value='2099-01-01'")
            return real(c_, job)
        server._job_deletable = wrapped
        try:
            c = server.conn(); server.retention_sweep(c); c.close()
        finally:
            server._job_deletable = real
        self.assertTrue(os.path.exists(full))
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM evidence_documents WHERE id=?", (_ev,)).fetchone()["n"]
        j = c.execute("SELECT COUNT(*) n FROM jobs WHERE id='job-race-a'").fetchone()["n"]
        c.close()
        self.assertEqual((n, j), (1, 1))  # both survive: extension won

    def test_b_deletion_wins_extension_after_is_prospective_only(self):
        _ev, full = self._mk_retention_job("cl-race-b", "job-race-b")
        c = server.conn(); server.retention_sweep(c); c.close()
        self.assertFalse(os.path.exists(full))
        c = server.conn()
        self.assertEqual(c.execute("SELECT COUNT(*) n FROM jobs WHERE id='job-race-b'").fetchone()["n"], 0)
        c.close()
        # later extension is recorded for remaining records; purged job stays deleted
        c = server.conn()
        c.execute("INSERT INTO statutory_dates(id,firm_id,client_id,fy_start,kind,date_value,created_by,created_at)"
                  " VALUES('sd-race-b','firm-sharma','cl-race-b',2009,'proceedings_disposal','2099-01-01','api',datetime('now'))")
        c.commit(); c.close()
        c = server.conn()
        self.assertEqual(c.execute("SELECT COUNT(*) n FROM jobs WHERE id='job-race-b'").fetchone()["n"], 0)
        c.close()

    def test_c_statutory_write_serializes_behind_sweep_lock(self):
        # conn1 holds BEGIN IMMEDIATE (sweep phase); API statutory POST must block
        # until release, then succeed — writes serialize across connections.
        _ev, _full = self._mk_retention_job("cl-race-c", "job-race-c")
        cid, job = "cl-race-c", "job-race-c"
        holder = server.conn()
        holder.execute("BEGIN IMMEDIATE")
        holder.execute("UPDATE jobs SET status=status WHERE id=?", (job,))
        result = {}
        def _post():
            # evidence uploaded before lock test (documented in _upload below is done pre-lock)
            result["code"], result["data"] = self.ca.call(
                "POST", f"/api/clients/{cid}/statutory-dates",
                {"kind": "annual_return_due", "fy_start": 2009, "date": "2020-06-01",
                 "reason": "serialization probe", "evidence_ref": result.get("doc"),
                 **self._stepup(CA[0], CA[1])})
        # upload+review evidence BEFORE taking the lock (needs API access)
        code, up = self.ca2.call("POST", f"/api/jobs/{job}/evidence/upload",
                                 {"filename": "sd.pdf", "content_type": "application/pdf",
                                  "content_base64": base64.b64encode(valid_pdf_bytes()).decode(),
                                  "purpose": "STATUTORY_DATE", "fy_start": 2009, "date_value": "2020-06-01"})
        # may be 201 (job has no books invoice -> client-level path)
        self.assertEqual(code, 201, up)
        doc_id = up["evidence_id"]
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{doc_id}/verify", {})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{doc_id}/substantive-verify",
                               {"attestation": "Reviewed statutory due-date evidence"})
        self.assertEqual(code, 200)
        result["doc"] = doc_id
        t = threading.Thread(target=_post)
        t.start()
        time.sleep(2.0)
        self.assertTrue(t.is_alive())  # blocked behind holder's write lock (busy_timeout 5s)
        holder.rollback(); holder.close()
        t.join(30)
        self.assertEqual(result.get("code"), 201, result)

    def test_d_fs_failure_intent_failed_row_intact_then_retry(self):
        _ev, full = self._mk_retention_job("cl-race-d", "job-race-d")
        real_unlink = os.unlink
        def boom(*a, **k):
            raise OSError("simulated unlink failure")
        server.os.unlink = boom
        try:
            c = server.conn(); server.retention_sweep(c); c.close()
        finally:
            server.os.unlink = real_unlink
        self.assertTrue(os.path.exists(full))
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM evidence_documents WHERE id=?", (_ev,)).fetchone()["n"]
        intent = c.execute("SELECT phase,error FROM deletion_intents WHERE evidence_id=? ORDER BY created_at DESC LIMIT 1", (_ev,)).fetchone()
        c.close()
        self.assertEqual(n, 1)  # DB row intact on fs failure
        self.assertEqual(intent["phase"], "failed")
        # retry via next sweep recovery deletes it
        c = server.conn(); server.retention_sweep(c); c.close()
        self.assertFalse(os.path.exists(full))
        c = server.conn()
        n2 = c.execute("SELECT COUNT(*) n FROM evidence_documents WHERE id=?", (_ev,)).fetchone()["n"]
        phase = c.execute("SELECT phase FROM deletion_intents WHERE evidence_id=? ORDER BY created_at DESC LIMIT 1", (_ev,)).fetchone()["phase"]
        c.close()
        self.assertEqual(n2, 0)
        self.assertEqual(phase, "done")

    def test_e_crash_after_unlink_recovers_row_delete(self):
        _ev, full = self._mk_retention_job("cl-race-e", "job-race-e")
        # simulate crash: intent pending_file committed, file already unlinked, row still present
        c = server.conn()
        c.execute("INSERT INTO deletion_intents(id,firm_id,job_id,evidence_id,phase,error,created_at,updated_at)"
                  " VALUES('intent-crash-e','firm-sharma','job-race-e',?,'pending_file','',datetime('now'),datetime('now'))", (_ev,))
        c.commit(); c.close()
        os.unlink(full)
        c = server.conn(); server.retention_sweep(c); c.close()
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM evidence_documents WHERE id=?", (_ev,)).fetchone()["n"]
        phase = c.execute("SELECT phase FROM deletion_intents WHERE id='intent-crash-e'").fetchone()["phase"]
        c.close()
        self.assertEqual(n, 0)
        self.assertEqual(phase, "done")

    # -- P1 spoofing ----------------------------------------------------------------------
    def test_f_spoofed_pwreset_key_and_body_key_delivered_verbatim(self):
        job = "job-cl-acme-2026-11"
        for kwargs in ({"extra_headers": {"Idempotency-Key": "pwreset:spoof-1"}},
                       {"body_key": True}):
            before = len(captured)
            body = {"channel": "whatsapp", "message": "Reference ENC1:spoofed-token-text please"}
            headers = {}
            if kwargs.get("extra_headers"):
                headers = kwargs["extra_headers"]
            else:
                body["idempotency_key"] = "pwreset:spoof-2"
            code, data = self.ca.call("POST", f"/api/jobs/{job}/request-documents", body,
                                      extra_headers=headers or None)
            self.assertEqual(code, 200, data)
            c = server.conn(); server.dispatch_communications_once(c); c.close()
            mine = [x for x in captured[before:] if b"ENC1:spoofed-token-text" in x["body"]]
            self.assertGreaterEqual(len(mine), 1)  # delivered verbatim, not routed to token lookup
            c = server.conn()
            row = c.execute("SELECT status,msg_type FROM communications WHERE job_id=? AND body LIKE '%ENC1:spoofed%' ORDER BY created_at DESC LIMIT 1", (job,)).fetchone()
            c.close()
            self.assertIn(row["status"], ("delivered", "provider_accepted"))
            self.assertEqual(row["msg_type"], "message")

    # -- P1 webhook migration -----------------------------------------------------------------
    def test_g_webhook_migration_and_wrong_key_fails_closed(self):
        os.environ["GST_WEBHOOK_SECRET_ENCRYPTION_KEY"] = "11223344556677889900112233445566" * 2
        try:
            c = server.conn()
            c.execute("INSERT INTO firm_webhook_secrets(firm_id,secret_text,created_at,revoked_at) VALUES('firm-mig','legacy-plain-secret',datetime('now'),'')")
            c.execute("INSERT INTO firm_webhook_secrets(firm_id,secret_text,created_at,revoked_at) VALUES('firm-mig-rev','old-secret',datetime('now'),datetime('now'))")
            c.commit(); c.close()
            _mc = server.conn()
            try:
                n = server._migrate_webhook_secrets(_mc)
            finally:
                _mc.close()
            self.assertGreaterEqual(n, 1)
            c = server.conn()
            row = c.execute("SELECT secret_text,revoked_at FROM firm_webhook_secrets WHERE firm_id='firm-mig'").fetchone()
            rev = c.execute("SELECT secret_text,revoked_at FROM firm_webhook_secrets WHERE firm_id='firm-mig-rev'").fetchone()
            h = object.__new__(server.Handler)
            self.assertTrue(row["secret_text"].startswith("enc1:"))
            self.assertEqual(h._resolve_webhook_secret(c, "firm-mig"), "legacy-plain-secret")
            self.assertEqual(h._resolve_webhook_secret(c, "firm-mig-rev"), "")  # tombstone preserved
            # wrong key fails closed
            os.environ["GST_WEBHOOK_SECRET_ENCRYPTION_KEY"] = "ffeeddccbbaa99887766554433221100" * 2
            self.assertEqual(h._resolve_webhook_secret(c, "firm-mig"), "")
            c.close()
        finally:
            os.environ.pop("GST_WEBHOOK_SECRET_ENCRYPTION_KEY", None)
            c = server.conn(); c.execute("DELETE FROM firm_webhook_secrets WHERE firm_id IN ('firm-mig','firm-mig-rev')"); c.commit(); c.close()

    # -- Priority 5: recovery codes fail after reset+reenrol; parallel throttle ----------------
    def test_h_old_recovery_code_fails_after_reset_and_reenrol(self):
        c = server.conn()
        secret_b32 = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash,mfa_secret,mfa_enabled,mfa_last_counter)"
                  " VALUES('u-c8-staff','firm-sharma','c8staff@sharmaca.in','S','staff',?, ?,1,0)",
                  (server.hash_password("StaffPw@12345"), secret_b32))
        c.execute("INSERT INTO mfa_recovery_codes(id,user_id,code_hash,used_at,created_at) VALUES('rc-c8-1','u-c8-staff',?,'',datetime('now'))",
                  (server.sha256_hex("OLD-RECOVERY-CODE"),))
        c.commit(); c.close()
        code, data = self.ca.call("POST", "/api/admin/reset-mfa",
                                  {"user_id": "u-c8-staff", "reason": "lost authenticator",
                                   **self._stepup(CA[0], CA[1])})
        self.assertEqual(code, 200, data)
        # re-enrol with a NEW secret via login flow
        anon = Client(self.port)
        code, data = anon.call("POST", "/api/auth/login", {"email": "c8staff@sharmaca.in", "password": "StaffPw@12345"}, csrf=False)
        self.assertEqual(code, 200, data)
        anon.csrf = data["csrf_token"]
        code, enr = anon.call("POST", "/api/auth/mfa/enroll", {})
        self.assertEqual(code, 200, enr)
        totp = server._totp_code(enr["secret"], int(time.time() // 30))
        code, _ = anon.call("POST", "/api/auth/mfa/confirm", {"code": totp})
        self.assertEqual(code, 200)
        # old recovery code must now fail both step-up and login
        c = server.conn()
        try:
            u = dict(c.execute("SELECT * FROM users WHERE id='u-c8-staff'").fetchone())
            self.assertFalse(server._stepup_ok(c, u, {"password": "StaffPw@12345", "recovery_code": "OLD-RECOVERY-CODE"}))
        finally:
            c.close()
        code, data = anon.call("POST", "/api/auth/login",
                               {"email": "c8staff@sharmaca.in", "password": "StaffPw@12345",
                                "recovery_code": "OLD-RECOVERY-CODE"}, csrf=False)
        self.assertNotEqual(code, 200)

    def test_i_parallel_throttle_audit_capped(self):
        email = "ca2@sharmaca.in"
        def hit():
            cl = Client(self.port)
            cl.call("POST", "/api/auth/reset-request", {"email": email}, csrf=False)
        threads = [threading.Thread(target=hit) for _ in range(20)]
        for t in threads: t.start()
        for t in threads: t.join(60)
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM audit_log WHERE action='password_reset_throttled' AND actor=?", (email,)).fetchone()["n"]
        c.close()
        self.assertGreaterEqual(n, 1)
        self.assertLessEqual(n, 3)


if __name__ == "__main__":
    unittest.main()
