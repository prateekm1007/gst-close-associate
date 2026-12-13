"""R10 final corrective round (§§1-6): parsed-scheme HTTPS enforcement +
redirect-downgrade refusal, general crash-safe idempotency (lease/heartbeat +
per-action reconciliation), QRMP quarterly Section 16(6) periods, explicit
cross-firm statutory-evidence rejection."""
import base64, hashlib, json, os, sys, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import gst_engine as e
import server
from test_api import Client, CA, STAFF, valid_pdf_bytes

MH = "27AAKCS1234A1ZS"
HDR = "invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_status,itc_category,ims_applicable,itc_category_applicable\n"


def _wait_next_window():
    cur = int(time.time() // 30)
    while int(time.time() // 30) == cur:
        time.sleep(0.3)


class TestHttpsSchemeUnit(unittest.TestCase):
    """§1: parsed, case-insensitive scheme enforcement."""

    def test_scheme_matrix(self):
        self.assertEqual(server._provider_scheme("HTTP://127.0.0.1/send"), "http")
        self.assertEqual(server._provider_scheme("HtTpS://x/y"), "https")
        self.assertEqual(server._provider_scheme("ftp://x/y"), "ftp")
        self.assertEqual(server._provider_scheme("://bad"), "")
        self.assertEqual(server._provider_scheme(""), "")
        saved = server.PRODUCTION_MODE
        try:
            server.PRODUCTION_MODE = True
            self.assertFalse(server._provider_deliverable("http://127.0.0.1/send"))
            self.assertFalse(server._provider_deliverable("HTTP://127.0.0.1/send"))
            self.assertFalse(server._provider_deliverable("HtTp://127.0.0.1/send"))
            self.assertTrue(server._provider_deliverable("https://127.0.0.1/send"))
            self.assertTrue(server._provider_deliverable("HTTPS://127.0.0.1/send"))
            self.assertFalse(server._provider_deliverable("ftp://127.0.0.1/send"))
            self.assertFalse(server._provider_deliverable("127.0.0.1/send"))
            server.PRODUCTION_MODE = False
            self.assertTrue(server._provider_deliverable("http://127.0.0.1/send"))
            self.assertFalse(server._provider_deliverable("ftp://127.0.0.1/send"))
        finally:
            server.PRODUCTION_MODE = saved

    def test_redirect_downgrade_refused(self):
        # Superseded expectation (round-5 §1): ALL redirects are now refused for
        # credential-bearing provider dispatch, incl. same-host/cross-host HTTPS.
        h = server._NoDowngradeRedirectHandler()
        from urllib.request import Request
        https_req = Request("https://example.test/send", data=b"{}")
        http_req = Request("http://127.0.0.1:9/send", data=b"{}")
        self.assertIsNone(h.redirect_request(https_req, None, 302, "Found", {}, "http://127.0.0.1:9/x"))
        self.assertIsNone(h.redirect_request(https_req, None, 302, "Found", {}, "HTTP://127.0.0.1:9/x"))
        self.assertIsNone(h.redirect_request(https_req, None, 307, "Temporary Redirect", {}, "https://example.test/other"))
        self.assertIsNone(h.redirect_request(https_req, None, 308, "Permanent Redirect", {}, "https://other.test/steal"))
        self.assertIsNone(h.redirect_request(http_req, None, 302, "Found", {}, "http://127.0.0.1:9/other"))


class TestQrmpPeriodUnit(unittest.TestCase):
    """§3: QRMP quarterly return interval for Section 16(6)."""

    def _run(self, claim_period, is_qrmp, inv_date="2027-11-20"):
        # Invoice in the cancellation period [eff 2027-11-15, revocation order
        # 2027-11-25], FY2027-28 (16(4) deadline 2028-11-30 is NOT the driver:
        # filing 2027-12-15 is beyond the revocation-window test only via 16(6)
        # because the ordinary deadline for THIS invoice is 2028-11-30 — instead
        # the scenario uses filing after a pulled-forward annual-return deadline.
        b = {"invoice_no": "Q-1", "date": inv_date, "supplier_gstin": MH, "supplier_name": "S",
             "taxable": "10000.00", "cgst": "900.00", "sgst": "900.00", "igst": "0.00",
             "total": "11800.00", "gst_rate": "18", "place_of_supply": "27",
             "ims_status": "accepted", "itc_category": "available"}
        kw = {"cancellation_order_date": "2027-10-01", "cancellation_effective_date": "2027-11-15",
              "revocation_order_date": "2027-11-25", "s16_exception_keys": {e.match_key(b)},
              # Annual return for FY2027-28 furnished early (2027-12-01) pulls the
              # 16(4) deadline to 2027-12-01, so the 2027-12-15 filing IS expired
              # ordinarily and needs the 16(6) window — making the QRMP quarterly
              # interval (vs a single month) decisive.
              "annual_return_dates": {2027: "2027-12-01"}}
        res, _, s = e.reconcile([b], [dict(b)], "27", return_filing_date="2027-12-15",
                                claim_period=claim_period, is_qrmp=is_qrmp, **kw)
        return res[0], s

    def test_qrmp_m1_job_uses_quarter_interval(self):
        # Claim period 2027-10 is the QRMP quarter's M1; its quarterly return
        # interval is 2027-10-01..2027-12-31, which overlaps the cancellation
        # period [2027-11-15, 2027-11-25]. A monthly reading (Oct 1-31) would not.
        res, s = self._run("2027-10", True)
        self.assertEqual(s["claim_ready_amount"], "1800.00")
        self.assertTrue(res["eligibility"]["s16"]["claim_period_overlaps_cancellation_period"])
        self.assertEqual(res["eligibility"]["s16"].get("exception_applied"), "s16_6_revocation_window")
        # Same dates as a monthly filer: October interval does not overlap -> blocked.
        _res2, s2 = self._run("2027-10", False)
        self.assertEqual(s2["claim_ready_amount"], "0.00")

    def test_qrmp_m2_and_m3_jobs(self):
        for period in ("2027-11", "2027-12"):
            _r, s = self._run(period, True)
            self.assertEqual(s["claim_ready_amount"], "1800.00", period)

    def test_qrmp_next_quarter_and_missing_period_fail_closed(self):
        _r, s = self._run("2028-01", True)
        self.assertEqual(s["claim_ready_amount"], "0.00")
        _r2, s2 = self._run(None, True)
        self.assertEqual(s2["claim_ready_amount"], "0.00")
        _r3, s3 = self._run("2027-13", True)
        self.assertEqual(s3["claim_ready_amount"], "0.00")


captured = []


class FakeProvider(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        captured.append({"body": body, "path": self.path})
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(b'{"id":"prov-1","status":"DELIVERED"}')


class TestCorrective4API(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.DATA_DIR = os.path.join(cls.tmp, "data")
        cls._saved = {
            "GST_RESET_ENCRYPTION_KEY": os.environ.get("GST_RESET_ENCRYPTION_KEY"),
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
        cls.staff = Client(cls.port); cls.staff.login(*STAFF)

    @classmethod
    def tearDownClass(cls):
        server.PROVIDER_URLS.update(cls._saved["urls"])
        server.PROVIDER_SECRET = cls._saved["PROVIDER_SECRET"]
        server.WEBHOOK_SECRET = cls._saved["WEBHOOK_SECRET"]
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

    def _stepup(self, email, pw):
        return {"password": pw, "totp": server._totp_code(self._secret(email), int(time.time() // 30) + 1)}

    def _make_client_job(self, name, gstin_base, period="2026-10", client=None):
        cl = client or self.ca
        code, d = cl.call("POST", "/api/clients",
                          {"name": name, "gstin": server.legal_gstin(gstin_base),
                           "state_code": "27", "contact_email": "x@example.in"})
        self.assertEqual(code, 201, d)
        cid = d["client_id"]
        code, d = cl.call("POST", "/api/jobs", {"client_id": cid, "period": period})
        self.assertEqual(code, 201, d)
        return cid, d["job_id"]

    def _upload_pair(self, job, inv, inv_date, client=None):
        cl = client or self.ca
        row = f"{inv},{inv_date},27AAKCS1234A1ZS,MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,accepted,available,Y,Y\n"
        for kind in ("books", "gstr2b"):
            code, d = cl.call("POST", f"/api/jobs/{job}/upload",
                              {"kind": kind, "filename": f"{kind}.csv", "content_text": HDR + row})
            self.assertEqual(code, 200, (kind, d))

    def _review(self, job, doc_id, client=None):
        cl = client or self.ca
        code, _ = cl.call("POST", f"/api/jobs/{job}/evidence/{doc_id}/verify", {})
        self.assertEqual(code, 200)
        code, _ = cl.call("POST", f"/api/jobs/{job}/evidence/{doc_id}/substantive-verify",
                          {"attestation": "Reviewed against portal records"})
        self.assertEqual(code, 200)

    # -- §1 production HTTPS at issuance + dispatch ------------------------------
    def test_a_uppercase_http_refused_in_production(self):
        c = server.conn()
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash) VALUES('u-c4-pw','firm-sharma','c4pw@sharmaca.in','P','staff',?)",
                  (server.hash_password("FirstPw@12345"),))
        c.commit(); c.close()
        anon = Client(self.port)
        saved_mode, saved_url = server.PRODUCTION_MODE, server.PROVIDER_URLS["email"]
        try:
            server.PRODUCTION_MODE = True
            for url in (f"HTTP://127.0.0.1:{self.pport}/send", f"HtTp://127.0.0.1:{self.pport}/send"):
                server.PROVIDER_URLS["email"] = url
                code, _ = anon.call("POST", "/api/auth/reset-request", {"email": "c4pw@sharmaca.in"}, csrf=False)
                self.assertEqual(code, 200)
                c = server.conn()
                n = c.execute("SELECT COUNT(*) n FROM password_resets WHERE user_id='u-c4-pw'").fetchone()["n"]
                c.close()
                self.assertEqual(n, 0, url)  # no token issued for cleartext schemes
            # dispatch side: queue a mail (non-prod), then production dispatch refuses it
            server.PRODUCTION_MODE = False
            server.PROVIDER_URLS["email"] = saved_url
            code, _ = anon.call("POST", "/api/auth/reset-request", {"email": "c4pw@sharmaca.in"}, csrf=False)
            self.assertEqual(code, 200)
            server.PROVIDER_URLS["email"] = f"HTTP://127.0.0.1:{self.pport}/send"
            server.PRODUCTION_MODE = True
            before = len(captured)
            c = server.conn(); server.dispatch_communications_once(c); c.close()
            mine = [x for x in captured[before:] if json.loads(x["body"]).get("to") == "c4pw@sharmaca.in"]
            self.assertEqual(mine, [])  # nothing reached the cleartext endpoint
            c = server.conn()
            row = c.execute("SELECT last_error FROM communications WHERE to_addr='c4pw@sharmaca.in' ORDER BY created_at DESC LIMIT 1").fetchone()
            c.close()
            self.assertIn("HTTPS", row["last_error"] or "")
            # valid HTTPS scheme passes the gate (attempt made; closed port -> transport failure, not refusal)
            server.PROVIDER_URLS["email"] = "https://127.0.0.1:9/send"
            c = server.conn(); server.dispatch_communications_once(c); c.close()
            c = server.conn()
            row = c.execute("SELECT last_error FROM communications WHERE to_addr='c4pw@sharmaca.in' ORDER BY created_at DESC LIMIT 1").fetchone()
            c.close()
            self.assertNotIn("requires HTTPS", row["last_error"] or "")
        finally:
            server.PRODUCTION_MODE = saved_mode
            server.PROVIDER_URLS["email"] = saved_url

    # -- §4 cross-firm statutory evidence ------------------------------------------
    def test_b_cross_firm_statutory_evidence_rejected_no_mutation(self):
        patel = Client(self.port); patel.login("ca@patelassociates.in", "PatelCA@123")
        pcid, pjob = self._make_client_job("Patel Stat Co", "27AABCY7777G1Z", client=patel)
        self._upload_pair(pjob, "PX-1", "2026-01-15", client=patel)
        code, up = patel.call("POST", f"/api/jobs/{pjob}/evidence/upload",
                              {"filename": "statutory.pdf", "content_type": "application/pdf",
                               "content_base64": base64.b64encode(valid_pdf_bytes()).decode(),
                               "purpose": "STATUTORY_DATE", "fy_start": 2025, "date_value": "2026-09-30",
                               "supplier_gstin": MH, "invoice_no": "PX-1", "doc_type": "INV"})
        self.assertEqual(code, 201, up)
        patel_doc = up["evidence_id"]
        cid, _job = self._make_client_job("Sharma Stat Co", "27AABCY8888H1Z")
        code, data = self.ca.call("POST", f"/api/clients/{cid}/statutory-dates",
                                  {"kind": "annual_return_filed", "fy_start": 2025, "date": "2026-09-30",
                                   "reason": "portal records", "evidence_ref": patel_doc,
                                   **self._stepup(CA[0], CA[1])})
        self.assertEqual(code, 422, data)
        self.assertEqual(data.get("code"), "EVIDENCE_INVALID")
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM statutory_dates WHERE client_id=?", (cid,)).fetchone()["n"]
        m = c.execute("SELECT COUNT(*) n FROM audit_log WHERE action='statutory_date_recorded' AND detail LIKE ?", (f"%client={cid}%",)).fetchone()["n"]
        c.close()
        self.assertEqual(n, 0)  # no DB mutation
        self.assertEqual(m, 0)

    # -- §2 general idempotency crash recovery ---------------------------------------
    def _age_placeholder(self, key, endpoint):
        c = server.conn()
        c.execute("UPDATE idempotency_keys SET created_at=datetime('now','-2 hours'), lease_expires_at='2001-01-01', heartbeat_at='2001-01-01'"
                  " WHERE idem_key=? AND endpoint=?", (key, endpoint))
        c.commit(); c.close()

    def test_c_upload_crash_reconciles_without_duplicate(self):
        cid, job = self._make_client_job("UploadCrash Co", "27AABCY9999I1Z")
        text = HDR + "UC-1,2026-01-15,27AAKCS1234A1ZS,MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,accepted,available,Y,Y\n"
        body = {"kind": "books", "filename": "books.csv", "content_text": text}
        code, data = self.ca.call("POST", f"/api/jobs/{job}/upload", body,
                                  extra_headers={"Idempotency-Key": "upload-crash-1"})
        self.assertEqual(code, 200, data)
        self._age_placeholder("upload-crash-1", f"job:{job}:upload")
        c = server.conn()
        # simulate crash AFTER commit but BEFORE completion was persisted
        c.execute("UPDATE idempotency_keys SET response_json='' WHERE idem_key='upload-crash-1'")
        c.commit()
        n_docs = c.execute("SELECT COUNT(*) n FROM documents WHERE job_id=? AND kind='books'", (job,)).fetchone()["n"]
        c.close()
        code, data = self.ca.call("POST", f"/api/jobs/{job}/upload", body,
                                  extra_headers={"Idempotency-Key": "upload-crash-1"})
        self.assertEqual(code, 200, data)
        self.assertTrue(data.get("reconciled"), data)
        c = server.conn()
        n_after = c.execute("SELECT COUNT(*) n FROM documents WHERE job_id=? AND kind='books'", (job,)).fetchone()["n"]
        c.close()
        self.assertEqual(n_after, n_docs)

    def test_d_evidence_upload_crash_reconciles(self):
        _, d = self.ca.call("GET", "/api/jobs/job-cl-acme-2026-11")
        exc = next(e for e in d["exceptions"] if e["status"] == "open")
        body = {"filename": "ev.pdf", "content_type": "application/pdf",
                "content_base64": base64.b64encode(valid_pdf_bytes()).decode()}
        code, data = self.ca.call("POST", f"/api/jobs/job-cl-acme-2026-11/exceptions/{exc['id']}/upload-evidence",
                                  body, extra_headers={"Idempotency-Key": "ev-crash-1"})
        self.assertEqual(code, 201, data)
        first_id = data["evidence_id"]
        self._age_placeholder("ev-crash-1", f"job:job-cl-acme-2026-11:exceptions")
        c = server.conn()
        c.execute("UPDATE idempotency_keys SET response_json='' WHERE idem_key='ev-crash-1'")
        c.commit()
        n_before = c.execute("SELECT COUNT(*) n FROM evidence_documents WHERE job_id='job-cl-acme-2026-11' AND sha256=?",
                             (data["sha256"],)).fetchone()["n"]
        c.close()
        code, data = self.ca.call("POST", f"/api/jobs/job-cl-acme-2026-11/exceptions/{exc['id']}/upload-evidence",
                                  body, extra_headers={"Idempotency-Key": "ev-crash-1"})
        self.assertIn(code, (200, 201), data)  # reconciled replay may use 200
        self.assertEqual(data.get("evidence_id"), first_id)
        c = server.conn()
        n_after = c.execute("SELECT COUNT(*) n FROM evidence_documents WHERE job_id='job-cl-acme-2026-11' AND sha256=?",
                            (data["sha256"],)).fetchone()["n"]
        c.close()
        self.assertEqual(n_after, n_before)

    def test_e_client_reply_crash_reconciles(self):
        job = "job-cl-acme-2026-11"
        payload = {"note": "documents enclosed", "event_id": "evt-crash-1", "evidence_ref": "evidence://docs.zip"}
        code, data = self.ca.call("POST", f"/api/jobs/{job}/client-reply", payload,
                                  extra_headers={"Idempotency-Key": "reply-crash-1"})
        self.assertEqual(code, 200, data)
        self._age_placeholder("reply-crash-1", f"job:{job}:client-reply")
        c = server.conn()
        c.execute("UPDATE idempotency_keys SET response_json='' WHERE idem_key='reply-crash-1'")
        c.commit()
        n_before = c.execute("SELECT COUNT(*) n FROM communications WHERE job_id=? AND event_id='evt-crash-1'", (job,)).fetchone()["n"]
        c.close()
        code, data = self.ca.call("POST", f"/api/jobs/{job}/client-reply", payload,
                                  extra_headers={"Idempotency-Key": "reply-crash-1"})
        self.assertEqual(code, 200, data)
        self.assertTrue(data.get("reconciled"), data)
        c = server.conn()
        n_after = c.execute("SELECT COUNT(*) n FROM communications WHERE job_id=? AND event_id='evt-crash-1'", (job,)).fetchone()["n"]
        c.close()
        self.assertEqual(n_after, n_before)

    def test_f_live_lease_never_reclaimed_and_heartbeat_extends(self):
        # aged created_at but LIVE lease -> pending, never reclaimed
        c = server.conn()
        _endpoint_live = "job:job-cl-acme-2026-11:request-documents"
        _req_hash_live = server.sha256_hex(json.dumps({"channel": "whatsapp"}, sort_keys=True, default=str) + _endpoint_live)
        kind, _row = server._idem_claim(c, "firm-sharma", "live-key-1", _endpoint_live, _req_hash_live)
        c.close()
        self.assertEqual(kind, "claimed")
        c = server.conn()
        c.execute("UPDATE idempotency_keys SET created_at=datetime('now','-2 hours') WHERE idem_key='live-key-1'")
        c.commit(); c.close()
        code, data = self.ca.call("POST", "/api/jobs/job-cl-acme-2026-11/request-documents", {"channel": "whatsapp"},
                                  extra_headers={"Idempotency-Key": "live-key-1"})
        self.assertEqual(code, 409, data)
        self.assertEqual(data.get("code"), "IDEMPOTENCY_IN_PROGRESS")
        # heartbeat extends the lease while the operation runs
        from unittest.mock import patch as _p
        with _p.object(server, "IDM_HEARTBEAT_SECONDS", 0.2):
            stop, _hb_state = server._idem_start_heartbeat("firm-sharma", "live-key-1", "job:job-cl-acme-2026-11:request-documents")
            try:
                time.sleep(0.7)
                c = server.conn()
                row = c.execute("SELECT lease_expires_at, heartbeat_at FROM idempotency_keys WHERE idem_key='live-key-1'").fetchone()
                c.close()
                self.assertTrue(row["heartbeat_at"])
                self.assertGreater(row["lease_expires_at"], row["heartbeat_at"])
            finally:
                stop.set()

    def test_g_unsupported_action_not_reclaimed(self):
        # run-reconciliation placeholder, lease expired, NO recon run recorded
        # after claim -> reconciler returns None... run-reconciliation IS
        # reclaimable by design (deterministic recompute); use verify-evidence
        # (action=evidence without content) which must stay pending fail-closed.
        endpoint = "job:job-cl-acme-2026-11:evidence"
        c = server.conn()
        server._idem_claim(c, "firm-sharma", "verify-key-1", endpoint, server.sha256_hex("v"))
        c.execute("UPDATE idempotency_keys SET created_at=datetime('now','-2 hours'), lease_expires_at='2001-01-01', heartbeat_at='2001-01-01' WHERE idem_key='verify-key-1'")
        c.commit(); c.close()
        _c2 = server.conn()
        try:
            _kind, _row = server._idem_claim(_c2, "firm-sharma", "verify-key-1", endpoint,
                                              server.sha256_hex("v"), data={})
        finally:
            _c2.close()
        self.assertEqual(_kind, "pending")


if __name__ == "__main__":
    unittest.main()
