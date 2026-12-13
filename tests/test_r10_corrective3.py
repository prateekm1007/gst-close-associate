"""R10 round-3 corrective directives (§§1-13): evidence-backed statutory dates,
fail-closed date reads, atomic approval invalidation, exact 16(6) period,
single production mode, deliverable/HTTPS resets, filing-ack canonicalisation,
step-up consumption persistence, idempotency crash reconciliation, contextual
bank redaction, checkpoint masking/uniqueness, bulk-delete dual approval.
"""
import base64, hashlib, hmac, json, os, sqlite3, sys, tempfile, threading, time, unittest
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import ai_worker
import gst_engine as e
import server
from test_api import Client, CA, STAFF, valid_pdf_bytes

MH = "27AAKCS1234A1ZS"
HDR = "invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_status,itc_category,ims_applicable,itc_category_applicable\n"


def _wait_next_window():
    cur = int(time.time() // 30)
    while int(time.time() // 30) == cur:
        time.sleep(0.3)


class TestS16PeriodFailClosed(unittest.TestCase):
    """Corrective §4: missing/malformed/non-overlapping claim period fails closed."""

    def _kw(self, inv_date="2024-08-15"):
        b = {"invoice_no": "P-1", "date": inv_date, "supplier_gstin": MH, "supplier_name": "S",
             "taxable": "10000.00", "cgst": "900.00", "sgst": "900.00", "igst": "0.00",
             "total": "11800.00", "gst_rate": "18", "place_of_supply": "27",
             "ims_status": "accepted", "itc_category": "available"}
        return b, {"cancellation_order_date": "2024-06-10", "cancellation_effective_date": "2024-06-10",
                   "revocation_order_date": "2026-12-01", "s16_exception_keys": {e.match_key(b)}}

    def _run(self, claim_period):
        b, kw = self._kw()
        res, _, s = e.reconcile([b], [dict(b)], "27", return_filing_date="2026-12-31",
                                claim_period=claim_period, **kw)
        return res[0], s

    def test_missing_period_fails_closed(self):
        res, s = self._run(None)
        self.assertEqual(s["claim_ready_amount"], "0.00")
        self.assertFalse(res["eligibility"]["s16"]["claim_period_overlaps_cancellation_period"])

    def test_malformed_period_fails_closed(self):
        for bad in ("2026-13", "garbage", "2026/11"):
            res, s = self._run(bad)
            self.assertEqual(s["claim_ready_amount"], "0.00", bad)

    def test_non_overlapping_period_blocked(self):
        res, s = self._run("2027-06")
        self.assertEqual(s["claim_ready_amount"], "0.00")
        res2, s2 = self._run("2024-05")  # ends before effective cancellation 2024-06-10
        self.assertEqual(s2["claim_ready_amount"], "0.00")

    def test_exact_boundary_periods_eligible(self):
        # claim period == revocation month (2026-12) and == effective month (2024-06)
        for period in ("2026-12", "2024-06", "2026-11"):
            _res, s = self._run(period)
            self.assertEqual(s["claim_ready_amount"], "1800.00", period)


class TestBankContextualUnit(unittest.TestCase):
    """Corrective §10: contextual 9-12 digit account numbers."""

    def test_contextual_lengths_redacted_invoice_amounts_preserved(self):
        for digits in ("123456789", "1234567890", "12345678901", "123456789012"):
            out = ai_worker.redact_pii(f"account no {digits} for refund")
            self.assertIn("[BANK_ACCOUNT]", out, digits)
            self.assertNotIn(digits, out)
        self.assertEqual(ai_worker.redact_pii("Invoice 123456789 dated 2026"), "Invoice 123456789 dated 2026")
        self.assertEqual(ai_worker.redact_pii("amount 1234567890.00 payable"), "amount 1234567890.00 payable")
        self.assertEqual(ai_worker.redact_pii("INV-2026-12345 total 11800.00"), "INV-2026-12345 total 11800.00")


captured = []
provider_mode = {"fail": False}


class FakeProvider(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        captured.append({"body": body, "sig": self.headers.get("X-Signature")})
        if provider_mode["fail"]:
            self.send_response(500); self.end_headers(); self.wfile.write(b"down")
        else:
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.end_headers(); self.wfile.write(b'{"id":"prov-1","status":"DELIVERED"}')


class TestCorrective3API(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.DATA_DIR = os.path.join(cls.tmp, "data")
        cls._saved = {
            "GST_RESET_ENCRYPTION_KEY": os.environ.get("GST_RESET_ENCRYPTION_KEY"),
            "GST_CHECKPOINT_DIR": os.environ.get("GST_CHECKPOINT_DIR"),
            "GST_ENV": os.environ.get("GST_ENV"),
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
        os.environ.pop("GST_CHECKPOINT_DIR", None)
        os.environ.pop("GST_ENV", None)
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
        for k in ("GST_RESET_ENCRYPTION_KEY", "GST_CHECKPOINT_DIR", "GST_ENV"):
            if cls._saved[k] is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = cls._saved[k]
        c = server.conn(); c.execute("DELETE FROM firm_webhook_secrets"); c.commit(); c.close()
        cls.provider.shutdown(); cls.provider.server_close()
        cls.srv.shutdown(); cls.srv.server_close()

    # -- helpers ---------------------------------------------------------
    def _secret(self, email):
        c = server.conn()
        row = c.execute("SELECT mfa_secret FROM users WHERE email=?", (email,)).fetchone()
        c.close()
        return row["mfa_secret"]

    def _stepup(self, email, pw):
        return {"password": pw, "totp": server._totp_code(self._secret(email), int(time.time() // 30) + 1)}

    def _make_client_job(self, name, gstin_base, period="2026-10"):
        code, d = self.ca.call("POST", "/api/clients",
                               {"name": name, "gstin": server.legal_gstin(gstin_base),
                                "state_code": "27", "contact_email": "x@example.in"})
        self.assertEqual(code, 201, d)
        cid = d["client_id"]
        code, d = self.ca.call("POST", "/api/jobs", {"client_id": cid, "period": period})
        self.assertEqual(code, 201, d)
        return cid, d["job_id"]

    def _upload_pair(self, job, inv, inv_date):
        row = f"{inv},{inv_date},27AAKCS1234A1ZS,MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,accepted,available,Y,Y\n"
        for kind in ("books", "gstr2b"):
            code, d = self.ca.call("POST", f"/api/jobs/{job}/upload",
                                   {"kind": kind, "filename": f"{kind}.csv", "content_text": HDR + row})
            self.assertEqual(code, 200, (kind, d))

    def _upload_doc(self, job, inv, purpose, meta, uploader=None):
        code, up = (uploader or self.ca2).call("POST", f"/api/jobs/{job}/evidence/upload",
                                               {"filename": "doc.pdf", "content_type": "application/pdf",
                                                "content_base64": base64.b64encode(valid_pdf_bytes()).decode(),
                                                "purpose": purpose, "supplier_gstin": MH,
                                                "invoice_no": inv, "doc_type": "INV", **meta})
        self.assertEqual(code, 201, up)
        return up["evidence_id"]

    def _review_doc(self, job, doc_id, verify=True, substantive=True):
        if verify:
            code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{doc_id}/verify", {})
            self.assertEqual(code, 200)
        if substantive:
            code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{doc_id}/substantive-verify",
                                   {"attestation": "Reviewed statutory evidence against portal records"})
            self.assertEqual(code, 200)

    def _post_date(self, cid, kind, date_v, fy, evidence_ref, stepup_email=CA[0], stepup_pw=CA[1]):
        return self.ca.call("POST", f"/api/clients/{cid}/statutory-dates",
                            {"kind": kind, "date": date_v, "fy_start": fy,
                             "reason": "statutory date per portal records", "evidence_ref": evidence_ref,
                             **self._stepup(stepup_email, stepup_pw)})

    def _record_date(self, cid, job, inv, kind, date_v, fy=None, evidence_ref=None):
        if evidence_ref is None:
            purpose = "S16_EXCEPTION" if kind.startswith(("cancellation", "revocation")) else "STATUTORY_DATE"
            if purpose == "STATUTORY_DATE":
                meta = {"fy_start": fy, "date_value": date_v}
            else:
                meta = {{"cancellation_order": "cancellation_order_date",
                        "cancellation_effective": "cancellation_effective_date",
                        "revocation_order": "revocation_order_date"}[kind]: date_v}
            evidence_ref = self._upload_doc(job, inv, purpose, meta)
            self._review_doc(job, evidence_ref)
        doc_id = evidence_ref
        for _attempt in range(3):
            code, data = self._post_date(cid, kind, date_v, fy, doc_id)
            if code != 403 or data.get("code") != "STEPUP_REQUIRED":
                return code, data
            _wait_next_window()
        return code, data

    def _preview(self, body_base):
        for _attempt in range(3):
            code, data = self.ca.call("POST", "/api/admin/destructive-preview",
                                      {**body_base, **self._stepup(CA[0], CA[1])})
            if code != 403 or data.get("code") != "STEPUP_REQUIRED":
                return code, data
            _wait_next_window()
        return code, data

    def _summary(self, job):
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        return d

    # -- §1 evidence-backed statutory dates --------------------------------
    def test_a_statutory_evidence_matrix(self):
        cid, job = self._make_client_job("EvMatrix Co", "27AABCX1111A1Z")
        self._upload_pair(job, "EV-1", "2026-01-15")
        meta = {"fy_start": 2025, "date_value": "2026-09-30"}
        # unverified document -> rejected
        doc_unverified = self._upload_doc(job, "EV-1", "STATUTORY_DATE", meta)
        code, data = self._post_date(cid, "annual_return_filed", "2026-09-30", 2025, doc_unverified)
        self.assertEqual(code, 422, data); self.assertEqual(data.get("code"), "EVIDENCE_INVALID")
        # integrity-verified only (no substantive) -> rejected
        doc_integrity = self._upload_doc(job, "EV-1", "STATUTORY_DATE", meta)
        self._review_doc(job, doc_integrity, substantive=False)
        code, data = self._post_date(cid, "annual_return_filed", "2026-09-30", 2025, doc_integrity)
        self.assertEqual(code, 422, data)
        # wrong purpose (S16 doc for annual kind) -> rejected
        doc_wrong = self._upload_doc(job, "EV-1", "S16_EXCEPTION",
                                     {"cancellation_order_date": "2026-09-30", "revocation_order_date": "2026-10-01"})
        self._review_doc(job, doc_wrong)
        code, data = self._post_date(cid, "annual_return_filed", "2026-09-30", 2025, doc_wrong)
        self.assertEqual(code, 422, data)
        # mismatched metadata scope (date_value differs) -> rejected
        doc_mismatch = self._upload_doc(job, "EV-1", "STATUTORY_DATE", {"fy_start": 2025, "date_value": "2026-09-29"})
        self._review_doc(job, doc_mismatch)
        code, data = self._post_date(cid, "annual_return_filed", "2026-09-30", 2025, doc_mismatch)
        self.assertEqual(code, 422, data)
        # wrong client: document bound to another client in same firm -> rejected
        cid2, job2 = self._make_client_job("EvOther Co", "27AABCX2222B1Z")
        self._upload_pair(job2, "EV-2", "2026-01-15")
        doc_other = self._upload_doc(job2, "EV-2", "STATUTORY_DATE", meta)
        self._review_doc(job2, doc_other)
        code, data = self._post_date(cid, "annual_return_filed", "2026-09-30", 2025, doc_other)
        self.assertEqual(code, 422, data)
        # altered bytes after review -> rejected
        doc_altered = self._upload_doc(job, "EV-1", "STATUTORY_DATE", meta)
        self._review_doc(job, doc_altered)
        c = server.conn()
        _path = c.execute("SELECT storage_path FROM evidence_documents WHERE id=?", (doc_altered,)).fetchone()[0]
        c.close()
        with open(os.path.join(server.DATA_DIR, _path), "ab") as f:
            f.write(b"tamper")
        code, data = self._post_date(cid, "annual_return_filed", "2026-09-30", 2025, doc_altered)
        self.assertEqual(code, 422, data)
        # valid fully-reviewed matching evidence -> accepted end-to-end
        code, data = self._record_date(cid, job, "EV-1", "annual_return_filed", "2026-09-30", fy=2025)
        self.assertEqual(code, 201, data)

    # -- §2 fail-closed date reads -------------------------------------------
    def test_b_statutory_map_propagates_lock_failure(self):
        # Read failures propagate (never treated as 'no statutory date exists'):
        class FailingConn:
            def execute(self, *a):
                raise sqlite3.OperationalError("database is locked")
        with self.assertRaises(sqlite3.OperationalError):
            server._statutory_date_map(FailingConn(), "cl-acme")
        # And if the map cannot be read during a retention sweep, protected jobs
        # are preserved (sweep treats the job as not deletable), never purged:
        c = server.conn()
        c.execute("INSERT INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                  " VALUES('job-locked-ret','firm-sharma','cl-acme','2010-01','closed','2010-01-28',datetime('now'))")
        c.commit(); c.close()
        real_map = server._statutory_date_map
        try:
            server._statutory_date_map = lambda *a, **k: (_ for _ in ()).throw(sqlite3.OperationalError("database is locked"))
            c = server.conn(); out = server.retention_sweep(c); c.close()
        finally:
            server._statutory_date_map = real_map
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM jobs WHERE id='job-locked-ret'").fetchone()["n"]
        c.execute("DELETE FROM jobs WHERE id='job-locked-ret'"); c.commit(); c.close()
        self.assertEqual(n, 1)  # preserved under read failure (fail closed)

    # -- §3 atomic approval invalidation --------------------------------------
    def test_c_statutory_date_invalidates_approval_atomically(self):
        cid, job = self._make_client_job("Invalidate Co", "27AABCX3333C1Z")
        self._upload_pair(job, "IV-1", "2026-01-15")
        # Pre-upload + review the supporting evidence BEFORE approval (an upload
        # after approval would itself invalidate it, confounding this test).
        doc_id = self._upload_doc(job, "IV-1", "STATUTORY_DATE", {"fy_start": 2025, "date_value": "2026-09-30"})
        self._review_doc(job, doc_id)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "ok"})
        self.assertEqual(code, 200, data)
        code, data = self._record_date(cid, job, "IV-1", "annual_return_filed", "2026-09-30", fy=2025,
                                       evidence_ref=doc_id)
        self.assertIn(job, data.get("invalidated_approvals") or [])
        d = self._summary(job)
        self.assertEqual(d["summary"]["claim_ready_amount"], "0.00")
        self.assertNotEqual(d["job"]["status"] if "job" in d else d.get("status"), "approved")
        c = server.conn()
        row = c.execute("SELECT invalidated_at FROM approvals WHERE job_id=? ORDER BY created_at DESC LIMIT 1", (job,)).fetchone()
        c.close()
        self.assertTrue(row["invalidated_at"])
        # atomicity: failing recalculation rolls back the date change itself
        with patch.object(server, "_run_reconciliation", side_effect=RuntimeError("boom")):
            code, data = self._record_date(cid, job, "IV-1", "annual_return_filed", "2026-10-15", fy=2025)
        self.assertEqual(code, 500, data)
        code, data = self.ca.call("GET", f"/api/clients/{cid}/statutory-dates")
        vals = {(r["kind"], r["fy_start"]): r["date_value"] for r in data["statutory_dates"]}
        self.assertEqual(vals.get(("annual_return_filed", 2025)), "2026-09-30")  # unchanged: rolled back

    # -- §7 filing_ack alias canonicalisation ----------------------------------
    def test_d_filing_ack_alias_canonicalised(self):
        cid, job = self._make_client_job("Alias Co", "27AABCX4444D1Z")
        self._upload_pair(job, "AL-1", "2026-02-10")
        code, up = self.ca2.call("POST", f"/api/jobs/{job}/evidence/upload",
                                 {"filename": "receipt.pdf", "content_type": "application/pdf",
                                  "content_base64": base64.b64encode(valid_pdf_bytes()).decode(),
                                  "purpose": "FILING_RECEIPT", "filing_date": "2026-11-25",
                                  "filing_ack": "ACK-ALIAS-1",
                                  "supplier_gstin": MH, "invoice_no": "AL-1", "doc_type": "INV"})
        self.assertEqual(code, 201, up)
        rid = up["evidence_id"]
        c = server.conn()
        meta = json.loads(c.execute("SELECT meta_json FROM evidence_documents WHERE id=?", (rid,)).fetchone()[0])
        c.close()
        self.assertEqual(meta.get("acknowledgement"), "ACK-ALIAS-1")  # canonical persisted key
        self._review_doc(job, rid)
        self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "ok"})
        self.assertEqual(code, 200, data)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/record-filing",
                                  {"acknowledgement": "ACK-ALIAS-1", "filing_date": "2026-11-25",
                                   "filing_receipt_evidence_id": rid})
        self.assertEqual(code, 200, data)
        self.assertTrue(data.get("filed_recorded"))

    # -- §8 step-up consumption persistence --------------------------------------
    def test_e_stepup_consumption_survives_later_rejection(self):
        cid, job = self._make_client_job("StepPersist Co", "27AABCX5555E1Z")
        c = server.conn()
        c.execute("INSERT INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                  " VALUES('job-step-old','firm-sharma',?,'2010-01','closed','2010-01-28',datetime('now'))", (cid,))
        c.commit(); c.close()
        code, data = self._preview({"action": "purge-closed", "before_period": "2026-12"})
        self.assertEqual(code, 200, data)
        tok = data["confirm_token"]
        _wait_next_window()
        su = self._stepup(CA[0], CA[1])
        code, data = self.ca.call("POST", "/api/admin/purge-closed",
                                  {"before_period": "2026-12", "confirm_token": "wrong-token", **su})
        self.assertEqual(code, 403, data)
        # replaying the SAME (valid) TOTP with the correct token must now fail step-up
        code, data = self.ca.call("POST", "/api/admin/purge-closed",
                                  {"before_period": "2026-12", "confirm_token": tok, **su})
        self.assertEqual(code, 403, data)
        self.assertEqual(data.get("code"), "STEPUP_REQUIRED")

    # -- §9 idempotency crash reconciliation ---------------------------------------
    def test_f_idempotency_crash_reconcile_no_duplicate(self):
        job = "job-cl-acme-2026-11"
        # Simulate crash AFTER the comm side effect committed, BEFORE completion persisted.
        c = server.conn()
        c.execute("INSERT INTO communications(id,firm_id,job_id,channel,to_addr,subject,body,status,event_id,direction,attempts,created_at)"
                  " VALUES('comm-crash-1','firm-sharma',?,'whatsapp','+919999999999','GST docs needed','crash body','queued','crash2-key','out',0,datetime('now','-1 hour'))", (job,))
        c.commit(); c.close()
        endpoint = f"job:{job}:request-documents"
        req_hash = server.sha256_hex(json.dumps({"channel": "whatsapp"}, sort_keys=True, default=str) + endpoint)
        c = server.conn()
        c.execute("INSERT INTO idempotency_keys(firm_id,idem_key,endpoint,request_hash,response_json,created_at,lease_expires_at,heartbeat_at)"
                  " VALUES('firm-sharma','crash2-key',?,?,?,datetime('now','-1 hour'),'2001-01-01','2001-01-01')",
                  (endpoint, req_hash, ""))
        c.commit(); c.close()
        code, data = self.ca.call("POST", f"/api/jobs/{job}/request-documents", {"channel": "whatsapp"},
                                  extra_headers={"Idempotency-Key": "crash2-key"})
        self.assertEqual(code, 200, data)
        self.assertEqual(data.get("body"), "crash body")  # original outcome replayed
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM communications WHERE job_id=? AND event_id='crash2-key'", (job,)).fetchone()["n"]
        c.close()
        self.assertEqual(n, 1)  # exactly one logical side effect

    # -- §5 single production mode ---------------------------------------------------
    def test_g_production_mode_flag_blocks_global_webhook_fallback(self):
        h = object.__new__(server.Handler)
        c = server.conn()
        try:
            self.assertEqual(h._resolve_webhook_secret(c, "firm-never-seen"), "global-secret")
            saved = server.PRODUCTION_MODE
            server.PRODUCTION_MODE = True
            try:
                self.assertEqual(os.environ.get("GST_ENV"), None)
                self.assertEqual(h._resolve_webhook_secret(c, "firm-never-seen"), "")
            finally:
                server.PRODUCTION_MODE = saved
        finally:
            c.close()

    # -- §6 reset deliverability -------------------------------------------------------
    def test_h_reset_not_issued_without_deliverable_provider(self):
        c = server.conn()
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash) VALUES('u-c3-pw','firm-sharma','c3pw@sharmaca.in','P','staff',?)",
                  (server.hash_password("FirstPw@12345"),))
        c.commit(); c.close()
        anon = Client(self.port)
        saved_url, saved_secret = server.PROVIDER_URLS.get("email", ""), server.PROVIDER_SECRET
        try:
            server.PROVIDER_URLS["email"] = ""
            code, _ = anon.call("POST", "/api/auth/reset-request", {"email": "c3pw@sharmaca.in"}, csrf=False)
            self.assertEqual(code, 200)
            c = server.conn()
            n = c.execute("SELECT COUNT(*) n FROM password_resets WHERE user_id='u-c3-pw'").fetchone()["n"]
            c.close()
            self.assertEqual(n, 0)  # no token without a provider URL
            server.PROVIDER_URLS["email"] = saved_url
            server.PROVIDER_SECRET = ""
            code, _ = anon.call("POST", "/api/auth/reset-request", {"email": "c3pw@sharmaca.in"}, csrf=False)
            self.assertEqual(code, 200)
            c = server.conn()
            n = c.execute("SELECT COUNT(*) n FROM password_resets WHERE user_id='u-c3-pw'").fetchone()["n"]
            c.close()
            self.assertEqual(n, 0)  # no token without provider secret
            # a previously issued usable token is preserved when delivery later breaks:
            server.PROVIDER_SECRET = saved_secret
            code, _ = anon.call("POST", "/api/auth/reset-request", {"email": "c3pw@sharmaca.in"}, csrf=False)
            self.assertEqual(code, 200)
            c = server.conn()
            before_hashes = [r[0] for r in c.execute("SELECT token_hash FROM password_resets WHERE user_id='u-c3-pw' AND used_at=''")]
            c.close()
            self.assertEqual(len(before_hashes), 1)
            server.PROVIDER_URLS["email"] = ""
            code, _ = anon.call("POST", "/api/auth/reset-request", {"email": "c3pw@sharmaca.in"}, csrf=False)
            self.assertEqual(code, 200)
            c = server.conn()
            after_hashes = [r[0] for r in c.execute("SELECT token_hash FROM password_resets WHERE user_id='u-c3-pw' AND used_at=''")]
            c.close()
            self.assertEqual(after_hashes, before_hashes)  # preserved, not superseded
            # production + HTTP provider: refused at issuance AND at dispatch
            server.PROVIDER_URLS["email"] = saved_url
            server.PRODUCTION_MODE = True
            try:
                code, _ = anon.call("POST", "/api/auth/reset-request", {"email": "c3pw@sharmaca.in"}, csrf=False)
                self.assertEqual(code, 200)
                c = server.conn()
                rows = [dict(r) for r in c.execute("SELECT status,last_error FROM communications WHERE to_addr='c3pw@sharmaca.in' ORDER BY created_at DESC LIMIT 1")]
                # dispatch must refuse HTTP in production even for the queued mail
                server.dispatch_communications_once(c)
                row = c.execute("SELECT status,last_error FROM communications WHERE to_addr='c3pw@sharmaca.in' ORDER BY created_at DESC LIMIT 1").fetchone()
                c.close()
                self.assertIn("HTTPS", row["last_error"] or "")
            finally:
                server.PRODUCTION_MODE = False
        finally:
            server.PROVIDER_URLS["email"] = saved_url
            server.PROVIDER_SECRET = saved_secret

    # -- §11/§12 checkpoint masking + unique export names -------------------------------
    def test_i_checkpoint_responses_hide_global_sequence(self):
        code, data = self.ca.call("POST", "/api/admin/audit-checkpoint", {})
        self.assertEqual(code, 201, data)
        self.assertNotIn("upto_audit_id", data)
        code, data = self.ca.call("GET", "/api/admin/audit-checkpoints")
        self.assertEqual(code, 200, data)
        for cp in data["checkpoints"]:
            self.assertNotIn("upto_audit_id", cp)

    def test_j_checkpoint_export_filenames_unique(self):
        cp_dir = tempfile.mkdtemp(prefix="cp-uniq-")
        os.environ["GST_CHECKPOINT_DIR"] = cp_dir
        try:
            c = server.conn(); server.migrate(c)
            det = server.verify_chain_detailed(c)
            for i in range(2):
                c.execute("INSERT INTO audit_checkpoints(id,upto_audit_id,head_hash,entry_count,checkpoint_hash,created_by,firm_id,created_at,firm_count,export_status)"
                          " VALUES(?,?,?,?,?,'system:scheduler','system','2026-01-01 00:00:00',0,'pending')",
                          (f"cp-uniq-{i}", det["upto_id"], det["head_hash"], det["count"],
                           server.checkpoint_hash_for(det["upto_id"], det["head_hash"], det["count"])))
            c.commit()
            server.retry_checkpoint_exports(c)
            files = [f for f in os.listdir(cp_dir) if f.startswith("checkpoint-") and "cp-uniq-" in f]
            self.assertEqual(len(files), 2, files)  # both same-timestamp checkpoints survive independently
            c.close()
        finally:
            os.environ.pop("GST_CHECKPOINT_DIR", None)

    # -- §13 bulk client deletion second CA ------------------------------------------------
    def test_k_bulk_client_delete_requires_second_ca(self):
        cid, _job = self._make_client_job("BulkDel Co", "27AABCX6666F1Z")
        c = server.conn()
        for m in range(1, 12):
            c.execute("INSERT INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                      " VALUES(?,?,?,?,?,?,datetime('now'))",
                      (f"job-bulk-{m:02d}", "firm-sharma", cid, f"2010-{m:02d}", "closed", f"2010-{m:02d}-28"))
        c.commit(); c.close()
        code, data = self._preview({"action": "delete-client", "client_id": cid})
        self.assertEqual(code, 200, data)
        tok = data["confirm_token"]
        _wait_next_window()
        code, data = self.ca.call("DELETE", f"/api/clients/{cid}",
                                  {"confirm_token": tok, **self._stepup(CA[0], CA[1])})
        self.assertEqual(code, 403, data)
        self.assertEqual(data.get("code"), "DUAL_APPROVAL_REQUIRED")
        _wait_next_window()
        code, data = self._preview({"action": "delete-client", "client_id": cid})
        self.assertEqual(code, 200, data)
        tok2 = data["confirm_token"]
        _wait_next_window()
        code, data = self.ca.call("DELETE", f"/api/clients/{cid}",
                                  {"confirm_token": tok2, **self._stepup(CA[0], CA[1]),
                                   "second_ca_email": "ca2@sharmaca.in", "second_ca_password": "SharmaCA2@123",
                                   "second_ca_totp": server._totp_code(self._secret("ca2@sharmaca.in"), int(time.time() // 30) + 1)})
        self.assertEqual(code, 200, data)
        c = server.conn()
        row = c.execute("SELECT active FROM clients WHERE id=?", (cid,)).fetchone()
        c.close()
        # hard-deleted, or archived because the freshly created 2026-10 job is
        # still statutorily protected (either outcome proves second-CA gating)
        self.assertTrue(row is None or row["active"] == 0, row)


if __name__ == "__main__":
    unittest.main()
