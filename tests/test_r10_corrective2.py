"""R10 remaining corrective work (§§1-16 owner directions, round 2):
exact 16(6) period test + retrospective dates, verified filing receipt +
invoice-level drift, per-FY statutory-date API, automated scheduler dispatch,
webhook-claim error handling, login KDF equalisation, DELETE body bound,
checkpoint export state/retry, durable idempotency, stale-review protection.
"""
import base64, hashlib, hmac, http.client, json, os, sqlite3, sys, tempfile, threading, time, unittest
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
import release_check
from test_api import Client, CA, STAFF, valid_pdf_bytes

SECRET_B32 = "JBSWY3DPEHPK3PXP"
HDR = "invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_status,itc_category,ims_applicable,itc_category_applicable\n"


def _wait_next_window():
    cur = int(time.time() // 30)
    while int(time.time() // 30) == cur:
        time.sleep(0.3)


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
            self.end_headers(); self.wfile.write(b'{"id":"prov-1","status":"DELIVERED"}')


class TestCorrective2API(unittest.TestCase):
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
            "urls": dict(server.PROVIDER_URLS),
        }
        server.WEBHOOK_SECRET = "global-secret"
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = False
        server.PROVIDER_SECRET = "provider-secret"
        os.environ["GST_RESET_ENCRYPTION_KEY"] = "00112233445566778899aabbccddeeff" * 2
        os.environ.pop("GST_CHECKPOINT_DIR", None)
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
        cls.ca2 = Client(cls.port); cls.ca2.login("ca2@sharmaca.in", "SharmaCA2@123")

    @classmethod
    def tearDownClass(cls):
        server.PROVIDER_URLS.update(cls._saved["urls"])
        server.PROVIDER_SECRET = cls._saved["PROVIDER_SECRET"]
        server.WEBHOOK_SECRET = cls._saved["WEBHOOK_SECRET"]
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = cls._saved["RESET_TOKEN_EXPOSED_FOR_TESTS"]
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

    def _upload_statutory_evidence(self, job, inv, kind, date_v, fy=None, **meta_over):
        """Real evidence-backed record (corrective §1): ca2 uploads the purpose
        document, CA integrity-verifies + substantively reviews it."""
        if kind in ("cancellation_order", "cancellation_effective", "revocation_order"):
            purpose = "S16_EXCEPTION"
            meta = {"cancellation_order_date": "2024-06-10", "cancellation_effective_date": "2024-01-01",
                    "revocation_order_date": "2026-12-01"}
            meta[{"cancellation_order": "cancellation_order_date",
                  "cancellation_effective": "cancellation_effective_date",
                  "revocation_order": "revocation_order_date"}[kind]] = date_v
        else:
            purpose = "STATUTORY_DATE"
            meta = {"fy_start": fy, "date_value": date_v}
        meta.update(meta_over)
        code, up = self.ca2.call("POST", f"/api/jobs/{job}/evidence/upload",
                                 {"filename": "statutory.pdf", "content_type": "application/pdf",
                                  "content_base64": base64.b64encode(valid_pdf_bytes()).decode(),
                                  "purpose": purpose, "supplier_gstin": "27AAKCS1234A1ZS",
                                  "invoice_no": inv, "doc_type": "INV", **meta})
        self.assertEqual(code, 201, up)
        doc_id = up["evidence_id"]
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{doc_id}/verify", {})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{doc_id}/substantive-verify",
                               {"attestation": "Reviewed statutory evidence against portal records"})
        self.assertEqual(code, 200)
        return doc_id

    def _record_date(self, cid, kind, date_v, fy=None, job=None, inv=None, evidence_ref=None, expect=201, **kw):
        # Retry across a TOTP window boundary if the current window's counter was
        # already consumed by an earlier step-up in this test class.
        if evidence_ref is None:
            evidence_ref = self._upload_statutory_evidence(job, inv, kind, date_v, fy=fy)
        for _attempt in range(3):
            body = {"kind": kind, "date": date_v, "fy_start": fy,
                    "reason": "statutory date per portal records", "evidence_ref": evidence_ref,
                    **self._stepup(CA[0], CA[1]), **kw}
            code, data = self.ca.call("POST", f"/api/clients/{cid}/statutory-dates", body)
            if code != 403 or data.get("code") != "STEPUP_REQUIRED":
                return code, data
            _wait_next_window()
        return code, data

    def _sign(self, payload, secret):
        raw = json.dumps(payload).encode()
        return hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()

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

    def _summary(self, job):
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        return d

    # -- §6/§7 statutory-date API ------------------------------------------
    def test_a_statutory_dates_api_validation_and_audit(self):
        cid, _job = self._make_client_job("StatDates Co", "27AABCW1111A1Z")
        self._upload_pair(_job, "SD-1", "2024-08-15")
        # staff cannot record
        code, _ = self.staff.call("POST", f"/api/clients/{cid}/statutory-dates",
                                  {"kind": "annual_return_filed", "fy_start": 2025, "date": "2026-09-30",
                                   "reason": "portal filing", "evidence_ref": "ev-1"})
        self.assertEqual(code, 403)
        # CA without step-up refused (valid evidence first, then step-up gate)
        _doc = self._upload_statutory_evidence(_job, "SD-1", "annual_return_filed", "2026-09-30", fy=2025)
        code, data = self.ca.call("POST", f"/api/clients/{cid}/statutory-dates",
                                  {"kind": "annual_return_filed", "fy_start": 2025, "date": "2026-09-30",
                                   "reason": "portal filing", "evidence_ref": _doc})
        self.assertEqual(code, 403); self.assertEqual(data.get("code"), "STEPUP_REQUIRED")
        # FY required for annual kinds; invalid kind/date/reason/evidence rejected
        code, _ = self._record_date(cid, "annual_return_filed", "2026-09-30", fy=None, evidence_ref="ev-ref-1")
        self.assertEqual(code, 422)
        _wait_next_window()
        code, _ = self._record_date(cid, "bogus_kind", "2026-09-30", fy=2025, evidence_ref="ev-ref-1")
        self.assertEqual(code, 422)
        _wait_next_window()
        code, _ = self._record_date(cid, "annual_return_filed", "30-09-2026", fy=2025, evidence_ref="ev-ref-1")
        self.assertEqual(code, 422)
        # fake evidence reference is rejected even with otherwise-valid input
        _wait_next_window()
        code, data = self._record_date(cid, "annual_return_filed", "2026-09-30", fy=2025, evidence_ref="ev-ref-1")
        self.assertEqual(code, 422); self.assertEqual(data.get("code"), "EVIDENCE_INVALID")
        # valid record + audit with previous value on correction
        _wait_next_window()
        code, data = self._record_date(cid, "annual_return_filed", "2026-09-30", fy=2025, job=_job, inv="SD-1")
        self.assertEqual(code, 201, data)
        self.assertIsNone(data.get("previous"))
        _wait_next_window()
        code, data = self._record_date(cid, "annual_return_filed", "2026-10-15", fy=2025, job=_job, inv="SD-1")
        self.assertEqual(code, 201, data)
        self.assertEqual(data.get("previous"), "2026-09-30")
        # retrospective effective cancellation accepted via API
        _wait_next_window()
        code, data = self._record_date(cid, "cancellation_order", "2024-06-10", job=_job, inv="SD-1")
        self.assertEqual(code, 201, data)
        _wait_next_window()
        code, data = self._record_date(cid, "cancellation_effective", "2024-01-01", job=_job, inv="SD-1")
        self.assertEqual(code, 201, data)
        # list + audit trail
        code, data = self.ca.call("GET", f"/api/clients/{cid}/statutory-dates")
        self.assertEqual(code, 200, data)
        kinds = {(r["kind"], r["fy_start"]) for r in data["statutory_dates"]}
        self.assertIn(("annual_return_filed", 2025), kinds)
        self.assertIn(("cancellation_effective", 0), kinds)
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM audit_log WHERE action='statutory_date_recorded' AND detail LIKE ?",
                      (f"%prev=2026-09-30 new=2026-10-15%",)).fetchone()["n"]
        c.close()
        self.assertGreaterEqual(n, 1)
        # retrospective effective date (eff 2024-01-01 < order 2024-06-10, s.29(2))
        # also passes S16_EXCEPTION evidence metadata validation end-to-end
        self._upload_pair(_job, "SD-1", "2024-08-15")
        code, data = self.ca.call("POST", f"/api/jobs/{_job}/evidence/upload",
                                  {"filename": "order.pdf", "content_type": "application/pdf",
                                   "content_base64": base64.b64encode(valid_pdf_bytes()).decode(),
                                   "purpose": "S16_EXCEPTION", "cancellation_order_date": "2024-06-10",
                                   "cancellation_effective_date": "2024-01-01",
                                   "supplier_gstin": "27AAKCS1234A1ZS", "invoice_no": "SD-1", "doc_type": "INV"})
        self.assertEqual(code, 201, data)
        # tenant isolation: Patel CA cannot see Sharma client's dates
        patel = Client(self.port); patel.login("ca@patelassociates.in", "PatelCA@123")
        code, _ = patel.call("GET", f"/api/clients/{cid}/statutory-dates")
        self.assertEqual(code, 404)

    def test_b_per_fy_annual_return_isolation_and_correction(self):
        cid, job = self._make_client_job("PerFy Co", "27AABCW2222B1Z")
        self._upload_pair(job, "PF-1", "2026-01-15")  # FY2025-26 invoice
        d = self._summary(job)
        self.assertEqual(d["summary"]["claim_ready_amount"], "1800.00")
        # FY2024 filed date must NOT affect FY2025-26 invoice
        code, _ = self._record_date(cid, "annual_return_filed", "2026-09-30", fy=2024, job=job, inv="PF-1")
        self.assertEqual(code, 201)
        self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
        self.assertEqual(self._summary(job)["summary"]["claim_ready_amount"], "1800.00")
        # FY2025 filed 2026-09-30 pulls deadline before intended filing (2026-11-20) -> blocked
        _wait_next_window()
        code, _ = self._record_date(cid, "annual_return_filed", "2026-09-30", fy=2025, job=job, inv="PF-1")
        self.assertEqual(code, 201)
        self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
        self.assertEqual(self._summary(job)["summary"]["claim_ready_amount"], "0.00")
        # correction to 2027-01-15 restores ordinary deadline 2026-11-30 -> ready again
        _wait_next_window()
        code, data = self._record_date(cid, "annual_return_filed", "2027-01-15", fy=2025, job=job, inv="PF-1")
        self.assertEqual(code, 201); self.assertEqual(data.get("previous"), "2026-09-30")
        self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
        self.assertEqual(self._summary(job)["summary"]["claim_ready_amount"], "1800.00")

    def test_c_retention_per_fy_due_override_via_api(self):
        cid, _job = self._make_client_job("RetFy Co", "27AABCW3333C1Z")
        self._upload_pair(_job, "RT-1", "2026-01-15")
        c = server.conn()
        c.execute("INSERT INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                  " VALUES('job-ret-fy17','firm-sharma',?,'2017-06','closed','2017-06-28',datetime('now'))", (cid,))
        c.commit(); c.close()
        # F-4: an override EARLIER than the table date is refused (422) — it can
        # never shorten retention; the table date (2020-02-07) remains effective.
        code, data = self._record_date(cid, "annual_return_due", "2020-02-05", fy=2017, job=_job, inv="RT-1")
        self.assertEqual(code, 422, data)
        self.assertEqual(data.get("code"), "DUE_DATE_BEFORE_STATUTORY_MINIMUM")
        _wait_next_window()
        code, _ = self._record_date(cid, "annual_return_due", "2020-12-31", fy=2018, job=_job, inv="RT-1")
        self.assertEqual(code, 201)
        # FY2017 deadline stays table-based 2026-02-07; on 2026-02-06 still protected.
        real = server._today_ist
        try:
            server._today_ist = lambda: date(2026, 2, 6)
            c = server.conn(); out = server.retention_sweep(c); c.close()
            c = server.conn()
            _alive = c.execute("SELECT COUNT(*) n FROM jobs WHERE id='job-ret-fy17'").fetchone()["n"]
            c.close()
            self.assertEqual(_alive, 1)
            server._today_ist = lambda: date(2026, 2, 8)
            c = server.conn(); out = server.retention_sweep(c); c.close()
        finally:
            server._today_ist = real
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM jobs WHERE id='job-ret-fy17'").fetchone()["n"]
        c.close()
        self.assertEqual(n, 0)

    # -- §3/§4 verified filing receipt + invoice-level drift -------------------
    def test_d_verified_filing_receipt_and_backdate_rejection(self):
        cid, job = self._make_client_job("Receipt Co", "27AABCW4444D1Z")
        self._upload_pair(job, "RC-1", "2026-02-10")  # FY25-26, deadline 2026-11-30
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "approved"})
        self.assertEqual(code, 200, data)
        # backdated user-entered date WITHOUT receipt: ignored -> today (Dec 2026) > cutoff
        code, data = self.ca.call("POST", f"/api/jobs/{job}/record-filing",
                                  {"acknowledgement": "ACK-R1", "filing_date": "2026-11-25"})
        self.assertIn(code, (409, 200), data)
        if code == 200:
            self.fail(f"backdated unverified filing_date was honoured: {data}")
        self.assertEqual(data.get("code"), "FILING_DATE_CUTOFF_PASSED")
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM audit_log WHERE action='filing_date_unverified_ignored' AND job_id=?", (job,)).fetchone()["n"]
        c.close()
        self.assertGreaterEqual(n, 1)
        self.assertEqual(self._summary(job)["summary"]["claim_ready_amount"], "0.00")
        # verified receipt flow: second CA uploads FILING_RECEIPT (staff is not
        # assigned to this new client), CA integrity-verifies + substantively
        # reviews (four-eyes: uploader != reviewers)
        ca2 = Client(self.port); ca2.login("ca2@sharmaca.in", "SharmaCA2@123")
        code, up = ca2.call("POST", f"/api/jobs/{job}/evidence/upload",
                                   {"filename": "receipt.pdf", "content_type": "application/pdf",
                                    "content_base64": base64.b64encode(valid_pdf_bytes()).decode(),
                                    "purpose": "FILING_RECEIPT", "filing_date": "2026-11-25",
                                    "acknowledgement": "ACK-R1",
                                    "supplier_gstin": "27AAKCS1234A1ZS", "invoice_no": "RC-1", "doc_type": "INV"})
        self.assertEqual(code, 201, up)
        rid = up["evidence_id"]
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{rid}/verify", {})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{rid}/substantive-verify",
                               {"attestation": "I verified this portal filing receipt against acknowledgement ACK-R1"})
        self.assertEqual(code, 200)
        self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
        # The persisted actual filing evaluation date keeps the expired row blocked
        # (soft blocker): reapproval proceeds with an explicit CA override + note.
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "re-approved at actual filing evaluation", "override": True})
        self.assertEqual(code, 200, data)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/record-filing",
                                  {"acknowledgement": "ACK-R1", "filing_date": "2026-11-25",
                                   "filing_receipt_evidence_id": rid})
        # Receipt date (2026-11-25) differs from the approval snapshot basis
        # (recorded today): eligibility changes -> drift invalidation, and the
        # receipt date is persisted as the filing evaluation date.
        self.assertEqual(code, 409, data)
        self.assertEqual(data.get("code"), "FILING_DATE_CUTOFF_PASSED")
        self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "re-approved at verified receipt date"})
        self.assertEqual(code, 200, data)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/record-filing",
                                  {"acknowledgement": "ACK-R1", "filing_date": "2026-11-25",
                                   "filing_receipt_evidence_id": rid})
        self.assertEqual(code, 200, data)
        self.assertTrue(data.get("filed_recorded"))

    def test_e_invoice_level_snapshot_drift_unit(self):
        # Aggregate unchanged, composition changed -> snapshot MUST differ.
        cid, job = self._make_client_job("Drift Co", "27AABCW5555E1Z")
        c = server.conn()
        def ins(inv, deadline, basis, exc_mode, blockers, amt):
            elig = {"s16": {"s16_4_deadline": deadline, "filing_date_basis": basis,
                            "exception_applied": exc_mode}, "claim_ready_amount": amt}
            c.execute("INSERT INTO recon_results VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (f"rr-{inv}-{amt}-{deadline}", "firm-sharma", job, "books", "MATCHED", inv,
                       "27AAKCS1234A1ZS", "S", "INV", "10000", "1800", "11800", "",
                       json.dumps(blockers), json.dumps(elig)))
        ins("INV-A", "2026-11-30", "intended_statutory_due_date", None, [], "1800.00")
        ins("INV-B", "2025-11-30", "intended_statutory_due_date", None, ["ITC_TIME_LIMIT_REVIEW"], "0.00")
        c.commit()
        before = server._eligibility_snapshot(c, job)
        c.execute("DELETE FROM recon_results WHERE job_id=?", (job,))
        ins("INV-A", "2026-11-30", "actual_return_filing_date", None, ["ITC_TIME_LIMIT_REVIEW"], "0.00")
        ins("INV-B", "2025-11-30", "verified_filing_receipt", "s16_6_revocation_window", [], "1800.00")
        c.commit()
        after = server._eligibility_snapshot(c, job)
        c.close()
        changed = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
        self.assertEqual(sum(float(before[k][3]) for k in before), sum(float(after[k][3]) for k in after))  # aggregate same
        self.assertEqual(len(changed), 2)  # both invoices' decisions changed

    # -- §8 automated scheduler dispatch ---------------------------------------
    def test_f_scheduler_automated_dispatch(self):
        anon = Client(self.port)
        code, _ = anon.call("POST", "/api/auth/reset-request", {"email": STAFF[0]}, csrf=False)
        self.assertEqual(code, 200)
        before = len(captured)
        c = server.conn(); server.dispatch_communications_once(c); c.close()  # NO manual queue trigger
        mine = [json.loads(x["body"]) for x in captured[before:] if json.loads(x["body"]).get("to") == STAFF[0]]
        self.assertGreaterEqual(len(mine), 1)

    def test_g_scheduler_outage_retry_and_stale_restart_recovery(self):
        # provider outage -> failed; restored -> next automatic tick delivers
        anon = Client(self.port)
        code, _ = anon.call("POST", "/api/auth/reset-request", {"email": "ca2@sharmaca.in"}, csrf=False)
        self.assertEqual(code, 200)
        provider_mode["fail"] = True
        try:
            c = server.conn(); server.dispatch_communications_once(c); c.close()
        finally:
            provider_mode["fail"] = False
        c = server.conn()
        row = c.execute("SELECT status FROM communications WHERE to_addr='ca2@sharmaca.in' ORDER BY created_at DESC LIMIT 1").fetchone()
        self.assertEqual(row["status"], "failed")
        # simulate crash mid-processing with a stale claim, then restart-recover via tick
        c.execute("UPDATE communications SET status='processing', claimed_at=datetime('now','-2 hours'), claim_token='stale' WHERE to_addr='ca2@sharmaca.in'")
        c.commit(); c.close()
        before = len(captured)
        c = server.conn(); server.dispatch_communications_once(c); c.close()
        mine = [x for x in captured[before:] if json.loads(x["body"]).get("to") == "ca2@sharmaca.in"]
        self.assertGreaterEqual(len(mine), 1)

    def test_h_concurrent_dispatch_no_duplicate_sends(self):
        anon = Client(self.port)
        for em in ("u1@sharmaca.in",):
            code, _ = anon.call("POST", "/api/auth/reset-request", {"email": STAFF[0]}, csrf=False)
            self.assertEqual(code, 200)
        before = len(captured)
        def worker():
            c = server.conn()
            try:
                server.dispatch_communications_once(c)
            finally:
                c.close()
        ts = [threading.Thread(target=worker) for _ in range(2)]
        for t in ts: t.start()
        for t in ts: t.join(60)
        sent_ids = [json.loads(x["body"]).get("comm_id") for x in captured[before:]]
        self.assertEqual(len(sent_ids), len(set(sent_ids)), sent_ids)  # no comm dispatched twice

    # -- §9 webhook claim errors -------------------------------------------------
    def test_i_webhook_claim_lock_returns_503_not_duplicate(self):
        # create a real comm to deliver against
        code, data = self.ca.call("POST", "/api/jobs/job-cl-acme-2026-11/request-documents", {"channel": "whatsapp"})
        self.assertEqual(code, 200, data)
        c = server.conn()
        comm_id = c.execute("SELECT id FROM communications WHERE job_id='job-cl-acme-2026-11' ORDER BY created_at DESC LIMIT 1").fetchone()["id"]
        c.close()
        payload = {"event_id": "cb-lock-1", "comm_id": comm_id, "firm_id": "firm-sharma",
                   "provider": "whatsapp", "status": "delivered"}
        sig = self._sign(payload, "global-secret")
        lock = server.conn()
        lock.execute("BEGIN IMMEDIATE")
        lock.execute("UPDATE communications SET status=status WHERE id=?", (comm_id,))
        try:
            code, data = self.ca.call("POST", "/api/webhooks/delivery", payload, csrf=False,
                                      extra_headers={"X-Webhook-Signature": sig})
        finally:
            lock.rollback(); lock.close()
        self.assertEqual(code, 503, data)
        self.assertEqual(data.get("code"), "WEBHOOK_CLAIM_UNAVAILABLE")
        # after release the same event processes normally (provider retry works)
        code, data = self.ca.call("POST", "/api/webhooks/delivery", payload, csrf=False,
                                  extra_headers={"X-Webhook-Signature": sig})
        self.assertEqual(code, 200, data)

    def test_j_webhook_claim_unit_error_classification(self):
        h = object.__new__(server.Handler)
        class FakeConn:
            def __init__(self, exc):
                self.exc = exc
            def execute(self, *a):
                raise self.exc
            def rollback(self):
                pass
        with patch.object(server.time, "sleep", lambda *_: None):
            with self.assertRaises(server.WebhookClaimUnavailable):
                h._webhook_claim(FakeConn(sqlite3.OperationalError("database is locked")), "p", "f", "e", "t")
            self.assertFalse(h._webhook_claim(FakeConn(sqlite3.IntegrityError("UNIQUE constraint failed: webhook_events")), "p", "f", "e", "t"))
            with self.assertRaises(server.WebhookClaimUnavailable):
                h._webhook_claim(FakeConn(sqlite3.IntegrityError("NOT NULL constraint failed")), "p", "f", "e", "t")

    # -- §13 durable idempotency ---------------------------------------------------
    def test_k_idempotency_placeholder_blocks_replay_then_recovers(self):
        # Simulate a crashed request: placeholder claimed, response never recorded.
        c = server.conn()
        server.migrate(c)
        _endpoint = "job:job-cl-acme-2026-11:request-documents"
        _req_hash = server.sha256_hex(json.dumps({"channel": "whatsapp"}, sort_keys=True, default=str) + _endpoint)
        kind, _row = server._idem_claim(c, "firm-sharma", "crash-key-1", _endpoint, _req_hash)
        c.close()
        self.assertEqual(kind, "claimed")
        code, data = self.ca.call("POST", "/api/jobs/job-cl-acme-2026-11/request-documents", {"channel": "whatsapp"},
                                  extra_headers={"Idempotency-Key": "crash-key-1"})
        self.assertEqual(code, 409, data)
        self.assertEqual(data.get("code"), "IDEMPOTENCY_IN_PROGRESS")
        # age the placeholder (restart recovery): stale pending is reclaimed, executes once
        c = server.conn()
        c.execute("UPDATE idempotency_keys SET created_at=datetime('now','-1 hour'), lease_expires_at='2001-01-01', heartbeat_at='2001-01-01' WHERE idem_key='crash-key-1'")
        c.commit(); c.close()
        code, data = self.ca.call("POST", "/api/jobs/job-cl-acme-2026-11/request-documents", {"channel": "whatsapp"},
                                  extra_headers={"Idempotency-Key": "crash-key-1"})
        self.assertEqual(code, 200, data)
        code2, data2 = 409, {}
        for _poll in range(20):  # completion persistence may lag briefly under CI load
            code2, data2 = self.ca.call("POST", "/api/jobs/job-cl-acme-2026-11/request-documents", {"channel": "whatsapp"},
                                        extra_headers={"Idempotency-Key": "crash-key-1"})
            if code2 == 200:
                break
            time.sleep(0.5)
        self.assertEqual(code2, 200, data2)
        self.assertEqual(data.get("body") if "body" in data else data, data2.get("body") if "body" in data2 else data2)

    def test_l_idempotency_unavailable_fails_before_side_effects(self):
        with patch.object(server, "_idem_claim", side_effect=server.IdempotencyUnavailable("busy")):
            code, data = self.ca.call("POST", "/api/jobs/job-cl-acme-2026-11/request-documents", {"channel": "email"},
                                      extra_headers={"Idempotency-Key": "fail-key-1"})
        self.assertEqual(code, 503, data)
        self.assertEqual(data.get("code"), "IDEMPOTENCY_UNAVAILABLE")
        # transient lock: real claim succeeds once the lock releases
        locker = server.conn()
        locker.execute("BEGIN IMMEDIATE")
        locker.execute("UPDATE communications SET status=status WHERE firm_id='firm-sharma'")
        result = {}
        def _claim():
            c = server.conn()
            try:
                result["kind"] = server._idem_claim(c, "firm-sharma", "transient-key", "job:x:y", "hash")[0]
            except Exception as ex:  # pragma: no cover
                result["err"] = ex
            finally:
                c.close()
        t = threading.Thread(target=_claim); t.start()
        time.sleep(1.0)
        locker.rollback(); locker.close()
        t.join(30)
        self.assertEqual(result.get("kind"), "claimed", result)

    # -- §11 DELETE body bound ------------------------------------------------------
    def test_m_delete_body_bound(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        big = server.MAX_BODY_BYTES + 1
        conn.request("DELETE", "/api/clients/cl-acme", body=b"x" * 64,
                     headers={"Content-Length": str(big), "Content-Type": "application/json"})
        resp = conn.getresponse(); resp.read(); conn.close()
        self.assertEqual(resp.status, 413)
        # actual oversized declared length via raw socket (partial body):
        # server must reject 413 from the header alone, without reading the body
        import socket as _sock
        s = _sock.create_connection(("127.0.0.1", self.port), timeout=15)
        s.sendall(f"DELETE /api/clients/cl-acme HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {big}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n".encode() + b"x" * 1024)
        s.shutdown(_sock.SHUT_WR)
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        s.close()
        self.assertIn(b" 413", data.split(b"\r\n")[0])
        anon = Client(self.port)
        # normal small DELETE unauthenticated -> 401 (unchanged)
        code, _ = anon.call("DELETE", "/api/clients/cl-acme", {}, csrf=False)
        self.assertEqual(code, 401)

    # -- §12 checkpoint export state --------------------------------------------------
    def test_n_checkpoint_export_states_and_retry(self):
        c = server.conn(); server.migrate(c)
        det = server.verify_chain_detailed(c)
        cp_id = "cp-test-1"
        c.execute("INSERT INTO audit_checkpoints(id,upto_audit_id,head_hash,entry_count,checkpoint_hash,created_by,firm_id,created_at,firm_count,export_status)"
                  " VALUES(?,?,?,?,?,'system:scheduler','system',datetime('now'),0,'pending')",
                  (cp_id, det["upto_id"], det["head_hash"], det["count"], server.checkpoint_hash_for(det["upto_id"], det["head_hash"], det["count"])))
        c.commit(); c.close()
        # unconfigured -> explicit not_configured (never 'exported')
        c = server.conn(); cp = dict(c.execute("SELECT * FROM audit_checkpoints WHERE id=?", (cp_id,)).fetchone())
        status, _err = server._export_checkpoint_row(c, cp)
        self.assertEqual(status, "not_configured")
        # invalid in-DB path -> failed/refused, recorded + audited via apply
        db_dir = os.path.dirname(os.path.realpath(server.DB_PATH))
        os.environ["GST_CHECKPOINT_DIR"] = db_dir
        status, err = server._apply_checkpoint_export(c, cp)
        self.assertEqual(status, "failed"); self.assertIn("inside DB", err)
        row = c.execute("SELECT export_status,export_error FROM audit_checkpoints WHERE id=?", (cp_id,)).fetchone()
        self.assertEqual(row["export_status"], "failed")
        # disk failure: checkpoint dir under a regular file
        blocker = os.path.join(self.tmp, "blocker-file")
        with open(blocker, "w") as f:
            f.write("x")
        os.environ["GST_CHECKPOINT_DIR"] = os.path.join(blocker, "sub")
        cp2 = dict(c.execute("SELECT * FROM audit_checkpoints WHERE id=?", (cp_id,)).fetchone())
        status, err = server._apply_checkpoint_export(c, cp2)
        self.assertEqual(status, "failed")
        # fix the path -> retry succeeds and records exported_at
        # (export dir must be OUTSIDE the DB directory: use a sibling temp root)
        good_dir = os.path.join(tempfile.mkdtemp(prefix="cp-exports-"), "exports")
        os.environ["GST_CHECKPOINT_DIR"] = good_dir
        n = server.retry_checkpoint_exports(c)
        self.assertGreaterEqual(n, 1)
        row = c.execute("SELECT export_status,exported_at FROM audit_checkpoints WHERE id=?", (cp_id,)).fetchone()
        self.assertEqual(row["export_status"], "exported")
        self.assertTrue(row["exported_at"])
        self.assertTrue(any(f.startswith("checkpoint-") for f in os.listdir(good_dir)))
        c.close()
        os.environ.pop("GST_CHECKPOINT_DIR", None)

    # -- §10 login KDF equalisation ------------------------------------------------------
    def test_o_login_kdf_equalised_all_paths(self):
        import hashlib as _hl
        # legacy 120k hash user
        salt = bytes.fromhex("00112233445566778899aabbccddeeff")
        legacy = salt.hex() + "$" + _hl.pbkdf2_hmac("sha256", b"LegacyPw@12345", salt, 120_000).hex()
        c = server.conn()
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash) VALUES('u-kdf-legacy','firm-sharma','kdflegacy@sharmaca.in','L','staff',?)", (legacy,))
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash) VALUES('u-kdf-empty','firm-sharma','kdfempty@sharmaca.in','E','staff','')")
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash) VALUES('u-kdf-current','firm-sharma','kdfcurrent@sharmaca.in','C','staff',?)",
                  (server.hash_password("CurrentPw@12345"),))
        c.commit(); c.close()
        def iters_of(stored):
            s = str(stored or "")
            if s.startswith("v2$"):
                return int(s.split("$")[2])
            return 120_000 if "$" in s else 0
        cases = [("nosuch@nowhere.in", "Whatever@123"), ("kdflegacy@sharmaca.in", "WrongPw@12345"),
                 ("kdfempty@sharmaca.in", "WrongPw@12345"), ("kdfcurrent@sharmaca.in", "WrongPw@12345")]
        totals = {}
        anon = Client(self.port)
        for email, pw in cases:
            calls = []
            real = server.verify_password
            def counting(p, stored, _real=real, _calls=calls):
                _calls.append(iters_of(stored))
                return _real(p, stored)
            try:
                server.verify_password = counting
                code, _ = anon.call("POST", "/api/auth/login", {"email": email, "password": pw}, csrf=False)
            finally:
                server.verify_password = real
            self.assertEqual(code, 401, email)
            totals[email] = sum(calls)
        for email, total in totals.items():
            self.assertEqual(total, server.KDF_ITERATIONS, (email, totals))

    # -- §14 protection export stale-approval --------------------------------------------
    def test_p_protection_export_requires_fresh_approval(self):
        path = os.path.join(os.path.dirname(__file__), "..", "branch_protection_export.json")
        with open(path, encoding="utf-8") as f:
            exp = json.load(f)
        prr = exp["required_pull_request_reviews"]
        self.assertTrue(prr.get("dismiss_stale_reviews"))
        self.assertTrue(prr.get("require_last_push_approval"))
        self.assertEqual(release_check.evaluate(exp), [])


if __name__ == "__main__":
    unittest.main()
