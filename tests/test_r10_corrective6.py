"""R10 round-6 findings F-1..F-13: credit-note over-claim, lease side-effect
fencing, checkpoint production gate, retention floor, client-level statutory
evidence, correction validation, legacy-revoke tombstone, reset-audit flood,
webhook secret encryption, orphan-delete guard, claim receipts, named-party
redaction, doc_type filing snapshots."""
import base64, json, os, sqlite3, sys, tempfile, threading, time, unittest
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import ai_worker
import gst_engine as e
import server
from test_api import Client, CA, STAFF, valid_pdf_bytes

MH = "27AAKCS1234A1ZS"
HDR = "invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_status,itc_category,ims_applicable,itc_category_applicable,doc_type,original_invoice_no,original_invoice_date\n"


def _wait_next_window():
    cur = int(time.time() // 30)
    while int(time.time() // 30) == cur:
        time.sleep(0.3)


class TestCreditNoteOverclaim(unittest.TestCase):
    """F-1: any blocker on a credit note must never remove its reduction."""

    def _row(self, inv, date, taxable, tax, doc="INV", **kw):
        half = str(tax / 2)
        r = {"invoice_no": inv, "date": date, "supplier_gstin": MH, "supplier_name": "S",
             "taxable": taxable, "cgst": half, "sgst": half, "igst": "0.00",
             "total": f"{float(taxable) + tax:.2f}", "gst_rate": "18", "place_of_supply": "27",
             "ims_status": "accepted", "itc_category": "available", "doc_type": doc}
        r.update(kw)
        return r

    def _inv(self):
        return self._row("INV-1", "2026-11-05", "100000.00", 18000.0)

    def _run(self, cn, portal_cn=True):
        inv = self._inv()
        portal = [dict(inv)] + ([dict(cn)] if portal_cn else [])
        res, excs, s = e.reconcile([inv, cn], portal, "27", return_filing_date="2026-12-05")
        return res, excs, s

    def test_cn_old_fy_reduction_applies(self):
        cn = self._row("CN-1", "2022-06-15", "10000.00", 1800.0, doc="CN",
                       original_invoice_no="INV-1", original_invoice_date="2026-11-05")
        _r, _x, s = self._run(cn)
        self.assertEqual(s["claim_ready_amount"], "16200.00")

    def test_cn_incomplete_original_reference_reduction_applies(self):
        cn = self._row("CN-1", "2026-11-20", "10000.00", 1800.0, doc="CN")
        res, excs, s = self._run(cn)
        self.assertEqual(s["claim_ready_amount"], "16200.00")
        self.assertTrue(any(x["type"] == "INCOMPLETE_ORIGINAL_REFERENCE" for x in excs))

    def test_cn_invalid_gstin_reduction_applies(self):
        cn = self._row("CN-1", "2026-11-20", "10000.00", 1800.0, doc="CN", supplier_gstin="BADGSTIN",
                       original_invoice_no="INV-1", original_invoice_date="2026-11-05")
        _r, excs, s = self._run(cn)
        self.assertEqual(s["claim_ready_amount"], "16200.00")

    def test_cn_missing_in_2b_reduction_applies(self):
        cn = self._row("CN-1", "2026-11-20", "10000.00", 1800.0, doc="CN",
                       original_invoice_no="INV-1", original_invoice_date="2026-11-05")
        _r, excs, s = self._run(cn, portal_cn=False)
        self.assertEqual(s["claim_ready_amount"], "16200.00")
        self.assertTrue(any(x["type"] == "MISSING_IN_2B" for x in excs))

    def test_cn_in_year_baseline_and_dn_old_fy_still_gated(self):
        cn = self._row("CN-1", "2026-11-20", "10000.00", 1800.0, doc="CN",
                       original_invoice_no="INV-1", original_invoice_date="2026-11-05")
        _r, _x, s = self._run(cn)
        self.assertEqual(s["claim_ready_amount"], "16200.00")
        dn = self._row("DN-1", "2022-06-15", "10000.00", 1800.0, doc="DN",
                       original_invoice_no="INV-1", original_invoice_date="2026-11-05")
        _r2, _x2, s2 = self._run(dn)
        self.assertEqual(s2["claim_ready_amount"], "18000.00")  # DN gated: no extra claim


class TestRetentionFloorAndOrphan(unittest.TestCase):
    """F-4 + F-10."""

    def test_override_cannot_shorten_below_table(self):
        self.assertEqual(server.statutory_retention_deadline("2023-01", annual_due="2000-01-01"), date(2029, 12, 31))
        self.assertEqual(server.statutory_retention_deadline("2023-01", annual_due="2030-06-01"), date(2036, 6, 1))

    def test_delete_missing_job_raises(self):
        tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(tmp, "t.db")
        c = server.conn(); server.migrate(c); c.close()
        c = server.conn()
        try:
            with self.assertRaises(server.RetentionError):
                server._delete_job_data(c, "firm-x", "no-such-job")
        finally:
            c.close()


class TestNamedPartyRedaction(unittest.TestCase):
    """F-12."""

    def test_named_party_fields_redacted(self):
        obj = {"customer_name": "Acme Retail Pvt Ltd", "supplier_name": "Shree Traders",
               "contact_name": "Ramesh Gupta", "invoice_no": "INV-2026-001", "amount": 11800.00}
        out = ai_worker.redact_pii(obj)
        self.assertEqual(out["customer_name"], "[REDACTED_FIELD]")
        self.assertEqual(out["supplier_name"], "[REDACTED_FIELD]")
        self.assertEqual(out["contact_name"], "[REDACTED_FIELD]")
        self.assertEqual(out["invoice_no"], "INV-2026-001")
        self.assertEqual(out["amount"], 11800.00)


captured = []


class FakeProvider(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        captured.append({"body": body})
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(b'{"id":"p1","status":"DELIVERED"}')


class TestCorrective6API(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.DATA_DIR = os.path.join(cls.tmp, "data")
        cls._saved = {
            "GST_RESET_ENCRYPTION_KEY": os.environ.get("GST_RESET_ENCRYPTION_KEY"),
            "GST_WEBHOOK_SECRET_ENCRYPTION_KEY": os.environ.get("GST_WEBHOOK_SECRET_ENCRYPTION_KEY"),
            "GST_CHECKPOINT_DIR": os.environ.get("GST_CHECKPOINT_DIR"),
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
        cls.ca2 = Client(cls.port); cls.ca2.login("ca2@sharmaca.in", "SharmaCA2@123")

    @classmethod
    def tearDownClass(cls):
        server.PROVIDER_URLS.update(cls._saved["urls"])
        server.PROVIDER_SECRET = cls._saved["PROVIDER_SECRET"]
        server.WEBHOOK_SECRET = cls._saved["WEBHOOK_SECRET"]
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = cls._saved["RESET_TOKEN_EXPOSED_FOR_TESTS"]
        server.PRODUCTION_MODE = cls._saved["PRODUCTION_MODE"]
        for k in ("GST_RESET_ENCRYPTION_KEY", "GST_WEBHOOK_SECRET_ENCRYPTION_KEY", "GST_CHECKPOINT_DIR"):
            if cls._saved[k] is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = cls._saved[k]
        c = server.conn(); c.execute("DELETE FROM firm_webhook_secrets"); c.commit(); c.close()
        cls.provider.shutdown(); cls.provider.server_close()
        cls.srv.shutdown(); cls.srv.server_close()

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

    def _upload_statutory_doc(self, job, purpose, meta, invoice=None):
        body = {"filename": "statutory.pdf", "content_type": "application/pdf",
                "content_base64": base64.b64encode(valid_pdf_bytes()).decode(),
                "purpose": purpose, **meta}
        if invoice:
            body.update({"supplier_gstin": MH, "invoice_no": invoice, "doc_type": "INV"})
        code, up = self.ca2.call("POST", f"/api/jobs/{job}/evidence/upload", body)
        self.assertEqual(code, 201, up)
        doc_id = up["evidence_id"]
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{doc_id}/verify", {})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{doc_id}/substantive-verify",
                               {"attestation": "Reviewed statutory evidence against portal records"})
        self.assertEqual(code, 200)
        return doc_id

    def _post_date_retry(self, cid, kind, date_v, fy, doc_id):
        for _attempt in range(3):
            code, data = self.ca.call("POST", f"/api/clients/{cid}/statutory-dates",
                                      {"kind": kind, "date": date_v, "fy_start": fy,
                                       "reason": "statutory date per portal records", "evidence_ref": doc_id,
                                       **self._stepup(CA[0], CA[1])})
            if code != 403 or data.get("code") != "STEPUP_REQUIRED":
                return code, data
            _wait_next_window()
        return code, data

    # -- F-5 client-level evidence (nil-return client) + F-6 correction ------------
    def test_a_client_level_statutory_evidence_and_correction(self):
        cid, job = self._make_client_job("NilReturn Co", "27AABCZ4444D1Z")
        # job has NO books invoices: client-level upload without invoice_no must work
        doc_id = self._upload_statutory_doc(job, "STATUTORY_DATE", {"fy_start": 2025, "date_value": "2026-09-30"})
        code, data = self._post_date_retry(cid, "annual_return_filed", "2026-09-30", 2025, doc_id)
        self.assertEqual(code, 201, data)
        # correction: new evidence with the NEW date (differs from recorded) validates
        # against the proposed date, audits prev->new
        _wait_next_window()
        doc2 = self._upload_statutory_doc(job, "STATUTORY_DATE", {"fy_start": 2025, "date_value": "2026-10-15"})
        code, data = self._post_date_retry(cid, "annual_return_filed", "2026-10-15", 2025, doc2)
        self.assertEqual(code, 201, data)
        self.assertEqual(data.get("previous"), "2026-09-30")
        # due date earlier than statutory table minimum -> 422
        _wait_next_window()
        doc3 = self._upload_statutory_doc(job, "STATUTORY_DATE", {"fy_start": 2022, "date_value": "2000-01-01"})
        code, data = self._post_date_retry(cid, "annual_return_due", "2000-01-01", 2022, doc3)
        self.assertEqual(code, 422, data)
        self.assertEqual(data.get("code"), "DUE_DATE_BEFORE_STATUTORY_MINIMUM")

    # -- F-7 legacy revoke tombstone -----------------------------------------------------
    def test_b_legacy_revoke_creates_tombstone_blocks_global(self):
        patel = Client(self.port); patel.login("ca@patelassociates.in", "PatelCA@123")
        h = object.__new__(server.Handler)
        c = server.conn()
        self.assertEqual(h._resolve_webhook_secret(c, "firm-patel"), "global-secret")  # legacy fallback pre-revoke
        c.close()
        code, data = patel.call("POST", "/api/admin/webhook-secret",
                                {"action": "revoke", **self._stepup("ca@patelassociates.in", "PatelCA@123")})
        self.assertEqual(code, 200, data)
        self.assertTrue(data.get("tombstone_created"))
        c = server.conn()
        self.assertEqual(h._resolve_webhook_secret(c, "firm-patel"), "")
        row = c.execute("SELECT revoked_at FROM firm_webhook_secrets WHERE firm_id='firm-patel'").fetchone()
        c.close()
        self.assertTrue(row["revoked_at"])

    # -- F-9 webhook secret encryption -------------------------------------------------------
    def test_c_webhook_secret_encrypted_at_rest(self):
        os.environ["GST_WEBHOOK_SECRET_ENCRYPTION_KEY"] = "ffeeddccbbaa99887766554433221100" * 2
        try:
            code, data = self.ca.call("POST", "/api/admin/webhook-secret",
                                      {"action": "rotate", **self._stepup(CA[0], CA[1])})
            self.assertEqual(code, 200, data)
            secret = data["webhook_secret"]
            c = server.conn()
            stored = c.execute("SELECT secret_text FROM firm_webhook_secrets WHERE firm_id='firm-sharma'").fetchone()[0]
            self.assertTrue(stored.startswith("enc1:"), stored[:20])
            self.assertNotIn(secret, stored)
            h = object.__new__(server.Handler)
            self.assertEqual(h._resolve_webhook_secret(c, "firm-sharma"), secret)
            c.close()
            # production gate requires the key
            errs = server.production_gate_errors(True, False, True, True, False,
                                                 checkpoint_dir_ok=True, webhook_encryption_ok=False)
            self.assertTrue(any("webhook secret encryption" in e for e in errs))
        finally:
            os.environ.pop("GST_WEBHOOK_SECRET_ENCRYPTION_KEY", None)
            c = server.conn(); c.execute("DELETE FROM firm_webhook_secrets WHERE firm_id='firm-sharma'"); c.commit(); c.close()

    # -- F-3 production checkpoint gate + not_configured retry --------------------------------
    def test_d_checkpoint_production_gate_and_retry_not_configured(self):
        # gate: missing dir / relative dir / inside-DB dir all refuse
        saved_dir = os.environ.pop("GST_CHECKPOINT_DIR", None)
        try:
            ok, _e = server._checkpoint_dir_probe()
            self.assertFalse(ok)
            os.environ["GST_CHECKPOINT_DIR"] = "relative/path"
            ok, _e = server._checkpoint_dir_probe()
            self.assertFalse(ok)
            os.environ["GST_CHECKPOINT_DIR"] = os.path.dirname(os.path.realpath(server.DB_PATH))
            ok, _e = server._checkpoint_dir_probe()
            self.assertFalse(ok)
            errs = server.production_gate_errors(True, False, True, True, False, checkpoint_dir_ok=False)
            self.assertTrue(any("checkpoint" in e for e in errs))
        finally:
            if saved_dir is None:
                os.environ.pop("GST_CHECKPOINT_DIR", None)
            else:
                os.environ["GST_CHECKPOINT_DIR"] = saved_dir
        # not_configured row exports after configuration (retry includes it)
        c = server.conn(); server.migrate(c)
        det = server.verify_chain_detailed(c)
        c.execute("INSERT INTO audit_checkpoints(id,upto_audit_id,head_hash,entry_count,checkpoint_hash,created_by,firm_id,created_at,firm_count,export_status)"
                  " VALUES('cp-nc-1',?,?,?,?,?,'system',datetime('now'),0,'not_configured')",
                  (det["upto_id"], det["head_hash"], det["count"],
                   server.checkpoint_hash_for(det["upto_id"], det["head_hash"], det["count"]), "system:scheduler"))
        c.commit(); c.close()
        good = tempfile.mkdtemp(prefix="cp-nc-")
        os.environ["GST_CHECKPOINT_DIR"] = os.path.join(good, "exports")
        try:
            c = server.conn(); n = server.retry_checkpoint_exports(c); c.close()
            self.assertGreaterEqual(n, 1)
            c = server.conn()
            row = c.execute("SELECT export_status FROM audit_checkpoints WHERE id='cp-nc-1'").fetchone()
            c.close()
            self.assertEqual(row["export_status"], "exported")
        finally:
            os.environ.pop("GST_CHECKPOINT_DIR", None)

    # -- F-8 reset audit flood ------------------------------------------------------------------
    def test_e_reset_throttle_audit_capped(self):
        anon = Client(self.port)
        email = "ca2@sharmaca.in"
        for _ in range(300):
            code, _d = anon.call("POST", "/api/auth/reset-request", {"email": email}, csrf=False)
            self.assertEqual(code, 200)
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM audit_log WHERE action='password_reset_throttled' AND actor=?", (email,)).fetchone()["n"]
        c.close()
        self.assertLessEqual(n, 3)

    # -- F-2 fenced commit (unit-level pause/resume) ----------------------------------------------
    def test_f_fenced_commit_refused_after_reclaim(self):
        endpoint = "job:job-cl-acme-2026-11:request-documents"
        req_hash = server.sha256_hex(json.dumps({"channel": "whatsapp"}, sort_keys=True, default=str) + endpoint)
        ca = server.conn()
        try:
            kind_a, token_a = server._idem_claim(ca, "firm-sharma", "fence2-key", endpoint, req_hash, data={"channel": "whatsapp"})
            self.assertEqual(kind_a, "claimed")
            ca._fence = ("firm-sharma", "fence2-key", endpoint, token_a)
            # lease expires; B reclaims with a new generation (CAS on old token)
            c2 = server.conn()
            c2.execute("UPDATE idempotency_keys SET lease_expires_at='2001-01-01', heartbeat_at='2001-01-01' WHERE idem_key='fence2-key'")
            c2.commit(); c2.close()
            cb = server.conn()
            kind_b, token_b = server._idem_claim(cb, "firm-sharma", "fence2-key", endpoint, req_hash, data={"channel": "whatsapp"})
            cb.close()
            self.assertEqual(kind_b, "claimed")
            self.assertNotEqual(token_a, token_b)
            # A now resumes: prepares its side effect and tries to commit -> fenced
            # out at commit time, side effect rolled back.
            ca.execute("UPDATE jobs SET last_error='worker-A side effect' WHERE id='job-cl-acme-2026-11'")
            with self.assertRaises(server.FencingLost):
                ca.commit()
        finally:
            ca.close()
        c = server.conn()
        row = c.execute("SELECT last_error FROM jobs WHERE id='job-cl-acme-2026-11'").fetchone()
        c.close()
        self.assertNotEqual(row["last_error"], "worker-A side effect")

    # -- F-11 receipts on approvals/recon_runs ------------------------------------------------------
    def test_g_approval_and_recon_receipts_stamped(self):
        cid, job = self._make_client_job("Receipts Co", "27AABCZ5555E1Z")
        row = f"RC-9,2026-01-15,{MH},MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,accepted,available,Y,Y,INV,,\n"
        for kind in ("books", "gstr2b"):
            code, d = self.ca.call("POST", f"/api/jobs/{job}/upload",
                                   {"kind": kind, "filename": f"{kind}.csv", "content_text": HDR + row},
                                   extra_headers={"Idempotency-Key": f"rcpt-{kind}-1"})
            self.assertEqual(code, 200, d)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "ok"},
                                  extra_headers={"Idempotency-Key": "rcpt-approve-1"})
        self.assertEqual(code, 200, data)
        c = server.conn()
        ap = c.execute("SELECT idem_key FROM approvals WHERE job_id=? ORDER BY created_at DESC LIMIT 1", (job,)).fetchone()
        rr = c.execute("SELECT idem_key FROM recon_runs WHERE job_id=? ORDER BY created_at DESC LIMIT 1", (job,)).fetchone()
        c.close()
        self.assertEqual(ap["idem_key"], "rcpt-approve-1")
        self.assertTrue(rr["idem_key"])  # stamped by the keyed upload/approve reruns
        # a different claim cannot be satisfied by this approval receipt
        _kind, recon = server._idem_claim(server.conn(), "firm-sharma", "other-key", f"job:{job}:approve",
                                          server.sha256_hex("other"), data={})
        self.assertEqual(_kind, "claimed")  # fresh claim, not reconciled to rcpt-approve-1


if __name__ == "__main__":
    unittest.main()
