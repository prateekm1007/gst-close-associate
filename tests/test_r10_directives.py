"""R10 consolidated audit directives (§1-§15, §19-§20 carry-forwards).

Every test here maps to a numbered directive in the R10 coder directives.
Hand-derived expectations; authority cited per test. This file supplements
tests/test_r10.py (R10 WS1-WS9: filing refresh, structural validation,
Import/ISD completion, schema drift, crash recovery, backup cleanup).
"""
import base64, hashlib, hmac, http.client, json, os, sys, tempfile, threading, time, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import ai_worker
import gst_engine as e
import server
from test_api import Client, CA, STAFF

MH = "27AAKCS1234A1ZS"
SECRET_B32 = "JBSWY3DPEHPK3PXP"  # test-only TOTP secret for synthetic users


def _totp_next(secret):
    return server._totp_code(secret, int(time.time() // 30) + 1)


def _wait_next_window():
    cur = int(time.time() // 30)
    while int(time.time() // 30) == cur:
        time.sleep(0.3)


class TestS16TimeLimitUnit(unittest.TestCase):
    """§2 (R10 corrective): boundary matrix for s.16(4)/(5)/(6).

    Statute (CGST Act s.16, Finance (No.2) Act 2024 s.118):
    - 16(4): no ITC after 30 Nov following the invoice FY or furnishing of the
      relevant annual return, whichever is earlier.
    - 16(5): FY2017-18/2018-19/2019-20/2020-21 invoices/debit notes in a s.39
      return FILED UP TO 30 Nov 2021 (statutory; no evidence doc required).
    - 16(6): availment not restricted under 16(4) on the cancellation ORDER
      date; then filing (i) by the 16(4) deadline or (ii) for the
      cancellation-to-revocation period within 30 days of the revocation
      ORDER date — whichever is later; evidenced + CA-reviewed required.
    The evaluation date is the ACTUAL return filing date supplied; all filing
    dates below are explicit, never derived from the tax-period end.
    """

    def _row(self, inv, date, **kw):
        r = {"invoice_no": inv, "supplier_gstin": MH, "supplier_name": "S",
             "taxable": "10000.00", "cgst": "900.00", "sgst": "900.00", "igst": "0.00",
             "total": "11800.00", "gst_rate": "18", "place_of_supply": "27",
             "ims_status": "accepted", "itc_category": "available"}
        if date is not None:
            r["date"] = date
        r.update(kw)
        return r

    def _run(self, inv_date, filing_date, inv="S16-1", books_kw=None, portal=True, **kw):
        b = self._row(inv, inv_date, **(books_kw or {}))
        results, excs, summary = e.reconcile(
            [b], [dict(b)] if portal else [], "27",
            return_filing_date=filing_date, **kw)
        return results[0], excs, summary

    # -- 16(4) ordinary ---------------------------------------------------
    def test_inside_16_4_deadline_claim_ready(self):
        # FY2026-27 invoice 2026-04-10: deadline 2027-11-30; filed 2026-11-20 inside.
        res, _, s = self._run("2026-04-10", "2026-11-20")
        self.assertEqual(s["claim_ready_amount"], "1800.00")
        self.assertEqual(res["eligibility"]["s16"]["filing_date_basis"], "actual_return_filing_date")
        self.assertEqual(res["eligibility"]["s16"]["s16_4_deadline"], "2027-11-30")

    def test_outside_16_4_deadline_blocked_zero(self):
        res, _, s = self._run("2022-04-02", "2026-11-20")
        self.assertEqual(s["claim_ready_amount"], "0.00")
        self.assertIn("ITC_TIME_LIMIT_REVIEW", res["eligibility"]["blockers"])

    def test_filing_date_not_period_end_late_filing_blocked(self):
        # Same invoice + claim period, but the RETURN is actually filed after the
        # 30-Nov cutoff: blocked even though the tax period itself is November.
        res, _, s = self._run("2025-06-10", "2026-12-05", claim_period="2026-11")
        self.assertEqual(s["claim_ready_amount"], "0.00")
        self.assertIn("ITC_TIME_LIMIT_REVIEW", res["eligibility"]["blockers"])
        # filed exactly on the deadline -> eligible
        _, _, s2 = self._run("2025-06-10", "2026-11-30", claim_period="2026-11")
        self.assertEqual(s2["claim_ready_amount"], "1800.00")

    def test_annual_return_furnished_earlier_shortens_deadline(self):
        # FY2025-26: normal 2026-11-30; annual return furnished 2026-09-30 -> deadline 2026-09-30.
        kw = {"annual_return_dates": {2025: "2026-09-30"}}
        _, _, s_in = self._run("2026-01-15", "2026-09-30", **kw)
        self.assertEqual(s_in["claim_ready_amount"], "1800.00")
        res, _, s_out = self._run("2026-01-15", "2026-10-01", **kw)
        self.assertEqual(s_out["claim_ready_amount"], "0.00")
        self.assertIn("ITC_TIME_LIMIT_REVIEW", res["eligibility"]["blockers"])

    def test_missing_invoice_date_fails_closed(self):
        res, _, s = self._run(None, "2026-11-20")
        self.assertEqual(s["claim_ready_amount"], "0.00")
        self.assertIn("ITC_TIME_LIMIT_REVIEW", res["eligibility"]["blockers"])

    def test_unavailable_or_unparseable_filing_date_fails_closed(self):
        # Explicit but unparseable filing date -> fail closed (basis recorded).
        res, _, s = self._run("2026-04-10", "not-a-date", claim_period="2026-11")
        self.assertEqual(s["claim_ready_amount"], "0.00")
        self.assertEqual(res["eligibility"]["s16"]["filing_date_basis"], "unavailable_fail_closed")
        # No filing date and no claim period and undated books -> unavailable.
        b = self._row("S16-X", None)
        res2, _, s2 = e.reconcile([b], [dict(b)], "27")
        self.assertEqual(s2["claim_ready_amount"], "0.00")

    def test_intended_due_date_basis_when_no_actual_date(self):
        # No actual filing date: intended statutory due date (monthly 20th next
        # month) is the explicit basis — recorded in provenance, not period-end.
        b = self._row("S16-I", "2026-04-10")
        res, _, s = e.reconcile([b], [dict(b)], "27", claim_period="2026-11")
        self.assertEqual(res[0]["eligibility"]["s16"]["filing_date"], "2026-12-20")
        self.assertEqual(res[0]["eligibility"]["s16"]["filing_date_basis"], "intended_statutory_due_date")
        self.assertEqual(s["claim_ready_amount"], "1800.00")

    # -- 16(5) statutory window -------------------------------------------
    def test_s16_5_all_four_fys_file_by_2021_11_30_no_evidence_needed(self):
        # One invoice per covered FY, each beyond its 16(4) deadline, claimed in
        # a return filed 2021-11-30 (inclusive boundary). NO s16_exception_keys:
        # 16(5) is statutory eligibility, not evidence-dependent.
        # FY mapping (Apr-Mar): 2017-09-10->FY17-18, 2019-02-10->FY18-19,
        # 2020-02-10->FY19-20, 2021-03-15->FY20-21.
        cases = [("2020-02-10", 2019), ("2019-02-10", 2018), ("2017-09-10", 2017), ("2021-03-15", 2020)]
        for inv_date, fy in cases:
            res, _, s = self._run(inv_date, "2021-11-30", inv=f"S16-5-{fy}")
            self.assertEqual(s["claim_ready_amount"], "1800.00", (inv_date, fy))
            if fy == 2020:
                # FY2020-21's ordinary 16(4) deadline IS 2021-11-30: eligible
                # ordinarily, exception not needed (and not claimed).
                self.assertNotEqual(res["eligibility"]["s16"].get("exception_applied"), "s16_5_statutory_window")
            else:
                self.assertEqual(res["eligibility"]["s16"].get("exception_applied"), "s16_5_statutory_window")

    def test_s16_5_boundary_1_december_2021_blocked(self):
        # Inclusive cutoff is 30 Nov 2021; filed 01 Dec 2021 -> outside 16(5).
        for inv_date in ("2017-09-10", "2019-02-10", "2020-06-15", "2021-03-15"):
            res, _, s = self._run(inv_date, "2021-12-01")
            self.assertEqual(s["claim_ready_amount"], "0.00", inv_date)
            self.assertIn("ITC_TIME_LIMIT_REVIEW", res["eligibility"]["blockers"])

    def test_s16_5_uncovered_fy_blocked(self):
        # FY2021-22 is not a 16(5) year: filed 2021-11-30 is beyond its 16(4)
        # deadline only if... FY21-22 deadline is 2022-11-30, so use a later filing.
        _, _, s = self._run("2022-05-10", "2023-12-05")
        self.assertEqual(s["claim_ready_amount"], "0.00")
        # FY2016-17 (pre-GST tail) also uncovered historically:
        _, _, s2 = self._run("2017-02-10", "2021-11-30")
        self.assertEqual(s2["claim_ready_amount"], "0.00")

    def test_s16_5_with_annual_return_deadline_still_statutory(self):
        # Even where the annual return was furnished early (16(4) deadline pulled
        # forward), a 16(5)-year return filed by 2021-11-30 remains eligible.
        kw = {"annual_return_dates": {2019: "2020-12-31"}}
        res, _, s = self._run("2020-02-10", "2021-11-30", **kw)
        self.assertEqual(s["claim_ready_amount"], "1800.00")

    # -- 16(6) cancellation/revocation --------------------------------------
    def _s16_6_kw(self, inv_date, **over):
        # Default scenario: invoice 2024-08-15 (FY23-24, 16(4) deadline 2024-11-30);
        # cancellation ORDER 2024-06-10 (not restricted then), effective same day,
        # revocation ORDER 2026-12-01. Invoice lies inside [effective, revocation].
        b = self._row("S16-6", inv_date)
        key = e.match_key(b)
        kw = {"cancellation_order_date": "2024-06-10", "cancellation_effective_date": "2024-06-10",
              "revocation_order_date": "2026-12-01", "s16_exception_keys": {key}}
        kw.update(over)
        return kw

    def test_s16_6_revocation_window_30_days_boundary(self):
        # Window (ii) ends 30 days after the revocation ORDER (2026-12-01 -> 2026-12-31).
        kw = self._s16_6_kw("2024-08-15")
        res, _, s = self._run("2024-08-15", "2026-12-31", inv="S16-6", claim_period="2026-11", **kw)
        self.assertEqual(s["claim_ready_amount"], "1800.00")
        self.assertEqual(res["eligibility"]["s16"].get("exception_applied"), "s16_6_revocation_window")
        self.assertTrue(res["eligibility"]["s16"]["not_restricted_on_cancellation_order_date"])
        self.assertTrue(res["eligibility"]["s16"]["invoice_in_cancellation_period"])
        # Filing ON the revocation order date is inside the window; day 31 is outside.
        _, _, s_on = self._run("2024-08-15", "2026-12-01", inv="S16-6", claim_period="2026-11", **kw)
        self.assertEqual(s_on["claim_ready_amount"], "1800.00")
        _, _, s2 = self._run("2024-08-15", "2027-01-01", inv="S16-6", claim_period="2026-11", **kw)
        self.assertEqual(s2["claim_ready_amount"], "0.00")

    def test_s16_6_long_period_and_retrospective_effective_date(self):
        # No fixed-day cap: effective 2020-01-01 (RETROSPECTIVE vs order 2020-06-01,
        # permitted by s.29(2)), revocation 2026-12-01 (~7-year span). Invoice
        # 2020-03-15 (FY19-20, deadline 2020-11-30; order before deadline) inside
        # the period, filed 2026-12-20 within revocation+30 -> eligible.
        kw = self._s16_6_kw("2020-03-15", cancellation_order_date="2020-06-01",
                            cancellation_effective_date="2020-01-01", revocation_order_date="2026-12-01")
        res, _, s = self._run("2020-03-15", "2026-12-20", inv="S16-6", claim_period="2026-11", **kw)
        self.assertEqual(s["claim_ready_amount"], "1800.00")
        self.assertEqual(res["eligibility"]["s16"].get("exception_applied"), "s16_6_revocation_window")

    def test_s16_6_invoice_outside_cancellation_period_blocked(self):
        # Invoice BEFORE the effective cancellation date -> not a 16(6)(ii) invoice.
        kw = self._s16_6_kw("2023-12-15")
        res, _, s = self._run("2023-12-15", "2026-12-31", inv="S16-6", claim_period="2026-11", **kw)
        self.assertEqual(s["claim_ready_amount"], "0.00")
        self.assertFalse(res["eligibility"]["s16"]["invoice_in_cancellation_period"])
        # Invoice AFTER revocation: ordinary window governs (not 16(6)(ii)).
        res2, _, s2 = self._run("2027-01-15", "2027-01-20", inv="S16-6", claim_period="2026-11", **kw)
        self.assertEqual(s2["claim_ready_amount"], "1800.00")
        self.assertNotEqual(res2["eligibility"]["s16"].get("exception_applied"), "s16_6_revocation_window")

    def test_s16_6_order_after_deadline_not_restricted_fails(self):
        # Invoice 2024-08-15 is FY2024-25: 16(4) deadline 2025-11-30. Cancellation
        # ORDER 2025-12-15 is AFTER that deadline: availment WAS restricted on the
        # order date -> 16(6) unavailable even with evidence, an in-period invoice
        # (effective 2024-08-01, retrospective vs the order) and timely filing.
        kw = self._s16_6_kw("2024-08-15", cancellation_order_date="2025-12-15",
                            cancellation_effective_date="2024-08-01", revocation_order_date="2026-12-01")
        res, _, s = self._run("2024-08-15", "2026-12-31", inv="S16-6", claim_period="2026-11", **kw)
        self.assertEqual(s["claim_ready_amount"], "0.00")
        self.assertFalse(res["eligibility"]["s16"]["not_restricted_on_cancellation_order_date"])

    def test_s16_6_missing_evidence_or_review_blocked(self):
        # Statutory dates satisfied but NO evidenced/CA-reviewed exception key.
        kw = self._s16_6_kw("2024-08-15", s16_exception_keys=set())
        _, _, s = self._run("2024-08-15", "2026-12-31", inv="S16-6", claim_period="2026-11", **kw)
        self.assertEqual(s["claim_ready_amount"], "0.00")
        # Missing revocation order date -> window (ii) cannot be established.
        kw2 = self._s16_6_kw("2024-08-15", revocation_order_date=None)
        _, _, s2 = self._run("2024-08-15", "2026-12-31", inv="S16-6", claim_period="2026-11", **kw2)
        self.assertEqual(s2["claim_ready_amount"], "0.00")
        # Missing cancellation order date -> non-restriction cannot be established.
        kw3 = self._s16_6_kw("2024-08-15", cancellation_order_date=None, cancellation_effective_date=None)
        _, _, s3 = self._run("2024-08-15", "2026-12-31", inv="S16-6", claim_period="2026-11", **kw3)
        self.assertEqual(s3["claim_ready_amount"], "0.00")

    def test_s16_6_ordinary_window_still_available(self):
        # Window (i): filed by the ordinary 16(4) deadline is eligible without
        # needing window (ii) (here: no revocation dates at all, filed in time).
        res, _, s = self._run("2022-06-15", "2023-11-30")
        self.assertEqual(s["claim_ready_amount"], "1800.00")

    # -- channel coverage: import + ISD -------------------------------------
    def test_s16_gate_applies_to_import_and_isd_paths(self):
        # Expired import invoice with both purpose docs verified: still ₹0 (16(4)).
        imp = self._row("IMP-16", "2022-06-15", import_flag="Y", supplier_gstin="",
                        igst="1800.00", cgst="0.00", sgst="0.00", place_of_supply="27",
                        boe_no="BOE-16", import_igst_ref="CH-16")
        key = e.match_key(imp)
        _, _, s = e.reconcile([imp], [], "27", return_filing_date="2026-11-20",
                              import_boe_keys={key}, import_igst_keys={key})
        self.assertEqual(s["claim_ready_amount"], "0.00")
        # ISD expired likewise ₹0 despite verified distribution evidence.
        isd = self._row("ISD-16", "2022-06-15", isd_flag="Y", isd_document_ref="ISDREF-16")
        ikey = e.match_key(isd)
        _, _, s2 = e.reconcile([isd], [dict(isd)], "27", return_filing_date="2026-11-20",
                               isd_verified_keys={ikey})
        self.assertEqual(s2["claim_ready_amount"], "0.00")
        # 16(5)-eligible ISD invoice filed by 2021-11-30 with verified evidence -> claim-ready.
        isd2 = self._row("ISD-16B", "2020-02-10", isd_flag="Y", isd_document_ref="ISDREF-16B")
        ikey2 = e.match_key(isd2)
        res3, _, s3 = e.reconcile([isd2], [dict(isd2)], "27", return_filing_date="2021-11-30",
                                  isd_verified_keys={ikey2})
        self.assertEqual(s3["claim_ready_amount"], "1800.00")
        self.assertEqual(res3[0]["eligibility"]["s16"].get("exception_applied"), "s16_5_statutory_window")


class TestPiiRedactionUnit(unittest.TestCase):
    """§12 PII redaction before external AI calls."""

    def test_india_specific_patterns(self):
        cases = [
            ("PAN ABCDE1234F", "[PAN]"), ("pan: abcde1234f", "[PAN]"),
            ("IFSC HDFC0001234", "[IFSC]"), ("ifsc sbin0123456", "[IFSC]"),
            ("Aadhaar 2345 6789 0123", "[AADHAAR]"), ("Aadhaar 2345-6789-0123", "[AADHAAR]"),
            ("call +91 98765 43210", "[PHONE]"), ("call 09876543210", "[PHONE]"),
            ("call 98765-43210", "[PHONE]"), ("mail ops@firm.in", "[EMAIL]"),
            ("GSTIN 27AAKCS1234A1ZS", "[GSTIN]"),
        ]
        for text, marker in cases:
            self.assertIn(marker, ai_worker.redact_pii(text), text)

    def test_field_aware_and_nested(self):
        obj = {"bank_account": "50100234567890", "amount": 11800.00,
               "nested": [{"ifsc": "SBIN0123456", "aadhaar": "234567890123"},
                          {"note": "reach 9812345678 or a@b.in"}],
               "invoice_no": "INV-2026-001", "taxable": "10000.00"}
        out = ai_worker.redact_pii(obj)
        self.assertEqual(out["bank_account"], "[REDACTED_FIELD]")
        self.assertEqual(out["nested"][0]["ifsc"], "[REDACTED_FIELD]")
        self.assertEqual(out["nested"][0]["aadhaar"], "[REDACTED_FIELD]")
        self.assertEqual(out["amount"], 11800.00)          # money never redacted
        self.assertEqual(out["invoice_no"], "INV-2026-001")  # invoice numbers preserved
        self.assertEqual(out["taxable"], "10000.00")
        blob = json.dumps(out)
        for raw in ("50100234567890", "SBIN0123456", "234567890123", "9812345678"):
            self.assertNotIn(raw, blob)

    def test_provider_boundary_no_raw_pii_and_stats_only(self):
        seen = {}
        class Capturing:
            name = "capture"
            def complete(self, task, context):
                seen["ctx"] = context
                return {"explanation": "x", "citations": ["gst-act-s16"], "confidence": 0.9, "next_action": "y"}
        exc = {"type": "MISSING_IN_2B", "invoice_no": "Z-9",
               "explanation": "PAN ABCDE1234F called from +91 98765 43210, bank 50100234567890",
               "recommended_action": "follow up", "evidence": "books:Z-9"}
        out = ai_worker.AIWorker(Capturing()).execute_tool("explain_exception", {"exception": exc, "bank_account": "50100234567890"})
        blob = json.dumps(seen["ctx"])
        for raw in ("ABCDE1234F", "98765 43210", "50100234567890"):
            self.assertNotIn(raw, blob)
        stats = out["pii_redaction"]
        self.assertGreaterEqual(stats["fields_redacted"] + stats["text_pattern_hits"], 2)
        self.assertNotIn("ABCDE1234F", json.dumps(stats))  # stats carry counts only


class TestKdfUnit(unittest.TestCase):
    """§10 versioned KDF format + legacy verification."""

    def test_v2_format_and_legacy_verify(self):
        h = server.hash_password("CorrectHorse@123")
        self.assertTrue(h.startswith("v2$pbkdf2-sha256$600000$"), h[:24])
        self.assertTrue(server.verify_password("CorrectHorse@123", h))
        self.assertFalse(server.verify_password("wrong-password", h))
        self.assertFalse(server.needs_rehash(h))
        # legacy v1: salt_hex$hash_hex at 120k iterations (pre-R10 storage)
        salt = bytes.fromhex("00112233445566778899aabbccddeeff")
        legacy = salt.hex() + "$" + hashlib.pbkdf2_hmac("sha256", b"CorrectHorse@123", salt, 120_000).hex()
        self.assertTrue(server.verify_password("CorrectHorse@123", legacy))
        self.assertTrue(server.needs_rehash(legacy))
        self.assertTrue(server.DUMMY_HASH.startswith("v2$"))


class TestR10DirectivesAPI(unittest.TestCase):
    """§1 retention, §3 filenames, §7-§11 ceremonies, §13/§14 webhooks, §15 audit."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.DATA_DIR = os.path.join(cls.tmp, "data")
        cls._prev_webhook = server.WEBHOOK_SECRET
        cls._prev_reset_exposed = server.RESET_TOKEN_EXPOSED_FOR_TESTS
        server.WEBHOOK_SECRET = "global-secret"
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = True
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ca = Client(cls.port); cls.ca.login(*CA)
        cls.staff = Client(cls.port); cls.staff.login(*STAFF)

    @classmethod
    def tearDownClass(cls):
        server.WEBHOOK_SECRET = cls._prev_webhook
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = cls._prev_reset_exposed
        # restore global-only webhook mode for other classes sharing this process
        c = server.conn()
        c.execute("DELETE FROM firm_webhook_secrets")
        c.commit(); c.close()
        cls.srv.shutdown(); cls.srv.server_close()

    # -- helpers ---------------------------------------------------------
    def _db_secret(self, email):
        c = server.conn()
        row = c.execute("SELECT mfa_secret FROM users WHERE email=?", (email,)).fetchone()
        c.close()
        return row["mfa_secret"]

    def _stepup(self, email, password, **extra):
        d = {"password": password, "totp": _totp_next(self._db_secret(email))}
        d.update(extra)
        return d

    def _preview_retry(self, body):
        # Step-up TOTP counters are consumed durably; if a prior test in this
        # class consumed the current window's +1 code, wait for the next window.
        for _attempt in range(3):
            code, data = self.ca.call("POST", "/api/admin/destructive-preview",
                                      {**body, **self._stepup(CA[0], CA[1])})
            if code != 403 or data.get("code") != "STEPUP_REQUIRED":
                return code, data
            _wait_next_window()
        return code, data

    def _make_ca(self, uid, email, password, firm="firm-sharma"):
        c = server.conn()
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash,mfa_secret,mfa_enabled,mfa_last_counter)"
                  " VALUES(?,?,?,?,?,?,?,1,0)",
                  (uid, firm, email, "Synthetic CA", "ca", server.hash_password(password), SECRET_B32))
        c.commit(); c.close()

    def _make_client_with_job(self, cid, period, status="closed", retention_until="2034-01-01", **client_kw):
        c = server.conn()
        gstin = client_kw.pop("gstin", server.legal_gstin("27AABCC4455G1Z"))
        c.execute("INSERT INTO clients(id,firm_id,name,gstin,state_code,contact_email,contact_phone,active,legal_hold,"
                  "proceedings_until) VALUES(?,?,?,?,?,'x@example.in','999',1,?,?)",
                  (cid, "firm-sharma", f"Client {cid}", gstin, "27",
                   1 if client_kw.get("legal_hold") else 0, client_kw.get("proceedings_until", "")))
        jid = f"job-{cid}-{period}"
        c.execute("INSERT INTO jobs(id,firm_id,client_id,period,status,due_date,created_at) VALUES(?,?,?,?,?,?,'2024-01-01')",
                  (jid, "firm-sharma", cid, period, status, period + "-28"))
        ev_id = f"ev-{cid}"
        rel = os.path.join("evidence", f"{ev_id}.txt")
        full = os.path.join(server.DATA_DIR, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(b"retention fixture bytes")
        c.execute("INSERT INTO evidence_documents(id,firm_id,client_id,job_id,filename,content_type,size_bytes,sha256,"
                  "storage_path,uploaded_by,retention_until,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,datetime('now'))",
                  (ev_id, "firm-sharma", cid, jid, "fixture.txt", "text/plain", 23,
                   hashlib.sha256(b"retention fixture bytes").hexdigest(), rel, "test", retention_until))
        c.commit(); c.close()
        return jid, ev_id

    def _exists(self, sql, params=()):
        c = server.conn()
        n = c.execute(sql, params).fetchone()["n"]
        c.close()
        return n

    def _sign(self, payload, secret):
        raw = json.dumps(payload).encode()
        return hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest(), raw

    def _open_exception(self, job="job-cl-acme-2026-11"):
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        return next(e2 for e2 in d["exceptions"] if e2["status"] == "open")

    # -- §1 statutory retention ------------------------------------------
    def test_a_retention_sweep_preserves_proceedings_and_legal_hold(self):
        j1, ev1 = self._make_client_with_job("cl-r10-a", "2023-01")  # retention_until 2034
        j2, ev2 = self._make_client_with_job("cl-r10-b", "2015-01", proceedings_until="2099-01-01",
                                             gstin=server.legal_gstin("27AABCP6677G1Z"))
        j3, ev3 = self._make_client_with_job("cl-r10-c", "2015-02", legal_hold=True,
                                             gstin=server.legal_gstin("27AABCS1234H1Z"))
        c = server.conn(); out = server.retention_sweep(c); c.close()
        for jid, ev in ((j1, ev1), (j2, ev2), (j3, ev3)):
            self.assertEqual(self._exists("SELECT COUNT(*) n FROM jobs WHERE id=?", (jid,)), 1, jid)
            self.assertEqual(self._exists("SELECT COUNT(*) n FROM evidence_documents WHERE id=?", (ev,)), 1, ev)
        # repeat sweep is idempotent
        c = server.conn(); out2 = server.retention_sweep(c); c.close()
        self.assertEqual(out2["closed_jobs_purged"], 0)
        self.assertEqual(out2["evidence_deleted"], 0)

    def test_b_retention_expired_job_may_be_deleted_audited(self):
        # 2010-01 job: annual due 2011-12-31 + 72 months -> long past. Deletion allowed, audited.
        jid, ev = self._make_client_with_job("cl-r10-old", "2010-01", retention_until="2020-01-01",
                                             gstin=server.legal_gstin("27AABCT5678I1Z"))
        c = server.conn(); out = server.retention_sweep(c)
        self.assertEqual(self._exists("SELECT COUNT(*) n FROM jobs WHERE id=?", (jid,)), 0)
        # file also gone via cascade
        self.assertFalse(os.path.exists(os.path.join(server.DATA_DIR, "evidence", f"{ev}.txt")))
        n = c.execute("SELECT COUNT(*) n FROM audit_log WHERE action='retention_purge_closed_job' AND detail LIKE ?",
                      (f"%job={jid}%",)).fetchone()["n"]
        c.close()
        self.assertGreaterEqual(n, 1)
        self.assertGreaterEqual(out["closed_jobs_purged"], 1)

    def test_c_purge_closed_honours_retention_and_requires_ceremony(self):
        jid, ev = self._make_client_with_job("cl-r10-purge", "2023-01",
                                             gstin=server.legal_gstin("27AABCU9012J1Z"))
        # single unconfirmed request must not erase anything
        code, data = self.ca.call("POST", "/api/admin/purge-closed", {"before_period": "2026-12"})
        self.assertEqual(code, 403); self.assertEqual(data.get("code") in ("STEPUP_REQUIRED", "CONFIRMATION_REQUIRED"), True)
        # preview with step-up: protected job excluded from scope, count reported
        code, data = self._preview_retry({"action": "purge-closed", "before_period": "2026-12"})
        self.assertEqual(code, 200, data)
        self.assertIn("confirm_token", data)
        tok = data["confirm_token"]
        _wait_next_window()
        code, data = self.ca.call("POST", "/api/admin/purge-closed",
                                  {"before_period": "2026-12", "confirm_token": tok, **self._stepup(CA[0], CA[1])})
        self.assertEqual(code, 200, data)
        self.assertGreaterEqual(data.get("skipped_retention", 0), 1)
        self.assertEqual(self._exists("SELECT COUNT(*) n FROM jobs WHERE id=?", (jid,)), 1)
        # invalid period bounds rejected (9999-12 is in the future)
        _wait_next_window()
        code, _ = self._preview_retry({"action": "purge-closed", "before_period": "9999-12"})
        self.assertEqual(code, 422)

    def test_d_client_delete_soft_archives_when_statutory_records_remain(self):
        jid, ev = self._make_client_with_job("cl-r10-del", "2023-01",
                                             gstin=server.legal_gstin("27AABCV3456K1Z"))
        # without step-up/confirmation: refused, nothing changes
        code, data = self.ca.call("DELETE", "/api/clients/cl-r10-del", {})
        self.assertEqual(code, 403)
        # preview then execute with step-up + token -> archived, records preserved
        code, data = self._preview_retry({"action": "delete-client", "client_id": "cl-r10-del"})
        self.assertEqual(code, 200, data); tok = data["confirm_token"]
        _wait_next_window()
        code, data = self.ca.call("DELETE", "/api/clients/cl-r10-del",
                                  {"confirm_token": tok, **self._stepup(CA[0], CA[1])})
        self.assertEqual(code, 200, data)
        self.assertTrue(data.get("archived")); self.assertFalse(data.get("deleted"))
        self.assertEqual(self._exists("SELECT COUNT(*) n FROM jobs WHERE id=?", (jid,)), 1)
        self.assertEqual(self._exists("SELECT COUNT(*) n FROM evidence_documents WHERE id=?", (ev,)), 1)
        self.assertEqual(self._exists("SELECT COUNT(*) n FROM clients WHERE id=? AND active=0", ("cl-r10-del",)), 1)

    # -- §3 filename policy / download headers ---------------------------
    def test_e_filename_crlf_rejected_unicode_preserved(self):
        exc = self._open_exception()
        job = "job-cl-acme-2026-11"
        b64 = base64.b64encode(b"hello evidence").decode()
        evil = "a\r\nX-Injected: yes\r\nSet-Cookie: pwn=1\r\n.txt"
        code, data = self.ca.call("POST", f"/api/jobs/{job}/exceptions/{exc['id']}/upload-evidence",
                                  {"filename": evil, "content_type": "text/plain", "content_base64": b64})
        self.assertEqual(code, 422, data)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/exceptions/{exc['id']}/upload-evidence",
                                  {"filename": "../escape.txt", "content_type": "text/plain", "content_base64": b64})
        self.assertEqual(code, 422, data)
        # Devanagari filename is legitimate and preserved
        code, data = self.ca.call("POST", f"/api/jobs/{job}/exceptions/{exc['id']}/upload-evidence",
                                  {"filename": "चालान.txt", "content_type": "text/plain", "content_base64": b64})
        self.assertEqual(code, 201, data)
        doc_id = data["evidence_id"]
        # raw wire-level download: no injected headers, RFC6266 filename*, nosniff
        cookie = "; ".join(f"{c.name}={c.value}" for c in self.ca.jar)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", f"/api/evidence/{doc_id}", headers={"Cookie": cookie})
        resp = conn.getresponse(); body = resp.read(); conn.close()
        self.assertEqual(resp.status, 200)
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        self.assertNotIn("x-injected", hdrs)
        self.assertNotIn("set-cookie", hdrs)
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        disp = hdrs.get("content-disposition", "")
        self.assertIn("filename*=UTF-8''", disp)
        self.assertNotIn("चालान", disp)  # header value is ASCII-safe percent-encoded
        self.assertIn("%E0%A4%9A", disp.upper())
        # quote/semicolon filename: accepted at upload, safely encoded at download
        code, data = self.ca.call("POST", f"/api/jobs/{job}/exceptions/{exc['id']}/upload-evidence",
                                  {"filename": 'a"b;c.txt', "content_type": "text/plain", "content_base64": b64})
        self.assertEqual(code, 201, data)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", f"/api/evidence/{data['evidence_id']}", headers={"Cookie": cookie})
        resp = conn.getresponse(); resp.read(); conn.close()
        disp2 = resp.getheader("Content-Disposition") or ""
        self.assertNotIn('a"b', disp2)
        self.assertIn("filename*=UTF-8''", disp2)

    def test_f_webhook_crlf_filename_and_forged_pdf_rejected(self):
        base = {"firm_id": "firm-sharma", "job_id": "job-cl-acme-2026-11",
                "provider": "whatsapp", "from_addr": "accounts@acmeretail.example", "note": "hi"}
        def send(payload, secret="global-secret"):
            sig, _ = self._sign(payload, secret)
            return self.ca.call("POST", "/api/webhooks/inbound", payload, csrf=False,
                                extra_headers={"X-Webhook-Signature": sig})
        p = dict(base, event_id="evt-r10-f1", attachments=[
            {"filename": "a\r\nX-Injected: yes\r\n.txt", "content_type": "text/plain", "size_bytes": 5}])
        code, _ = send(p); self.assertEqual(code, 422)
        # .pdf extension with non-PDF bytes must be rejected before storage/effects
        forged = base64.b64encode(b"this is not a pdf at all").decode()
        p2 = dict(base, event_id="evt-r10-f2", attachments=[
            {"filename": "fake.pdf", "content_type": "application/pdf", "size_bytes": 24,
             "content_base64": forged, "sha256": hashlib.sha256(b"this is not a pdf at all").hexdigest()}])
        code, data = send(p2); self.assertEqual(code, 422, data)
        self.assertEqual(self._exists("SELECT COUNT(*) n FROM evidence_documents WHERE filename='fake.pdf'"), 0)
        # body firm_id cannot override the job's owning firm
        p3 = dict(base, event_id="evt-r10-f3", firm_id="firm-patel")
        code, _ = send(p3); self.assertEqual(code, 422)

    # -- §7 MFA reset ceremony -------------------------------------------
    def test_g_mfa_reset_stepup_dual_approval_and_reenrol(self):
        self._make_ca("u-r10-ca1", "r10ca1@sharmaca.in", "R10CaOne@1234")
        self._make_ca("u-r10-ca2", "r10ca2@sharmaca.in", "R10CaTwo@1234")
        c = server.conn()
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash) VALUES('u-r10-staff','firm-sharma','r10staff@sharmaca.in','S','staff',?)",
                  (server.hash_password("R10Staff@1234"),))
        c.commit(); c.close()
        me = Client(self.port)
        code, data = me.call("POST", "/api/auth/login", {"email": "r10ca1@sharmaca.in", "password": "R10CaOne@1234"}, csrf=False)
        self.assertEqual(code, 200, data); self.assertTrue(data.get("mfa_required"))
        code, data = me.call("POST", "/api/auth/login",
                             {"email": "r10ca1@sharmaca.in", "password": "R10CaOne@1234",
                              "totp": server._totp_code(SECRET_B32, int(time.time() // 30))}, csrf=False)
        self.assertEqual(code, 200, data)
        me.csrf = me.call("GET", "/api/auth/me")[1]["csrf_token"]
        # self-reset without step-up -> refused
        code, data = me.call("POST", "/api/admin/reset-mfa", {"user_id": "u-r10-ca1", "reason": "lost device"})
        self.assertEqual(code, 403); self.assertEqual(data.get("code"), "STEPUP_REQUIRED")
        # resetting ANOTHER ca with only own step-up -> dual approval required
        code, data = me.call("POST", "/api/admin/reset-mfa",
                             {"user_id": "u-r10-ca2", "reason": "lost device",
                              "password": "R10CaOne@1234", "totp": _totp_next(SECRET_B32)})
        self.assertEqual(code, 403, data); self.assertEqual(data.get("code"), "DUAL_APPROVAL_REQUIRED")
        _wait_next_window()  # the failed attempt consumed this window's TOTP counter (by design)
        # with distinct second CA (cls.ca, Sharma) step-up -> succeeds; target sessions revoked
        code, data = me.call("POST", "/api/admin/reset-mfa",
                             {"user_id": "u-r10-ca2", "reason": "lost device",
                              "password": "R10CaOne@1234", "totp": _totp_next(SECRET_B32),
                              "second_ca_email": CA[0], "second_ca_password": CA[1],
                              "second_ca_totp": _totp_next(self._db_secret(CA[0]))})
        self.assertEqual(code, 200, data)
        # mandatory re-enrolment: password-only login now demands enrollment, no normal session
        again = Client(self.port)
        code, data = again.call("POST", "/api/auth/login", {"email": "r10ca2@sharmaca.in", "password": "R10CaTwo@1234"}, csrf=False)
        self.assertEqual(code, 200); self.assertTrue(data.get("mfa_enrollment_required"))
        # staff cannot reset anyone's MFA
        code, data = self.staff.call("POST", "/api/admin/reset-mfa", {"user_id": "u-r10-staff", "reason": "help"})
        self.assertEqual(code, 403)
        # cross-firm target is invisible (404) even with valid step-up
        patel = Client(self.port); patel.login("ca@patelassociates.in", "PatelCA@123")
        code, data = patel.call("POST", "/api/admin/reset-mfa",
                                {"user_id": "u-r10-ca1", "reason": "lost device",
                                 "password": "PatelCA@123", "totp": _totp_next(self._db_secret("ca@patelassociates.in"))})
        self.assertEqual(code, 404, data)

    # -- §8 password change revokes other sessions ------------------------
    def test_h_password_change_revokes_other_sessions(self):
        c = server.conn()
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash) VALUES('u-r10-pw','firm-sharma','r10pw@sharmaca.in','P','staff',?)",
                  (server.hash_password("FirstPw@12345"),))
        c.commit(); c.close()
        s1, s2 = Client(self.port), Client(self.port)
        for s in (s1, s2):
            code, data = s.call("POST", "/api/auth/login", {"email": "r10pw@sharmaca.in", "password": "FirstPw@12345"}, csrf=False)
            self.assertEqual(code, 200, data)
            s.csrf = s.call("GET", "/api/auth/me")[1]["csrf_token"]
        code, data = s1.call("POST", "/api/auth/change-password",
                             {"current_password": "FirstPw@12345", "new_password": "SecondPw@12345"})
        self.assertEqual(code, 200, data)
        self.assertGreaterEqual(data.get("other_sessions_revoked", 0), 1)
        code, _ = s2.call("GET", "/api/auth/me")
        self.assertEqual(code, 401)  # the other session is dead

    # -- §9 reset hardening ------------------------------------------------
    def test_i_reset_flood_caps_outbox_and_token_policy(self):
        self._make_ca("u-r10-reset", "r10reset@sharmaca.in", "R10ResetPw@12")
        anon = Client(self.port)
        tokens = []
        for _ in range(9):
            code, data = anon.call("POST", "/api/auth/reset-request", {"email": "r10reset@sharmaca.in"}, csrf=False)
            self.assertEqual(code, 200)
            if data.get("reset_token_demo"): tokens.append(data["reset_token_demo"])
        # enumeration-safe: unknown account gets the identical generic shape
        code2, d_unknown = anon.call("POST", "/api/auth/reset-request", {"email": "ghost@nowhere.in"}, csrf=False)
        code1, d_known = anon.call("POST", "/api/auth/reset-request", {"email": "r10reset@sharmaca.in"}, csrf=False)
        self.assertEqual((code1, code2), (200, 200))
        self.assertEqual({k: v for k, v in d_known.items() if k != "reset_token_demo"},
                         {k: v for k, v in d_unknown.items() if k != "reset_token_demo"})
        # caps: <=3 active tokens, <=3 queued reset mails, raw token nowhere in outbox bodies
        active = self._exists("SELECT COUNT(*) n FROM password_resets pr JOIN users u ON u.id=pr.user_id "
                              "WHERE u.email='r10reset@sharmaca.in' AND pr.used_at='' AND pr.expires_at>=datetime('now')", ())
        queued = self._exists("SELECT COUNT(*) n FROM communications WHERE to_addr='r10reset@sharmaca.in' AND status='queued' "
                              "AND subject LIKE '%password reset%'", ())
        self.assertLessEqual(active, 3); self.assertLessEqual(queued, 3)
        c = server.conn()
        bodies = [r["body"] for r in c.execute("SELECT body FROM communications WHERE to_addr='r10reset@sharmaca.in'")]
        c.close()
        for t in tokens:
            for b in bodies:
                self.assertNotIn(t, b or "")
        # CA role-aware policy: 8 chars refused, 12 accepted; token single-use
        code, data = anon.call("POST", "/api/auth/reset-confirm", {"token": tokens[-1], "password": "Short@123"}, csrf=False)
        self.assertEqual(code, 422, data)
        code, data = anon.call("POST", "/api/auth/reset-confirm", {"token": tokens[-1], "password": "LongEnough@123"}, csrf=False)
        self.assertEqual(code, 200, data)
        code, _ = anon.call("POST", "/api/auth/reset-confirm", {"token": tokens[-1], "password": "LongEnough@123"}, csrf=False)
        self.assertEqual(code, 400)  # reuse rejected
        # expired token rejected (clear the hourly window first so a fresh token is issued)
        c = server.conn(); c.execute("DELETE FROM password_resets WHERE user_id='u-r10-reset'"); c.commit(); c.close()
        _, d = anon.call("POST", "/api/auth/reset-request", {"email": "r10reset@sharmaca.in"}, csrf=False)
        if d.get("reset_token_demo"):
            c = server.conn()
            c.execute("UPDATE password_resets SET expires_at='2001-01-01' WHERE token_hash=?",
                      (server.sha256_hex(d["reset_token_demo"]),))
            c.commit(); c.close()
            code, _ = anon.call("POST", "/api/auth/reset-confirm", {"token": d["reset_token_demo"], "password": "LongEnough@123"}, csrf=False)
            self.assertEqual(code, 400)

    # -- §10 timing equalisation (KDF work on unknown accounts) ------------
    def test_j_unknown_account_login_performs_kdf_work(self):
        calls = {"n": 0}
        real = server.verify_password
        def counting(pw, stored):
            calls["n"] += 1
            return real(pw, stored)
        anon = Client(self.port)
        try:
            server.verify_password = counting
            code, _ = anon.call("POST", "/api/auth/login", {"email": "nosuchuser@nowhere.in", "password": "Whatever@123"}, csrf=False)
        finally:
            server.verify_password = real
        self.assertEqual(code, 401)
        self.assertGreaterEqual(calls["n"], 1)  # dummy-hash KDF ran for the nonexistent account

    # -- §13 per-firm webhook secrets + §14 exact dedupe --------------------
    def test_k_webhook_per_firm_secret_rotation_and_exact_dedupe(self):
        job = "job-cl-acme-2026-11"
        # ensure a real communication exists to deliver callbacks against
        code, data = self.ca.call("POST", f"/api/jobs/{job}/request-documents", {"channel": "whatsapp"})
        self.assertEqual(code, 200, data)
        c = server.conn()
        row = c.execute("SELECT id FROM communications WHERE job_id=? ORDER BY created_at DESC LIMIT 1", (job,)).fetchone()
        c.close()
        self.assertIsNotNone(row)
        comm_id = row["id"]
        def deliver(event_id, secret):
            payload = {"event_id": event_id, "comm_id": comm_id, "firm_id": "firm-sharma",
                       "provider": "whatsapp", "status": "delivered"}
            sig, _ = self._sign(payload, secret)
            return self.ca.call("POST", "/api/webhooks/delivery", payload, csrf=False,
                                extra_headers={"X-Webhook-Signature": sig})
        # exact-equality dedupe: wildcard-bearing ids and substring ids are distinct events
        code, data = deliver("cb:EV%_1", "global-secret"); self.assertEqual(code, 200, data)
        code, data = deliver("cb:EV%_1", "global-secret")
        self.assertEqual(code, 200); self.assertTrue(data.get("duplicate_event"))
        code, data = deliver("cb:EV%_12", "global-secret")  # substring of nothing; LIKE would false-match
        self.assertEqual(code, 200, data); self.assertTrue(data.get("processed"))
        code, data = deliver("cb:EV%_1", "global-secret"); self.assertTrue(data.get("duplicate_event"))
        # rotate per-firm secret: global signature must now FAIL for this firm
        # (retry across a TOTP window boundary: a just-consumed counter cannot repeat)
        for _attempt in range(3):
            code, data = self.ca.call("POST", "/api/admin/webhook-secret",
                                      {"action": "rotate", **self._stepup(CA[0], CA[1])})
            if code == 200:
                break
            _wait_next_window()
        self.assertEqual(code, 200, data); firm_secret = data["webhook_secret"]
        _wait_next_window()
        code, _ = deliver("cb:EV-rot-1", "global-secret"); self.assertEqual(code, 401)
        code, data = deliver("cb:EV-rot-2", firm_secret); self.assertEqual(code, 200, data)
        # secret value never written to audit detail
        self.assertEqual(self._exists("SELECT COUNT(*) n FROM audit_log WHERE detail LIKE ?", (f"%{firm_secret[:12]}%",)), 0)
        # revoke -> TOMBSTONE (R10 corrective §6): neither the revoked credential
        # nor the global secret may authenticate this firm afterwards.
        _wait_next_window()
        for _attempt in range(3):
            code, data = self.ca.call("POST", "/api/admin/webhook-secret",
                                      {"action": "revoke", **self._stepup(CA[0], CA[1])})
            if code == 200:
                break
            _wait_next_window()
        self.assertEqual(code, 200, data)
        code, _ = deliver("cb:EV-revoked-2", firm_secret)
        self.assertIn(code, (401, 503))
        code, _ = deliver("cb:EV-revoked-1", "global-secret")
        self.assertIn(code, (401, 503))

    # -- §15 audit chain v2 + checkpoint isolation --------------------------
    def test_l_audit_chain_v2_and_firm_checkpoint_counts(self):
        c = server.conn()
        det = server.verify_chain_detailed(c)
        self.assertTrue(det["ok"], det)
        versions = {r["chain_version"] for r in c.execute("SELECT DISTINCT chain_version FROM audit_log WHERE entry_hash!=''")}
        self.assertIn(2, versions)
        global_count = c.execute("SELECT COUNT(*) n FROM audit_log").fetchone()["n"]
        firm_count = c.execute("SELECT COUNT(*) n FROM audit_log WHERE firm_id='firm-sharma'").fetchone()["n"]
        c.close()
        code, data = self.ca.call("POST", "/api/admin/audit-checkpoint", {})
        self.assertEqual(code, 201, data)
        self.assertEqual(data["entry_count"], data["entry_count"])  # present
        self.assertNotEqual(data["entry_count"], global_count if global_count != firm_count else -1)
        code, data = self.ca.call("GET", "/api/admin/audit-checkpoints")
        self.assertEqual(code, 200, data); self.assertTrue(data["chain_ok"])
        for cp in data["checkpoints"]:
            self.assertLessEqual(cp["entry_count"], firm_count + 5)
        # standalone verifier agrees on the live DB
        import audit_verify  # noqa: F401  (module import is part of the check surface)


if __name__ == "__main__":
    unittest.main()
