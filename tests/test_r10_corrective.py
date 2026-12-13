"""R10 corrective directives (§2-§7 of the owner audit): exact Section 36
retention arithmetic, genuine PDF/image parsing, working password/MFA-reset
delivery, per-firm webhook revocation tombstone, Unicode filename policy.
Supplements test_r10_directives.py (Section 16 boundary matrix lives there).
"""
import base64, hashlib, json, os, re, struct, sys, tempfile, threading, time, unittest, zlib
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF, valid_pdf_bytes, valid_jpeg_bytes

SECRET_B32 = "JBSWY3DPEHPK3PXP"


def _fab_pdf():
    """Marker-satisfying fabrication (balanced objs, trailer, startxref, EOF)
    that FAILS genuine pypdf strict parsing (broken stream length/xref)."""
    return (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R>>endobj\n"
            b"4 0 obj<</Length 9999>>stream\nshort\nendstream endobj\n"
            b"trailer<</Root 1 0 R/Size 5>>\nstartxref\n9\n%%EOF\n")


def _fab_png():
    """PNG with correct chunk CRCs/IHDR/IEND but corrupt IDAT payload."""
    def chunk(t, data):
        c = struct.pack(">I", len(data)) + t + data
        return c + struct.pack(">I", zlib.crc32(t + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x01")  # far too short for 2x2 RGB scanlines
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def _fab_jpeg():
    """JPEG truncated mid-scan with EOI appended: markers present, decode fails."""
    raw = valid_jpeg_bytes()
    return raw[: len(raw) // 2] + b"\xff\xd9"


class TestRetentionBoundaries(unittest.TestCase):
    """Corrective §3: exact calendar arithmetic, per-FY due dates, disposal+1y."""

    def test_exact_deadline_dates_per_fy(self):
        D = server.statutory_retention_deadline
        # FY2023-24 (period Jan-Mar 2024): due 31-12-2024 + 72mo = 31-12-2030 (not 28th!)
        self.assertEqual(D("2024-01"), date(2030, 12, 31))
        self.assertEqual(D("2023-05"), date(2030, 12, 31))  # FY2023-24 as Apr23-Mar24 FY start 2023
        # Notified extensions (s.44): FY17-18->07-02-2020, FY18-19->31-12-2020,
        # FY19-20->31-03-2021, FY20-21->28-02-2022.
        self.assertEqual(D("2017-06"), date(2026, 2, 7))
        self.assertEqual(D("2018-06"), date(2026, 12, 31))
        self.assertEqual(D("2019-06"), date(2027, 3, 31))
        self.assertEqual(D("2020-06"), date(2028, 2, 28))
        # F-4: an earlier override cannot shorten below the table date (max wins);
        # a later override extends.
        self.assertEqual(D("2017-06", annual_due="2020-02-05"), date(2026, 2, 7))
        self.assertEqual(D("2017-06", annual_due="2020-03-01"), date(2026, 3, 1))

    def test_add_months_calendar_exactness(self):
        A = server._add_months
        self.assertEqual(A(date(2020, 12, 31), 72), date(2026, 12, 31))
        self.assertEqual(A(date(2020, 2, 29), 12), date(2021, 2, 28))   # leap -> clamp
        self.assertEqual(A(date(2021, 1, 31), 1), date(2021, 2, 28))
        self.assertEqual(A(date(2020, 3, 31), 72), date(2026, 3, 31))

    def test_proceedings_disposal_plus_one_year_later_wins(self):
        D = server.statutory_retention_deadline
        base = D("2020-06")  # 2028-02-28
        # disposal+1y earlier than normal deadline -> normal wins
        self.assertEqual(D("2020-06", proceedings_final_disposal="2026-01-15"), base)
        # disposal+1y later -> proviso wins
        self.assertEqual(D("2020-06", proceedings_final_disposal="2027-06-01"), date(2028, 6, 1))
        # legacy proceedings_until honoured as disposal fallback
        self.assertEqual(D("2020-06", proceedings_until="2027-06-01"), date(2028, 6, 1))
        # document retention extension wins over both
        self.assertEqual(D("2020-06", doc_max="2031-05-05"), date(2031, 5, 5))
        # legal hold indefinite
        self.assertEqual(D("2020-06", legal_hold=True), date(9999, 12, 31))


class TestProtectionExport(unittest.TestCase):
    """Corrective §9: committed branch-protection export must itself evaluate
    compliant via release_check.evaluate (independently verifiable from repo)."""

    def test_exported_protection_is_compliant(self):
        import release_check
        path = os.path.join(os.path.dirname(__file__), "..", "branch_protection_export.json")
        with open(path, encoding="utf-8") as f:
            exported = json.load(f)
        self.assertEqual(release_check.evaluate(exported), [])


class TestParserValidation(unittest.TestCase):
    """Corrective §4: marker-satisfying fabrications fail genuine parsing."""

    def test_fabrications_fail_valid_pass(self):
        for name, raw in (("a.pdf", _fab_pdf()), ("a.png", _fab_png()), ("a.jpg", _fab_jpeg())):
            self.assertFalse(server._validate_document_structure(name, raw), name)
        self.assertTrue(server._validate_document_structure("a.pdf", valid_pdf_bytes()))
        self.assertTrue(server._validate_document_structure("a.jpg", valid_jpeg_bytes()))
        # extension/content mismatch rejected (PNG bytes named .jpg)
        from PIL import Image
        import io as _io
        buf = _io.BytesIO(); Image.new("RGB", (2, 2)).save(buf, format="PNG")
        self.assertFalse(server._validate_document_structure("a.jpg", buf.getvalue()))

    def test_oversized_image_dimensions_rejected(self):
        from PIL import Image
        import io as _io
        buf = _io.BytesIO(); Image.new("RGB", (12001, 4)).save(buf, format="PNG")
        self.assertFalse(server._validate_document_structure("a.png", buf.getvalue()))
        buf2 = _io.BytesIO(); Image.new("RGB", (7000, 7000)).save(buf2, format="PNG")  # 49M px > 40M
        self.assertFalse(server._validate_document_structure("a.png", buf2.getvalue()))


class TestUnicodeFilenameUnit(unittest.TestCase):
    """Corrective §7: C1 + Unicode format/bidi controls rejected; legit kept."""

    def test_policy(self):
        ok = server._safe_upload_filename
        self.assertFalse(ok("a\r\nX-Injected: 1.txt"))
        self.assertFalse(ok("a\u0085b.txt"))            # NEL (C1)
        self.assertFalse(ok("a\u009fb.txt"))            # C1
        self.assertFalse(ok("a\u202eb.txt"))            # RLO bidi override
        self.assertFalse(ok("a\u2066b.txt"))            # LRI bidi isolate
        self.assertFalse(ok("a\u200bb.txt"))            # zero-width space (Cf)
        self.assertFalse(ok("a\u00adb.txt"))            # soft hyphen (Cf)
        self.assertFalse(ok("../x.txt"))
        self.assertTrue(ok("चालान.txt"))                 # Devanagari preserved
        self.assertTrue(ok("café résumé.pdf"))
        self.assertTrue(ok("invoice-2026_11.pdf"))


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


class TestCorrectiveAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.DATA_DIR = os.path.join(cls.tmp, "data")
        cls._saved = {
            "GST_RESET_ENCRYPTION_KEY": os.environ.get("GST_RESET_ENCRYPTION_KEY"),
            "GST_ENV": os.environ.get("GST_ENV"),
            "WEBHOOK_SECRET": server.WEBHOOK_SECRET,
            "PROVIDER_SECRET": server.PROVIDER_SECRET,
            "RESET_TOKEN_EXPOSED_FOR_TESTS": server.RESET_TOKEN_EXPOSED_FOR_TESTS,
            "urls": dict(server.PROVIDER_URLS),
        }
        server.WEBHOOK_SECRET = "global-secret"
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = False
        server.PROVIDER_SECRET = "provider-secret"
        os.environ["GST_RESET_ENCRYPTION_KEY"] = "00112233445566778899aabbccddeeff" * 2  # 32 bytes hex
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
        server.WEBHOOK_SECRET = cls._saved["WEBHOOK_SECRET"]
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = cls._saved["RESET_TOKEN_EXPOSED_FOR_TESTS"]
        for k in ("GST_RESET_ENCRYPTION_KEY", "GST_ENV"):
            if cls._saved[k] is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = cls._saved[k]
        c = server.conn(); c.execute("DELETE FROM firm_webhook_secrets"); c.commit(); c.close()
        cls.provider.shutdown(); cls.provider.server_close()
        cls.srv.shutdown(); cls.srv.server_close()

    # -- helpers ---------------------------------------------------------
    def _db_secret(self, email):
        c = server.conn()
        row = c.execute("SELECT mfa_secret FROM users WHERE email=?", (email,)).fetchone()
        c.close()
        return row["mfa_secret"]

    def _make_user(self, uid, email, pw, role="staff", mfa=False):
        c = server.conn()
        cols = "password_hash" + (",mfa_secret,mfa_enabled" if mfa else "")
        vals = "?" + (",?,1" if mfa else "")
        args = [uid, "firm-sharma", email, "T", role, server.hash_password(pw)] + ([SECRET_B32] if mfa else [])
        c.execute(f"INSERT INTO users(id,firm_id,email,name,role,{cols}) VALUES(?,?,?,?,?,{vals})", tuple(args))
        c.commit(); c.close()

    def _login(self, email, pw):
        cl = Client(self.port)
        code, data = cl.call("POST", "/api/auth/login", {"email": email, "password": pw}, csrf=False)
        self.assertEqual(code, 200, data)
        if data.get("mfa_required"):
            code, data = cl.call("POST", "/api/auth/login",
                                 {"email": email, "password": pw,
                                  "totp": server._totp_code(SECRET_B32, int(time.time() // 30))}, csrf=False)
            self.assertEqual(code, 200, data)
        cl.csrf = cl.call("GET", "/api/auth/me")[1]["csrf_token"]
        return cl

    def _stepup(self, email, pw):
        return {"password": pw, "totp": server._totp_code(self._db_secret(email), int(time.time() // 30) + 1)}

    def _sign(self, payload, secret):
        import hmac as _hmac
        raw = json.dumps(payload).encode()
        return _hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()

    # -- §3 retention sweep day-before / on / after -----------------------
    def test_a_retention_sweep_exact_expiry_boundary(self):
        # FY2017-18 job (period 2017-06): due 2020-02-07 +72mo => deadline 2026-02-07.
        c = server.conn()
        c.execute("INSERT INTO clients(id,firm_id,name,gstin,state_code,contact_email,active)"
                  " VALUES('cl-corr-ret','firm-sharma','Ret','27AABCC4455G1Z5','27','r@x.in',1)")
        c.execute("INSERT INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                  " VALUES('job-corr-ret','firm-sharma','cl-corr-ret','2017-06','closed','2017-06-28',datetime('now'))")
        c.commit(); c.close()
        real_today = server._today_ist
        try:
            server._today_ist = lambda: date(2026, 2, 6)   # one day BEFORE expiry
            c = server.conn(); out = server.retention_sweep(c); c.close()
            self.assertEqual(out["closed_jobs_purged"], 0)
            server._today_ist = lambda: date(2026, 2, 7)   # ON the deadline: still retained
            c = server.conn(); out = server.retention_sweep(c); c.close()
            self.assertEqual(out["closed_jobs_purged"], 0)
            server._today_ist = lambda: date(2026, 2, 8)   # day AFTER expiry: deletable
            c = server.conn(); out = server.retention_sweep(c); c.close()
            self.assertGreaterEqual(out["closed_jobs_purged"], 1)
        finally:
            server._today_ist = real_today
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM jobs WHERE id='job-corr-ret'").fetchone()["n"]
        c.close()
        self.assertEqual(n, 0)

    # -- §4 purpose uploads with fabricated PDF ---------------------------
    def test_b_fabricated_pdf_rejected_for_every_purpose(self):
        job = "job-cl-acme-2026-11"
        b64 = base64.b64encode(_fab_pdf()).decode()
        for purpose, extra in (("RCM_TAX_PAYMENT", {"tax_period": "2026-11", "payment_date": "2026-11-20",
                                                    "challan_ref": "12345678901234", "amount": 1800,
                                                    "tax_split": {"cgst": 900, "sgst": 900, "igst": 0, "cess": 0}}),
                               ("IMPORT_BOE", {"boe_no": "BOE-X"}),
                               ("IMPORT_IGST_PAYMENT", {"amount": 1800, "challan_ref": "12345678901234",
                                                        "payment_date": "2026-11-20"}),
                               ("ISD_DISTRIBUTION", {"document_ref": "ISD-X"}),
                               ("S16_EXCEPTION", {"cancellation_order_date": "2023-10-05",
                                                  "revocation_order_date": "2024-02-10"})):
            code, data = self.ca.call("POST", f"/api/jobs/{job}/evidence/upload",
                                      {"filename": "doc.pdf", "content_type": "application/pdf",
                                       "content_base64": b64, "purpose": purpose,
                                       "supplier_gstin": "27AAKCS1234A1ZS", "invoice_no": "SI-001",
                                       "doc_type": "INV", **extra})
            self.assertEqual(code, 422, (purpose, data))
            c = server.conn()
            n = c.execute("SELECT COUNT(*) n FROM evidence_documents WHERE purpose=?", (purpose,)).fetchone()["n"]
            c.close()
            self.assertEqual(n, 0, purpose)

    def test_c_s16_exception_metadata_validation(self):
        job = "job-cl-acme-2026-11"
        b64 = base64.b64encode(valid_pdf_bytes()).decode()
        base = {"filename": "s16.pdf", "content_type": "application/pdf", "content_base64": b64,
                "purpose": "S16_EXCEPTION", "supplier_gstin": "27AAKCS1234A1ZS",
                "invoice_no": "SI-001", "doc_type": "INV"}
        # missing statutory dates -> 422 (previously returned success unvalidated)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/evidence/upload", dict(base))
        self.assertEqual(code, 422, data)
        # unparseable date -> 422
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/upload",
                               dict(base, cancellation_order_date="05-10-2023", revocation_order_date="2024-02-10"))
        self.assertEqual(code, 422)
        # record statutory dates on the client, then matching metadata uploads
        c = server.conn()
        c.execute("UPDATE clients SET cancellation_order_date='2023-10-05', cancellation_effective_date='2023-10-05',"
                  " revocation_order_date='2024-02-10' WHERE id='cl-acme'")
        c.commit(); c.close()
        code, data = self.staff.call("POST", f"/api/jobs/{job}/evidence/upload",
                                     dict(base, cancellation_order_date="2023-10-05",
                                          cancellation_effective_date="2023-10-05", revocation_order_date="2024-02-10"))
        self.assertEqual(code, 201, data)
        doc_id = data["evidence_id"]
        # F-6: a differing date is a legitimate CORRECTION candidate — upload
        # validation is against the proposed dates in the metadata, not the
        # currently recorded ones (the statutory-date POST then scope-checks).
        code, _ = self.staff.call("POST", f"/api/jobs/{job}/evidence/upload",
                                  dict(base, cancellation_order_date="2023-10-05", revocation_order_date="2024-03-01"))
        self.assertEqual(code, 201)
        # integrity verify (CA, four-eyes) then SEPARATE CA substantive review
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{doc_id}/verify", {})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{doc_id}/substantive-verify",
                               {"attestation": "I reviewed the cancellation and revocation orders against invoice SI-001"})
        self.assertEqual(code, 200)
        c = server.conn()
        row = c.execute("SELECT substantive_verified_at FROM evidence_documents WHERE id=?", (doc_id,)).fetchone()
        c.close()
        self.assertTrue(row["substantive_verified_at"])

    # -- §7 filename via API + webhook --------------------------------------
    def test_d_unicode_filename_policy_api_and_webhook(self):
        _, d = self.ca.call("GET", "/api/jobs/job-cl-acme-2026-11")
        exc = next(e for e in d["exceptions"] if e["status"] == "open")
        b64 = base64.b64encode(b"hello").decode()
        for bad in ("a\u202eb.txt", "a\u0085b.txt", "x\u2066y.txt"):
            code, _ = self.ca.call("POST", f"/api/jobs/job-cl-acme-2026-11/exceptions/{exc['id']}/upload-evidence",
                                   {"filename": bad, "content_type": "text/plain", "content_base64": b64})
            self.assertEqual(code, 422, repr(bad))
        payload = {"firm_id": "firm-sharma", "job_id": "job-cl-acme-2026-11", "event_id": "evt-uni-1",
                   "provider": "whatsapp", "from_addr": "accounts@acmeretail.example", "note": "hi",
                   "attachments": [{"filename": "a\u202eb.txt", "content_type": "text/plain", "size_bytes": 5}]}
        sig = self._sign(payload, "global-secret")
        code, _ = self.ca.call("POST", "/api/webhooks/inbound", payload, csrf=False,
                               extra_headers={"X-Webhook-Signature": sig})
        self.assertEqual(code, 422)

    # -- §6 webhook resolver tombstone / production --------------------------
    def test_e_webhook_resolver_tombstone_and_production(self):
        h = object.__new__(server.Handler)
        c = server.conn()
        try:
            # legacy firm (no row): global fallback in non-production
            self.assertEqual(h._resolve_webhook_secret(c, "firm-patel"), "global-secret")
            # active per-firm secret wins exclusively
            c.execute("INSERT INTO firm_webhook_secrets(firm_id,secret_text,created_at,revoked_at) VALUES('firm-patel','patel-secret',datetime('now'),'')")
            c.commit()
            self.assertEqual(h._resolve_webhook_secret(c, "firm-patel"), "patel-secret")
            # revoked -> tombstone: empty (never the global secret)
            c.execute("UPDATE firm_webhook_secrets SET revoked_at=datetime('now') WHERE firm_id='firm-patel'")
            c.commit()
            self.assertEqual(h._resolve_webhook_secret(c, "firm-patel"), "")
            # production: no global fallback even for never-migrated firms
            os.environ["GST_ENV"] = "production"
            try:
                self.assertEqual(h._resolve_webhook_secret(c, "firm-never-seen"), "")
            finally:
                os.environ.pop("GST_ENV", None)
        finally:
            c.execute("DELETE FROM firm_webhook_secrets WHERE firm_id='firm-patel'")
            c.commit(); c.close()

    # -- §5 password-reset delivery end-to-end (fake provider) ----------------
    def test_f_password_reset_delivery_end_to_end(self):
        self._make_user("u-corr-pw", "corrpw@sharmaca.in", "FirstPw@12345")
        victim = self._login("corrpw@sharmaca.in", "FirstPw@12345")
        anon = Client(self.port)
        code, data = anon.call("POST", "/api/auth/reset-request", {"email": "corrpw@sharmaca.in"}, csrf=False)
        self.assertEqual(code, 200); self.assertNotIn("reset_token_demo", data)
        before = len(captured)
        code, data = self.ca.call("POST", "/api/comms/process-queue", {"limit": 10})
        self.assertEqual(code, 200, data)
        mine = [json.loads(x["body"]) for x in captured[before:] if json.loads(x["body"]).get("to") == "corrpw@sharmaca.in"]
        self.assertEqual(len(mine), 1, captured[before:])
        sent = mine[0]
        self.assertEqual(sent["to"], "corrpw@sharmaca.in")
        m = re.search(r"([A-Za-z0-9_\-]{40,})\s*$", sent["body"].strip())
        self.assertIsNotNone(m, sent["body"])
        token = m.group(1)
        # stored outbox body must be ciphertext only (no plaintext token at rest)
        c = server.conn()
        bodies = [r["body"] for r in c.execute("SELECT body FROM communications WHERE to_addr='corrpw@sharmaca.in'")]
        c.close()
        for b in bodies:
            self.assertNotIn(token, b or "")
        # complete the reset with the delivered token: sessions revoked, replay fails
        code, data = anon.call("POST", "/api/auth/reset-confirm", {"token": token, "password": "NewPwCorrect@999"}, csrf=False)
        self.assertEqual(code, 200, data)
        code, _ = victim.call("GET", "/api/auth/me")
        self.assertEqual(code, 401)
        code, _ = anon.call("POST", "/api/auth/reset-confirm", {"token": token, "password": "NewPwCorrect@999"}, csrf=False)
        self.assertEqual(code, 400)

    def test_g_reset_delivery_failures_fail_closed(self):
        self._make_user("u-corr-pw2", "corrpw2@sharmaca.in", "FirstPw@12345")
        anon = Client(self.port)
        # 1) encryption key withdrawn after queueing -> dispatch refuses, sends nothing
        code, _ = anon.call("POST", "/api/auth/reset-request", {"email": "corrpw2@sharmaca.in"}, csrf=False)
        self.assertEqual(code, 200)
        saved_key = os.environ.pop("GST_RESET_ENCRYPTION_KEY")
        before = len(captured)
        try:
            code, data = self.ca.call("POST", "/api/comms/process-queue", {"limit": 10})
        finally:
            os.environ["GST_RESET_ENCRYPTION_KEY"] = saved_key
        sent_to = [json.loads(x["body"]).get("to") for x in captured[before:]]
        self.assertNotIn("corrpw2@sharmaca.in", sent_to)  # nothing sent to this user
        c = server.conn()
        row = c.execute("SELECT status,last_error FROM communications WHERE to_addr='corrpw2@sharmaca.in' ORDER BY created_at DESC LIMIT 1").fetchone()
        c.close()
        self.assertIn(row["status"], ("failed", "dead_letter"))
        self.assertIn("refused", row["last_error"])
        # 2) provider failure -> comm marked failed (not delivered)
        code, _ = anon.call("POST", "/api/auth/reset-request", {"email": "corrpw2@sharmaca.in"}, csrf=False)
        provider_mode["fail"] = True
        try:
            code, data = self.ca.call("POST", "/api/comms/process-queue", {"limit": 10})
        finally:
            provider_mode["fail"] = False
        self.assertEqual(code, 200)
        c = server.conn()
        row = c.execute("SELECT status FROM communications WHERE to_addr='corrpw2@sharmaca.in' ORDER BY created_at DESC LIMIT 1").fetchone()
        c.close()
        self.assertEqual(row["status"], "failed")
        # 3) expired token -> dispatch refuses to send the stale token
        c = server.conn(); c.execute("DELETE FROM password_resets WHERE user_id='u-corr-pw2'"); c.commit(); c.close()
        code, _ = anon.call("POST", "/api/auth/reset-request", {"email": "corrpw2@sharmaca.in"}, csrf=False)
        c = server.conn()
        c.execute("UPDATE password_resets SET expires_at='2001-01-01' WHERE user_id='u-corr-pw2'")
        # dead_letter the stale rows so only the fresh expired-token mail is a candidate
        c.execute("UPDATE communications SET status='dead_letter' WHERE to_addr='corrpw2@sharmaca.in' AND event_id NOT IN (SELECT event_id FROM communications WHERE to_addr='corrpw2@sharmaca.in' ORDER BY created_at DESC LIMIT 1)")
        c.commit(); c.close()
        before = len(captured)
        code, data = self.ca.call("POST", "/api/comms/process-queue", {"limit": 10})
        sent_to = [json.loads(x["body"]).get("to") for x in captured[before:]]
        self.assertNotIn("corrpw2@sharmaca.in", sent_to)

    def test_h_no_token_created_when_outbox_at_capacity(self):
        self._make_user("u-corr-cap", "corrcap@sharmaca.in", "FirstPw@12345")
        c = server.conn()
        for i in range(3):
            c.execute("INSERT INTO communications(id,firm_id,job_id,channel,to_addr,subject,body,status,event_id,direction,attempts,created_at)"
                      " VALUES(?,?,?,?,?,?,?,?,?,'out',0,datetime('now'))",
                      (f"cap-{i}", "firm-sharma", "", "email", "corrcap@sharmaca.in",
                       "GST Close Associate password reset", "queued placeholder", "queued", f"cap:{i}"))
        c.commit(); c.close()
        anon = Client(self.port)
        code, _ = anon.call("POST", "/api/auth/reset-request", {"email": "corrcap@sharmaca.in"}, csrf=False)
        self.assertEqual(code, 200)  # generic response unchanged
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM password_resets WHERE user_id='u-corr-cap'").fetchone()["n"]
        c.close()
        self.assertEqual(n, 0)  # NO token created when delivery cannot be queued

    def test_i_mfa_reset_notification_actually_dispatched(self):
        self._make_user("u-corr-mfa", "corrmfa@sharmaca.in", "StaffPw@12345", role="staff")
        sid = "u-corr-mfa"
        before = len(captured)
        code, data = self.ca.call("POST", "/api/admin/reset-mfa",
                                  {"user_id": sid, "reason": "lost authenticator", **self._stepup(CA[0], CA[1])})
        self.assertEqual(code, 200, data)
        code, data = self.ca.call("POST", "/api/comms/process-queue", {"limit": 10})
        self.assertEqual(code, 200, data)
        self.assertGreaterEqual(len(captured), before + 1)
        sent = [json.loads(x["body"]) for x in captured[before:]]
        self.assertTrue(any(s["to"] == "corrmfa@sharmaca.in" and "MFA was reset" in s["subject"] for s in sent), sent)


if __name__ == "__main__":
    unittest.main()
