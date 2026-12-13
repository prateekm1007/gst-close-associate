import base64, http.cookiejar, json, os, sys, tempfile, threading, time, unittest, urllib.request, urllib.error
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
server.COOKIE_SECURE = False  # test transport is plain HTTP on loopback
_MFA_SECRETS = {}
_LOGIN_LOCK = threading.Lock()


def valid_pdf_bytes():
    """Genuinely valid 1-page PDF via pypdf (R10 corrective §4: evidence PDFs
    must fully parse; marker-only handcrafted bytes no longer qualify)."""
    import io as _io
    from pypdf import PdfWriter
    _w = PdfWriter()
    _w.add_blank_page(612, 792)
    _buf = _io.BytesIO()
    _w.write(_buf)
    return _buf.getvalue()


def valid_jpeg_bytes():
    import io as _io
    from PIL import Image
    _buf = _io.BytesIO()
    Image.new("RGB", (2, 2), (255, 0, 0)).save(_buf, format="JPEG")
    return _buf.getvalue()


def upload_verified_evidence(client, job, exc_id, text=b"supplier confirmation evidence", verifier=None):
    """Upload with `client`, verify with `verifier` (defaults to client).
    R5 four-eyes: high-risk types require verifier != uploader - pass a second
    logged-in client for those."""
    code, data = client.call("POST", f"/api/jobs/{job}/exceptions/{exc_id}/upload-evidence",
                             {"filename": "evidence.txt", "content_type": "text/plain",
                              "content_base64": base64.b64encode(text).decode()})
    assert code == 201, data
    evidence_id = data["evidence_id"]
    code, data = (verifier or client).call("POST", f"/api/jobs/{job}/exceptions/{exc_id}/verify-evidence",
                                           {"evidence_id": evidence_id})
    assert code == 200, data
    return evidence_id

CA = ("ca@sharmaca.in", "SharmaCA@123")
STAFF = ("staff@sharmaca.in", "Staff@12345")
PATEL = ("ca@patelassociates.in", "PatelCA@123")
JOB = "job-cl-acme-2026-11"


class Client:
    def __init__(self, port):
        self.port = port
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = None

    def login(self, email, pw):
        # Serialize MFA enrollment/challenge across threads: concurrent CA logins
        # would otherwise race enrollment and collide on TOTP replay protection.
        with _LOGIN_LOCK:
            code, data = self.call("POST", "/api/auth/login", {"email": email, "password": pw}, csrf=False)
            assert code == 200, data
            if data.get("mfa_enrollment_required"):
                self.csrf = data["csrf_token"]
                code, enr = self.call("POST", "/api/auth/mfa/enroll", {})
                assert code == 200, enr
                _MFA_SECRETS[email] = enr["secret"]
                totp = server._totp_code(enr["secret"], int(time.time() // 30))
                code, conf = self.call("POST", "/api/auth/mfa/confirm", {"code": totp})
                assert code == 200, conf
            elif data.get("mfa_required") and email in _MFA_SECRETS:
                for _attempt in range(3):
                    totp = server._totp_code(_MFA_SECRETS[email], int(time.time() // 30))
                    code, data = self.call("POST", "/api/auth/login", {"email": email, "password": pw, "totp": totp}, csrf=False)
                    if code == 200 and not data.get("mfa_required"):
                        break
                    time.sleep(31 - (time.time() % 30))  # wait for next TOTP window (replay consumed current)
                assert code == 200, data
            code, me = self.call("GET", "/api/auth/me")
            assert code == 200, me
            self.csrf = me["csrf_token"]
            return me

    def call(self, method, path, body=None, csrf=True, extra_headers=None, opener=None):
        headers = {"Content-Type": "application/json"}
        if csrf and method != "GET" and self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers=headers)
        op = opener or self.opener
        try:
            with op.open(req) as r:
                raw = r.read()
                return r.status, (json.loads(raw or b"{}") if raw else {})
        except urllib.error.HTTPError as ex:
            raw = ex.read()
            try:
                return ex.code, json.loads(raw or b"{}")
            except Exception:
                return ex.code, {}


class TestAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ca = Client(cls.port); cls.ca.login(*CA)
        cls.staff = Client(cls.port); cls.staff.login(*STAFF)
        cls.patel = Client(cls.port); cls.patel.login(*PATEL)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def test_approval_gates(self):
        code, _ = self.staff.call("POST", f"/api/jobs/{JOB}/approve", {})
        self.assertEqual(code, 403)  # real session role, not a header
        code, data = self.ca.call("POST", f"/api/jobs/{JOB}/approve", {})
        self.assertEqual(code, 409)
        self.assertEqual(data.get("code"), "HARD_BLOCKERS")  # duplicate + invalid GSTIN can never be overridden
        code, _ = self.ca.call("POST", f"/api/jobs/{JOB}/record-filing", {"acknowledgement": "ACK-X"})
        self.assertEqual(code, 409)

    def test_followup_loop_never_resolves_on_note_alone(self):
        code, data = self.ca.call("POST", f"/api/jobs/{JOB}/request-documents", {"channel": "whatsapp"})
        self.assertEqual(code, 200); self.assertEqual(data["status"], "awaiting_client")
        self.assertIn("GJ-55", data["body"])
        code, data = self.ca.call("POST", f"/api/jobs/{JOB}/client-reply",
                                  {"note": "Supplier confirmed corrections", "event_id": "evt-1", "evidence_ref": ""})
        self.assertEqual(code, 200)
        self.assertEqual(data["resolved"], 0)  # note alone resolves nothing
        self.assertGreaterEqual(data["awaiting_verification"], 1)
        self.assertNotEqual(data["status"], "awaiting_client")  # workflow resumed into verification
        _, detail = self.ca.call("GET", f"/api/jobs/{JOB}")
        statuses = {e["status"] for e in detail["exceptions"]}
        self.assertIn("awaiting_verification", statuses)
        self.assertNotIn("resolved", statuses)

    def test_invoice_text_upload_and_bad_client_gstin(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "sample_data", "invoice_text.txt")) as f:
            text = f.read()
        code, data = self.ca.call("POST", f"/api/jobs/{JOB}/upload",
                                  {"kind": "invoice_text", "filename": "inv.txt", "content_text": text})
        self.assertEqual(code, 200); self.assertEqual(data["extracted"]["invoice_no"], "SI-777")
        code, _ = self.ca.call("POST", "/api/clients", {"name": "Bad GSTIN Co", "gstin": "27AAKCS1234A1ZX"})
        self.assertEqual(code, 422)

    def test_resolve_all_then_approve_file_package(self):
        # Self-contained (N-2): perform the follow-up loop in this test rather
        # than depending on test_followup_loop_never_resolves_on_note_alone
        # having recorded the client reply earlier in the same DB.
        code, data = self.ca.call("POST", f"/api/jobs/{JOB}/request-documents", {"channel": "whatsapp"})
        self.assertEqual(code, 200, data)
        code, data = self.ca.call("POST", f"/api/jobs/{JOB}/client-reply",
                                  {"note": "Supplier confirmed corrections",
                                   "event_id": "evt-resolve-self-contained", "evidence_ref": ""})
        self.assertEqual(code, 200, data); self.assertEqual(data["resolved"], 0)
        _, detail = self.ca.call("GET", f"/api/jobs/{JOB}")
        for e in detail["exceptions"]:
            if e["status"] in ("open", "awaiting_verification"):
                # upload as staff, verify as CA (four-eyes separation), resolve as CA
                evidence_id = upload_verified_evidence(self.staff, JOB, e["id"], verifier=self.ca)
                code, _ = self.ca.call("POST", f"/api/jobs/{JOB}/resolve-exception/{e['id']}",
                                       {"note": "verified against evidence", "evidence_id": evidence_id})
                self.assertEqual(code, 200)
        code, data = self.ca.call("POST", f"/api/jobs/{JOB}/approve", {"note": "reviewed"})
        self.assertEqual(code, 200, data); self.assertEqual(data["status"], "approved")
        self.assertTrue(data["package_hash"])
        code, _ = self.ca.call("POST", f"/api/jobs/{JOB}/record-filing", {})
        self.assertEqual(code, 422)  # acknowledgement required
        code, data = self.ca.call("POST", f"/api/jobs/{JOB}/record-filing", {"acknowledgement": "ACK-TEST-1"})
        self.assertEqual(code, 200); self.assertEqual(data["acknowledgement"], "ACK-TEST-1")
        code, pkg = self.ca.call("GET", f"/api/jobs/{JOB}/package?format=json")
        self.assertEqual(code, 200)
        self.assertEqual(pkg["summary"]["itc_eligible_recommended"], "41400.00")
        self.assertEqual(pkg["summary"]["ca_approved_itc"], "41400.00")  # layer 5 binds only via snapshot
        self.assertEqual(pkg["approval"]["snapshot_hash"], pkg["package_hash"])
        actions = [a["action"] for a in pkg["audit_trail"]]
        self.assertIn("client_reply_recorded_awaiting_verification", actions)
        self.assertIn("ca_approved", actions)

    def test_tenant_and_client_level_isolation(self):
        code, _ = self.patel.call("GET", f"/api/jobs/{JOB}")
        self.assertEqual(code, 404)
        code, data = self.patel.call("GET", "/api/jobs?period=2026-11")
        self.assertTrue(all(j["client_id"] != "cl-acme" for j in data["jobs"]))
        # staff Priya is assigned Acme+Verde only: Northwind job must 404
        code, _ = self.staff.call("GET", "/api/jobs/job-cl-northwind-2026-11")
        self.assertEqual(code, 404)


if __name__ == "__main__":
    unittest.main()
