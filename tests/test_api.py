import http.cookiejar, json, os, sys, tempfile, threading, unittest, urllib.request, urllib.error
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server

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
        code, data = self.call("POST", "/api/auth/login", {"email": email, "password": pw}, csrf=False)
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
        c = server.conn(); server.migrate(c); server.seed_demo(c); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ca = Client(cls.port); cls.ca.login(*CA)
        cls.staff = Client(cls.port); cls.staff.login(*STAFF)
        cls.patel = Client(cls.port); cls.patel.login(*PATEL)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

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
        _, detail = self.ca.call("GET", f"/api/jobs/{JOB}")
        for e in detail["exceptions"]:
            if e["status"] in ("open", "awaiting_verification"):
                code, _ = self.staff.call("POST", f"/api/jobs/{JOB}/resolve-exception/{e['id']}",
                                          {"note": "verified against evidence", "evidence_ref": "evidence://supplier-confirmation-1"})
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
