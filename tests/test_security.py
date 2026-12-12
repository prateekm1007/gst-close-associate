"""R1 Phase 4/6 security tests: forged identities, CSRF, cross-tenant, upload validation."""
import os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF, PATEL

JOB = "job-cl-acme-2026-11"


class TestSecurity(unittest.TestCase):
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
        cls.anon = Client(cls.port)  # never logs in

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def test_forged_header_grants_nothing(self):
        # The pre-R1 vector: X-User-Email claiming to be the CA, with no session.
        code, _ = self.anon.call("GET", "/api/jobs", extra_headers={"X-User-Email": "ca@sharmaca.in"})
        self.assertEqual(code, 401)
        code, _ = self.anon.call("GET", "/api/auth/me", extra_headers={"X-User-Email": "ca@sharmaca.in"})
        self.assertEqual(code, 401)
        # Even with a real staff session, a forged CA header must not escalate.
        code, _ = self.staff.call("POST", f"/api/jobs/{JOB}/approve", {"role": "ca"},
                                  extra_headers={"X-User-Email": "ca@sharmaca.in"})
        self.assertEqual(code, 403)

    def test_bad_credentials_and_no_default_user(self):
        code, _ = self.anon.call("POST", "/api/auth/login", {"email": "ca@sharmaca.in", "password": "wrong"}, csrf=False)
        self.assertEqual(code, 401)
        code, _ = self.anon.call("POST", "/api/auth/login", {"email": "ghost@nowhere.in", "password": "x"}, csrf=False)
        self.assertEqual(code, 401)
        code, _ = self.anon.call("GET", "/api/metrics")  # no default-to-CA behaviour
        self.assertEqual(code, 401)

    def test_csrf_required_on_mutations(self):
        saved = self.ca.csrf
        self.ca.csrf = None
        try:
            code, _ = self.ca.call("POST", f"/api/jobs/{JOB}/run-reconciliation", {})
            self.assertEqual(code, 403)
        finally:
            self.ca.csrf = saved
        code, _ = self.ca.call("POST", f"/api/jobs/{JOB}/run-reconciliation", {}, extra_headers={"X-CSRF-Token": "forged"})
        self.assertEqual(code, 403)

    def test_cross_tenant_every_endpoint(self):
        p = self.patel
        checks = [
            ("GET", f"/api/jobs/{JOB}", None),
            ("GET", f"/api/jobs/{JOB}/package?format=json", None),
            ("GET", f"/api/jobs/{JOB}/package?format=csv", None),
            ("POST", f"/api/jobs/{JOB}/upload", {"kind": "books", "filename": "x.csv", "content_text": "invoice_no\n1"}),
            ("POST", f"/api/jobs/{JOB}/run-reconciliation", {}),
            ("POST", f"/api/jobs/{JOB}/client-reply", {"note": "x", "event_id": "evil-1"}),
            ("POST", f"/api/jobs/{JOB}/approve", {"note": "x"}),
            ("POST", f"/api/jobs/{JOB}/resolve-exception/anything", {"note": "x", "evidence_ref": "y"}),
            ("DELETE", "/api/clients/cl-acme", None),
        ]
        for method, path, body in checks:
            code, _ = p.call(method, path, body)
            self.assertEqual(code, 404, f"{method} {path} -> {code}")

    def test_staff_client_level_restriction(self):
        code, _ = self.staff.call("GET", "/api/jobs/job-cl-northwind-2026-11")
        self.assertEqual(code, 404)
        code, _ = self.staff.call("POST", "/api/jobs/job-cl-northwind-2026-11/run-reconciliation", {})
        self.assertEqual(code, 404)
        code, _ = self.staff.call("GET", "/api/jobs/job-cl-acme-2026-11")  # assigned: allowed
        self.assertEqual(code, 200)

    def test_upload_validation(self):
        big = "invoice_no\n" + ("x" * 2_000_001)
        code, _ = self.ca.call("POST", f"/api/jobs/{JOB}/upload", {"kind": "books", "filename": "big.csv", "content_text": big})
        self.assertEqual(code, 413)
        code, _ = self.ca.call("POST", f"/api/jobs/{JOB}/upload", {"kind": "books", "filename": "evil.exe", "content_text": "invoice_no\n1"})
        self.assertEqual(code, 422)
        code, _ = self.ca.call("POST", f"/api/jobs/{JOB}/upload", {"kind": "books", "filename": "bad.csv", "content_text": "foo,bar\n1,2"})
        self.assertEqual(code, 422)
        code, _ = self.ca.call("POST", f"/api/jobs/{JOB}/upload", {"kind": "books", "filename": "../escape.csv", "content_text": "invoice_no\n1"})
        self.assertEqual(code, 422)  # basename sanitisation + path rejected by content rules or name check
        code, _ = self.ca.call("POST", f"/api/jobs/{JOB}/upload", {"kind": "books", "filename": "ok.csv", "content_text": "invoice_no\n1\x00"})
        self.assertEqual(code, 422)


if __name__ == "__main__":
    unittest.main()
