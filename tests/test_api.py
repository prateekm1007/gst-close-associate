import json, os, sys, tempfile, threading, unittest, urllib.request, urllib.error
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server

CA, STAFF, OTHER = "ca@sharmaca.in", "staff@sharmaca.in", "ca@patelassociates.in"
JOB = "job-cl-acme-2026-11"

class TestAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        c = server.conn(); c.executescript(server.SCHEMA); c.commit(); server.seed_demo(c); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def call(self, method, path, user=CA, body=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json", "X-User-Email": user})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as ex:
            return ex.code, json.loads(ex.read() or b"{}")

    def test_tenant_isolation(self):
        code, _ = self.call("GET", f"/api/jobs/{JOB}", user=OTHER)
        self.assertEqual(code, 404)
        code, data = self.call("GET", "/api/jobs?period=2026-11", user=OTHER)
        self.assertTrue(all(j["client_id"] != "cl-acme" for j in data["jobs"]))

    def test_followup_loop_resumes_workflow(self):
        code, data = self.call("POST", f"/api/jobs/{JOB}/request-documents", body={"channel": "whatsapp"})
        self.assertEqual(code, 200); self.assertEqual(data["status"], "awaiting_client")
        self.assertIn("GJ-55", data["body"])  # draft built from real exceptions
        code, data = self.call("POST", f"/api/jobs/{JOB}/client-reply",
                                body={"note": "Supplier confirmed corrections"})
        self.assertEqual(code, 200); self.assertGreaterEqual(data["resolved"], 1)
        self.assertNotEqual(data["status"], "awaiting_client")  # resumed, not stuck

    def test_approval_gates(self):
        # staff can never approve
        code, _ = self.call("POST", f"/api/jobs/{JOB}/approve", user=STAFF, body={})
        self.assertEqual(code, 403)
        # CA blocked while blocking exceptions remain
        code, data = self.call("POST", f"/api/jobs/{JOB}/approve", body={})
        self.assertEqual(code, 409); self.assertGreater(data["blocking"], 0)
        # filing before approval also blocked
        code, _ = self.call("POST", f"/api/jobs/{JOB}/record-filing", body={})
        self.assertEqual(code, 409)

    def test_resolve_all_then_approve_file_package(self):
        _, detail = self.call("GET", f"/api/jobs/{JOB}")
        for e in detail["exceptions"]:
            if e["status"] == "open":
                code, _ = self.call("POST", f"/api/jobs/{JOB}/resolve-exception/{e['id']}",
                                    user=STAFF, body={"note": "verified"})
                self.assertEqual(code, 200)
        code, data = self.call("POST", f"/api/jobs/{JOB}/approve", body={"note": "reviewed"})
        self.assertEqual(code, 200, data); self.assertEqual(data["status"], "approved")
        code, data = self.call("POST", f"/api/jobs/{JOB}/record-filing", body={"acknowledgement": "ACK-TEST-1"})
        self.assertEqual(code, 200); self.assertEqual(data["acknowledgement"], "ACK-TEST-1")
        code, pkg = self.call("GET", f"/api/jobs/{JOB}/package?format=json")
        self.assertEqual(code, 200)
        self.assertEqual(pkg["summary"]["itc_eligible_recommended"], "41400.00")
        self.assertTrue(any(a["action"] == "ca_approved" for a in pkg["audit_trail"]))
        actions = [a["action"] for a in pkg["audit_trail"]]
        self.assertIn("client_followup_sent:whatsapp", actions)
        self.assertIn("client_reply_received_workflow_resumed", actions)

    def test_invoice_text_upload_and_bad_client_gstin(self):
        text = open(os.path.join(os.path.dirname(__file__), "..", "sample_data", "invoice_text.txt")).read()
        code, data = self.call("POST", f"/api/jobs/{JOB}/upload",
                                body={"kind": "invoice_text", "filename": "inv.txt", "content_text": text})
        self.assertEqual(code, 200); self.assertEqual(data["extracted"]["invoice_no"], "SI-777")
        code, _ = self.call("POST", "/api/clients", body={"name": "Bad GSTIN Co", "gstin": "27AAKCS1234A1ZX"})
        self.assertEqual(code, 422)

if __name__ == "__main__":
    unittest.main()
