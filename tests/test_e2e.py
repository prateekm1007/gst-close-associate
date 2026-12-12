"""R2 Rule 8: complete employee lifecycle end-to-end, with failure injection
at document, communication, approval and filing stages."""
import hashlib, hmac, json, os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF, upload_verified_evidence

_IMS = "ims_status,itc_category,ims_applicable,itc_category_applicable\n"
BOOKS = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate," + _IMS +
         "E-1,2026-11-01,27AAKCS1234A1ZS,MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,accepted,available,Y,Y\n"
         "E-2,2026-11-02,27AAKCS1234A1ZS,MH Supplier,20000.00,1800.00,1800.00,0.00,23600.00,18,accepted,available,Y,Y\n")
PORTAL = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate," + _IMS +
          "E-1,2026-11-01,27AAKCS1234A1ZS,MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,accepted,available,Y,Y\n"
          "E-2,2026-11-02,27AAKCS1234A1ZS,MH Supplier,19000.00,1710.00,1710.00,0.00,22420.00,18,accepted,available,Y,Y\n")  # E-2 amount mismatch


class TestE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.WEBHOOK_SECRET = "e2e-webhook-secret"
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ca = Client(cls.port); cls.ca.login(*CA)
        cls.staff = Client(cls.port); cls.staff.login(*STAFF)

    @classmethod
    def tearDownClass(cls):
        server.WEBHOOK_SECRET = ""
        cls.srv.shutdown()

    def test_complete_employee_lifecycle(self):
        # 1. client creation (QRMP) -> job with QRMP schedule
        code, data = self.ca.call("POST", "/api/clients",
                                  {"name": "E2E Retail LLP", "gstin": server.legal_gstin("27AABCE3344F1Z"),
                                   "state_code": "27", "contact_email": "e2e@example.in", "is_qrmp": "Y"})
        self.assertEqual(code, 201, data)
        job = f"job-{data['client_id']}-2026-11"
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        # R3 corrected calendar: Maharashtra (27) is QRMP Category X -> 22nd; GSTR-1 -> 13th
        self.assertEqual(d["schedule"]["gstr3b_due"], "2027-01-22")
        self.assertEqual(d["schedule"]["gstr1_due"], "2027-01-13")

        # 2. failure at document stage, then recovery
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/upload",
                               {"kind": "books", "filename": "bad.csv", "content_text": "no,header\n1,2"})
        self.assertEqual(code, 422)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": BOOKS})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "gstr2b", "filename": "p.csv", "content_text": PORTAL})
        self.assertEqual(code, 200)

        # 3. exception stage: E-2 amount mismatch blocks approval
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        exc = [x for x in d["exceptions"] if x["invoice_no"] == "E-2"]
        self.assertTrue(any(x["type"] == "AMOUNT_MISMATCH" for x in exc))
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "try"})
        self.assertEqual(code, 409)

        # 4. client response via signed webhook -> awaiting verification, NOT resolved
        payload = {"firm_id": "firm-sharma", "job_id": job, "event_id": "e2e-evt-1", "provider": "whatsapp",
                   "note": "Supplier issued corrected invoice", "evidence_ref": "evidence://e2-corrected.pdf",
                   "attachments": [{"filename": "corrected.pdf", "content_type": "application/pdf",
                                    "size_bytes": 5000, "sha256": "def456"}]}
        raw = json.dumps(payload).encode()
        sig = hmac.new(b"e2e-webhook-secret", raw, hashlib.sha256).hexdigest()
        code, data = self.ca.call("POST", "/api/webhooks/inbound", payload, csrf=False,
                                  extra_headers={"X-Webhook-Signature": sig})
        self.assertEqual(code, 200, data); self.assertEqual(data["resolved"], 0)
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        e2 = [x for x in d["exceptions"] if x["invoice_no"] == "E-2" and x["type"] == "AMOUNT_MISMATCH"][0]
        self.assertEqual(e2["status"], "awaiting_verification")

        # 5. validation failure without evidence, then resolve with evidence
        # (CA resolves here: the E2E client is CA-created and unassigned to staff,
        # so staff correctly gets 404 at the client-level restriction)
        code, _ = self.staff.call("POST", f"/api/jobs/{job}/resolve-exception/{e2['id']}",
                                  {"note": "looks fine", "evidence_ref": "evidence://e2-corrected.pdf"})
        self.assertEqual(code, 404)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/resolve-exception/{e2['id']}", {"note": "looks fine"})
        self.assertEqual(code, 422)
        evidence_id = upload_verified_evidence(self.ca, job, e2["id"], b"corrected invoice bytes")
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/resolve-exception/{e2['id']}",
                               {"note": "corrected invoice verified against 2B amendment",
                                "evidence_id": evidence_id})
        self.assertEqual(code, 200)

        # 6. workpaper + CA approval; then stale-approval invalidation on changed data
        code, pkg = self.ca.call("GET", f"/api/jobs/{job}/package?format=json")
        self.assertEqual(code, 200); self.assertTrue(pkg["package_hash"])
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "reviewed"})
        self.assertEqual(code, 200, data)
        changed = BOOKS.replace("20000.00,1800.00,1800.00,0.00,23600.00", "21000.00,1890.00,1890.00,0.00,24780.00")
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": changed})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/record-filing", {"acknowledgement": "ACK-STALE"})
        self.assertEqual(code, 409)  # approval invalidated by the change

        # 7. restore, resolve any new exception, re-approve, record acknowledgement, close
        self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": BOOKS})
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        for e in d["exceptions"]:
            if e["status"] in ("open", "awaiting_verification"):
                ev_id = upload_verified_evidence(self.ca, job, e["id"], b"re-verification bytes")
                self.ca.call("POST", f"/api/jobs/{job}/resolve-exception/{e['id']}",
                             {"note": "re-verified", "evidence_id": ev_id})
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "re-reviewed"})
        self.assertEqual(code, 200, data)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/record-filing", {"acknowledgement": "ACK-E2E-1"})
        self.assertEqual(code, 200, data)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/close", {})
        self.assertEqual(code, 200)
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        self.assertEqual(d["status"], "closed")
        self.assertGreaterEqual(d["human_interventions"], 3)


if __name__ == "__main__":
    unittest.main()
