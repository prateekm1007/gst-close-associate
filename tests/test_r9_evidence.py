"""R9 WS1/WS2: evidence must be valid at approval AND filing (not just reconciliation);
RCM substantive stage is distinct from integrity verification."""
import base64, os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF

VERDE = "job-cl-verde-2026-11"
BOOKS = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,rcm_flag,rcm_tax_paid,rcm_payment_ref\n"
         "RCM-9,2026-11-01,29AAKCB9012C3ZR,KA Supplier,10000.00,900.00,900.00,0.00,11800.00,18,29,Y,Y,CH-2026-999\n")
PORTAL = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_applicable,itc_category_applicable\n"
          "RCM-9,2026-11-01,29AAKCB9012C3ZR,KA Supplier,10000.00,900.00,900.00,0.00,11800.00,18,29,N,N\n")
PDF = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
       b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
       b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\n"
       b"trailer<</Root 1 0 R>>\nstartxref\n0\n%%EOF\n")


class TestR9EvidenceAtUse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.DATA_DIR = os.path.join(cls.tmp, "data")
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ca = Client(cls.port); cls.ca.login(*CA)
        cls.staff = Client(cls.port); cls.staff.login(*STAFF)
        cls.ca2 = Client(cls.port); cls.ca2.login("ca2@sharmaca.in", "SharmaCA2@123")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def _setup_rcm_job(self, tag):
        code, d = self.ca.call("POST", "/api/clients",
                               {"name": f"R9 {tag}", "gstin": server.legal_gstin(f"27AABCR{2000+len(tag)}M1Z"),
                                "state_code": "27", "contact_email": "r9@example.in"})
        self.assertEqual(code, 201, d)
        job = f"job-{d['client_id']}-2026-11"
        # assign staff for evidence upload
        c = server.conn()
        sid = c.execute("SELECT id FROM users WHERE email='staff@sharmaca.in'").fetchone()[0]
        c.execute("INSERT OR IGNORE INTO user_clients VALUES(?,?)", (sid, d["client_id"]))
        c.commit(); c.close()
        code, data = self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": BOOKS})
        self.assertEqual(code, 200, data)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "gstr2b", "filename": "p.csv", "content_text": PORTAL})
        self.assertEqual(code, 200, data)
        return job

    def _valid_rcm_evidence(self, job):
        code, up = self.staff.call("POST", f"/api/jobs/{job}/evidence/upload",
                                   {"filename": "challan.pdf", "content_type": "application/pdf",
                                    "content_base64": base64.b64encode(PDF).decode(),
                                    "purpose": "RCM_TAX_PAYMENT", "tax_period": "2026-11",
                                    "payment_date": "2026-11-20", "challan_ref": "12345678901234",
                                    "amount": 1800, "tax_split": {"cgst": 900, "sgst": 900, "igst": 0, "cess": 0},
                                    "supplier_gstin": "29AAKCB9012C3ZR", "invoice_no": "RCM-9", "doc_type": "INV"})
        self.assertEqual(code, 201, up)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{up['evidence_id']}/verify", {})
        self.assertEqual(code, 200)
        code, _ = self.ca2.call("POST", f"/api/jobs/{job}/evidence/{up['evidence_id']}/substantive-verify",
                                {"attestation": "I reviewed the challan amount and tax heads against invoice RCM-9 in the books"})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
        self.assertEqual(code, 200)
        return up["evidence_id"]

    def _doc_path(self, doc_id):
        c = server.conn()
        p = c.execute("SELECT storage_path FROM evidence_documents WHERE id=?", (doc_id,)).fetchone()[0]
        c.close()
        return os.path.join(server.DATA_DIR, p)

    def test_tamper_after_reconciliation_blocks_approval(self):
        job = self._setup_rcm_job("TamperApprove")
        doc_id = self._valid_rcm_evidence(job)
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "1800.00")
        with open(self._doc_path(doc_id), "wb") as f:
            f.write(b"%PDF-tampered-content-padding-to-look-plausible-0123456789")
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "try approve tampered"})
        self.assertEqual(code, 409, data)
        self.assertEqual(data.get("code"), "EVIDENCE_INVALID_AT_APPROVAL")

    def test_delete_after_reconciliation_blocks_approval(self):
        job = self._setup_rcm_job("DeleteApprove")
        doc_id = self._valid_rcm_evidence(job)
        os.unlink(self._doc_path(doc_id))
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "try approve deleted"})
        self.assertEqual(code, 409, data)
        self.assertEqual(data.get("code"), "EVIDENCE_INVALID_AT_APPROVAL")

    def test_tamper_after_approval_blocks_filing_and_invalidates(self):
        job = self._setup_rcm_job("TamperFiling")
        doc_id = self._valid_rcm_evidence(job)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "approved"})
        self.assertEqual(code, 200, data)
        with open(self._doc_path(doc_id), "wb") as f:
            f.write(b"%PDF-tampered-after-approval-padding-0123456789")
        code, data = self.ca.call("POST", f"/api/jobs/{job}/record-filing", {"acknowledgement": "ACK-TAMPER"})
        self.assertEqual(code, 409, data)
        self.assertEqual(data.get("code"), "EVIDENCE_INVALID_AT_FILING")
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        self.assertNotEqual(d["status"], "approved")
        self.assertTrue(d["approval"]["invalidated_at"])
        self.assertTrue(any(a["action"] == "approval_invalidated" for a in d["audit"]))

    def test_delete_after_approval_blocks_filing(self):
        job = self._setup_rcm_job("DeleteFiling")
        doc_id = self._valid_rcm_evidence(job)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "approved"})
        self.assertEqual(code, 200)
        os.unlink(self._doc_path(doc_id))
        code, data = self.ca.call("POST", f"/api/jobs/{job}/record-filing", {"acknowledgement": "ACK-DEL"})
        self.assertEqual(code, 409, data)
        self.assertEqual(data.get("code"), "EVIDENCE_INVALID_AT_FILING")

    def test_fresh_valid_workflow_passes_end_to_end(self):
        job = self._setup_rcm_job("ValidPath")
        self._valid_rcm_evidence(job)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "approved"})
        self.assertEqual(code, 200, data)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/record-filing", {"acknowledgement": "ACK-VALID"})
        self.assertEqual(code, 200, data)

    def test_malformed_rcm_uploads_rejected(self):
        job = self._new = self._setup_rcm_job("Malformed")
        base = {"purpose": "RCM_TAX_PAYMENT", "tax_period": "2026-11", "payment_date": "2026-11-20",
                "challan_ref": "12345678901234", "amount": 1800,
                "tax_split": {"cgst": 900, "sgst": 900, "igst": 0, "cess": 0},
                "supplier_gstin": "29AAKCB9012C3ZR", "invoice_no": "RCM-9", "doc_type": "INV"}
        # prefix-only fake PDF
        code, _ = self.staff.call("POST", f"/api/jobs/{job}/evidence/upload",
                                  {**base, "filename": "c.pdf", "content_type": "application/pdf",
                                   "content_base64": base64.b64encode(b"%PDF-challan").decode()})
        self.assertEqual(code, 422)
        # wrong period
        code, _ = self.staff.call("POST", f"/api/jobs/{job}/evidence/upload",
                                  {**base, "tax_period": "2026-10", "filename": "c.pdf", "content_type": "application/pdf",
                                   "content_base64": base64.b64encode(PDF).decode()})
        self.assertEqual(code, 422)
        # wrong per-head split (igst instead of cgst/sgst)
        bad_split = dict(base); bad_split["tax_split"] = {"cgst": 0, "sgst": 0, "igst": 1800, "cess": 0}
        code, _ = self.staff.call("POST", f"/api/jobs/{job}/evidence/upload",
                                  {**bad_split, "filename": "c.pdf", "content_type": "application/pdf",
                                   "content_base64": base64.b64encode(PDF).decode()})
        self.assertEqual(code, 422)
        # malformed payment date
        code, _ = self.staff.call("POST", f"/api/jobs/{job}/evidence/upload",
                                  {**base, "payment_date": "20-11-2026", "filename": "c.pdf", "content_type": "application/pdf",
                                   "content_base64": base64.b64encode(PDF).decode()})
        self.assertEqual(code, 422)
        # wrong invoice
        code, _ = self.staff.call("POST", f"/api/jobs/{job}/evidence/upload",
                                  {**base, "invoice_no": "NOPE-1", "filename": "c.pdf", "content_type": "application/pdf",
                                   "content_base64": base64.b64encode(PDF).decode()})
        self.assertEqual(code, 422)


if __name__ == "__main__":
    unittest.main()
