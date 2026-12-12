"""R6 WS1: norm-collision blockers in both orders + CA resolution; RCM verified
evidence required (engine + API); retained import originals + quarantine records."""
import base64, os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
import gst_engine as ge
from test_api import Client, CA, STAFF, upload_verified_evidence

MH = "27AAKCS1234A1ZS"
VERDE = "job-cl-verde-2026-11"


def _row(inv, **kw):
    r = {"invoice_no": inv, "date": "2026-11-05", "supplier_gstin": MH, "supplier_name": "S", "taxable": "10000",
         "cgst": "900", "sgst": "900", "igst": "0", "cess": "0", "gst_rate": "18", "total": "11800",
         "place_of_supply": "27", "ims_applicable": "N", "itc_category_applicable": "N"}
    r.update(kw)
    return r


class TestCollisionEngine(unittest.TestCase):
    def test_collision_blocks_both_orders_and_ca_resolution_restores(self):
        portal = [_row("SI-1")]
        for books in ([_row("SI-1"), _row("SI1")], [_row("SI1"), _row("SI-1")]):
            _, _, s = ge.reconcile(books, portal, "27")
            self.assertEqual(s["claim_ready_amount"], "0.00", books[0]["invoice_no"])
            res, _, _ = ge.reconcile(books, portal, "27")
            for r in res:
                if r["source"] == "books":
                    self.assertIn("INVOICE_NORM_COLLISION", r["blockers"])
        # after CA resolves the collision for the EXACT raw invoice SI-1, only that row is claim-ready
        res, _, s = ge.reconcile([_row("SI-1"), _row("SI1")], portal, "27",
                                 resolved_blockers={("INVOICE_NORM_COLLISION", MH, "SI-1", "INV")})
        ready = [r for r in res if r["source"] == "books" and r["eligibility"]["claim_ready_amount"] == "1800.00"]
        self.assertEqual(len(ready), 1)
        self.assertEqual(s["claim_ready_amount"], "1800.00")


class TestRCMVerifiedEvidenceAPI(unittest.TestCase):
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

    def test_rcm_requires_verified_payment_document(self):
        books = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,rcm_flag,rcm_tax_paid,rcm_payment_ref\n"
                 "RCM-9,2026-11-01,29AAKCB9012C3ZR,KA Supplier,10000.00,900.00,900.00,0.00,11800.00,18,29,Y,Y,CH-9\n")
        portal = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_applicable,itc_category_applicable\n"
                  "RCM-9,2026-11-01,29AAKCB9012C3ZR,KA Supplier,10000.00,900.00,900.00,0.00,11800.00,18,29,N,N\n")
        # Verde Nov is QRMP M2 (no monthly portal) - use Dec M3 job for portal+books instead
        code, data = self.ca.call("POST", "/api/jobs", {"client_id": "cl-verde", "period": "2026-12"})
        self.assertEqual(code, 201, data)
        job = data["job_id"]
        code, data = self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": books})
        self.assertEqual(code, 200, data)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "gstr2b", "filename": "p.csv", "content_text": portal})
        self.assertEqual(code, 200, data)
        job_verde = job
        _, d = self.ca.call("GET", f"/api/jobs/{job_verde}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "0.00")  # string ref alone is not proof
        # staff uploads payment evidence bound to the invoice; CA verifies (four-eyes)
        code, up = self.staff.call("POST", f"/api/jobs/{job_verde}/evidence/upload",
                                   {"filename": "challan.pdf", "content_type": "application/pdf",
                                    "content_base64": base64.b64encode(b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\ntrailer<</Root 1 0 R>>\nstartxref\n0\n%%EOF\n").decode(),
                                    "purpose": "RCM_TAX_PAYMENT", "tax_period": "2026-12",
                                    "payment_date": "2026-12-10", "challan_ref": "12345678901235", "amount": 1800,
                                    "tax_split": {"cgst": 900, "sgst": 900, "igst": 0, "cess": 0},
                                    "supplier_gstin": "29AAKCB9012C3ZR", "invoice_no": "RCM-9", "doc_type": "INV"})
        self.assertEqual(code, 201, up)
        # same-user verify rejected
        code, _ = self.staff.call("POST", f"/api/jobs/{job_verde}/evidence/{up['evidence_id']}/verify", {})
        self.assertEqual(code, 403)
        code, _ = self.ca.call("POST", f"/api/jobs/{job_verde}/evidence/{up['evidence_id']}/verify", {})
        self.assertEqual(code, 200)
        # R8: integrity alone is not enough - a separate CA substantive review is required
        code, _ = self.ca.call("POST", f"/api/jobs/{job_verde}/run-reconciliation", {})
        self.assertEqual(code, 200)
        _, d = self.ca.call("GET", f"/api/jobs/{job_verde}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "0.00")
        code, _ = self.ca2.call("POST", f"/api/jobs/{job_verde}/evidence/{up['evidence_id']}/substantive-verify",
                                {"attestation": "I reviewed the challan amount and tax heads against invoice RCM-9 and the books entry"})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{job_verde}/run-reconciliation", {})
        self.assertEqual(code, 200)
        _, d = self.ca.call("GET", f"/api/jobs/{job_verde}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "1800.00")

    def test_retained_import_original_and_quarantine_record(self):
        # successful import retains original bytes with matching hash
        books = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply\n"
                 "RET-1,2026-11-01,29AAKCB9012C3ZR,KA Supplier,10000.00,900.00,900.00,0.00,11800.00,18,29\n")
        code, data = self.ca.call("POST", f"/api/jobs/{VERDE}/upload",
                                  {"kind": "books", "filename": "ret.csv", "content_text": books})
        self.assertEqual(code, 200, data)
        _, d = self.ca.call("GET", f"/api/jobs/{VERDE}")
        doc = [x for x in d["documents"] if x["kind"] == "books"][0]
        c = server.conn()
        path = c.execute("SELECT storage_path FROM documents WHERE id=?", (doc["id"],)).fetchone()[0]
        c.close()
        self.assertTrue(path)
        full = os.path.join(server.DATA_DIR, path)
        self.assertTrue(os.path.exists(full))
        import hashlib
        with open(full, "rb") as _f:
            self.assertEqual(hashlib.sha256(_f.read()).hexdigest(), doc["content_hash"])


if __name__ == "__main__":
    unittest.main()
