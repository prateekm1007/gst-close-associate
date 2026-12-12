"""R5 WS1 server integration: verified import evidence moves amount from
at-risk to claim-ready only through the unified gate (and a common blocker
keeps it out even when evidence is verified)."""
import base64, os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF

VERDE = "job-cl-verde-2026-11"
IMPORT_BOOKS = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,import_flag,boe_no,import_igst_ref\n"
                "IMP-9,2026-11-05,,Foreign Supplier,100000.00,0.00,0.00,18000.00,118000.00,18,,Y,BOE-9,12345678901234\n")


class TestEligibilityServer(unittest.TestCase):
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

    def test_import_verified_evidence_moves_to_claim_ready(self):
        code, data = self.ca.call("POST", f"/api/jobs/{VERDE}/upload",
                                  {"kind": "books", "filename": "imp.csv", "content_text": IMPORT_BOOKS})
        self.assertEqual(code, 200, data)
        _, d = self.ca.call("GET", f"/api/jobs/{VERDE}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "0.00")
        self.assertEqual(d["summary"]["itc_at_risk"], "18000.00")  # unsupported stays at risk
        exc = next(e for e in d["exceptions"] if e["type"] == "IMPORT_EVIDENCE_UNVERIFIED" and e["status"] == "open")
        # R9 WS2: a generic verified attachment must NOT unlock import eligibility
        code, up = self.staff.call("POST", f"/api/jobs/{VERDE}/exceptions/{exc['id']}/upload-evidence",
                                   {"filename": "note.txt", "content_type": "text/plain",
                                    "content_base64": base64.b64encode(b"generic correspondence").decode()})
        self.assertEqual(code, 201, up)
        code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/exceptions/{exc['id']}/verify-evidence",
                               {"evidence_id": up["evidence_id"]})
        self.assertEqual(code, 200)
        self.ca.call("POST", f"/api/jobs/{VERDE}/run-reconciliation", {})
        _, d = self.ca.call("GET", f"/api/jobs/{VERDE}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "0.00")
        # purpose-bound BoE + IGST payment documents, integrity-verified and CA-substantively reviewed.
        # IGST doc now also carries payment_date + igst-only tax_split (R10 metadata completeness).
        _pdf = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
                b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
                b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\n"
                b"trailer<</Root 1 0 R>>\nstartxref\n0\n%%EOF\n")
        for purpose, extra in (("IMPORT_BOE", {"boe_no": "BOE-9"}),
                               ("IMPORT_IGST_PAYMENT", {"amount": 18000, "challan_ref": "12345678901234",
                                                        "payment_date": "2026-11-20",
                                                        "tax_split": {"cgst": 0, "sgst": 0, "igst": 18000, "cess": 0}})):
            code, up = self.staff.call("POST", f"/api/jobs/{VERDE}/exceptions/{exc['id']}/upload-evidence",
                                       {"filename": "doc.pdf", "content_type": "application/pdf",
                                        "content_base64": base64.b64encode(_pdf).decode(),
                                        "purpose": purpose, **extra})
            self.assertEqual(code, 201, up)
            code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/exceptions/{exc['id']}/verify-evidence",
                                   {"evidence_id": up["evidence_id"]})
            self.assertEqual(code, 200)
            code, _ = self.ca2.call("POST", f"/api/jobs/{VERDE}/evidence/{up['evidence_id']}/substantive-verify",
                                    {"attestation": "I reviewed this document against invoice IMP-9 and the books BoE/IGST entries in detail"})
            self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/run-reconciliation", {})
        self.assertEqual(code, 200)
        _, d = self.ca.call("GET", f"/api/jobs/{VERDE}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "18000.00")
        self.assertEqual(d["summary"]["evidence_verified_amount"], "18000.00")
        self.assertEqual(d["summary"]["itc_at_risk"], "0.00")


if __name__ == "__main__":
    unittest.main()
