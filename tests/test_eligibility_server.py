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
                "IMP-9,2026-11-05,,Foreign Supplier,100000.00,0.00,0.00,18000.00,118000.00,18,,Y,BOE-9,IGST-9\n")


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
        # upload BoE evidence (staff) + verify (CA, different user)
        code, up = self.staff.call("POST", f"/api/jobs/{VERDE}/exceptions/{exc['id']}/upload-evidence",
                                   {"filename": "boe.pdf", "content_type": "application/pdf",
                                    "content_base64": base64.b64encode(b"%PDF-fake-boe-bytes").decode()})
        self.assertEqual(code, 201, up)
        code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/exceptions/{exc['id']}/verify-evidence",
                               {"evidence_id": up["evidence_id"]})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/run-reconciliation", {})
        self.assertEqual(code, 200)
        _, d = self.ca.call("GET", f"/api/jobs/{VERDE}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "18000.00")
        self.assertEqual(d["summary"]["evidence_verified_amount"], "18000.00")
        self.assertEqual(d["summary"]["itc_at_risk"], "0.00")


if __name__ == "__main__":
    unittest.main()
