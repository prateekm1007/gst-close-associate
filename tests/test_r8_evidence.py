"""R8 WS1/WS2/WS4: evidence revalidation at financial use (tamper/delete reopen),
collision exact-raw resolution via API (both orders, cross-GSTIN rejection),
RCM substantive stage separation."""
import base64, hashlib, os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF, upload_verified_evidence

HDR = "invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_applicable,itc_category_applicable\n"
ACME = "job-cl-acme-2026-11"


def books_csv(rows):
    out = HDR
    for inv, gstin, taxable, cgst, sgst, igst in rows:
        total = float(taxable) + float(cgst) + float(sgst) + float(igst)
        out += f"{inv},2026-11-01,{gstin},Supplier {gstin[:2]},{taxable},{cgst},{sgst},{igst},{total},18,27,N,N\n"
    return out


class TestR8Evidence(unittest.TestCase):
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

    def _new_job(self, name, gstin_base):
        code, d = self.ca.call("POST", "/api/clients",
                               {"name": name, "gstin": server.legal_gstin(gstin_base), "state_code": "27",
                                "contact_email": "r8@example.in"})
        self.assertEqual(code, 201, d)
        c = server.conn()
        sid = c.execute("SELECT id FROM users WHERE email='staff@sharmaca.in'").fetchone()[0]
        c.execute("INSERT OR IGNORE INTO user_clients VALUES(?,?)", (sid, d["client_id"]))
        c.commit(); c.close()
        return f"job-{d['client_id']}-2026-11"

    def test_collision_exact_raw_resolution_both_orders(self):
        MH = "27AAKCS1234A1ZS"
        for idx, order in enumerate([[("SI-1", "10000"), ("SI1", "20000")], [("SI1", "20000"), ("SI-1", "10000")]]):
            job = self._new_job(f"Collision Co {idx}", f"27AABCC{1000+idx}J1Z")
            rows = [(inv, MH, amt, "900.00" if amt == "10000" else "1800.00", "900.00" if amt == "10000" else "1800.00", "0.00") for inv, amt in order]
            code, data = self.ca.call("POST", f"/api/jobs/{job}/upload",
                                      {"kind": "books", "filename": "b.csv", "content_text": books_csv(rows)})
            self.assertEqual(code, 200, data)
            portal = books_csv([("SI-1", MH, "10000", "900.00", "900.00", "0.00")])
            code, data = self.ca.call("POST", f"/api/jobs/{job}/upload",
                                      {"kind": "gstr2b", "filename": "p.csv", "content_text": portal})
            self.assertEqual(code, 200, data)
            _, d = self.ca.call("GET", f"/api/jobs/{job}")
            exc = next(e for e in d["exceptions"] if e["type"] == "INVOICE_NORM_COLLISION" and e["status"] == "open")
            # wrong-supplier raw must be rejected
            code, _ = self.ca.call("POST", f"/api/jobs/{job}/resolve-exception/{exc['id']}",
                                   {"note": "x", "resolved_raw_invoice": "SI-1", "evidence_id": "bogus"})
            self.assertEqual(code, 422)  # evidence validated after raw check order may vary; must not succeed
            # resolve exactly SI-1 with verified evidence
            evidence_id = upload_verified_evidence(self.staff, job, exc["id"], verifier=self.ca)
            code, data = self.ca.call("POST", f"/api/jobs/{job}/resolve-exception/{exc['id']}",
                                      {"note": "CA confirms SI-1 is the portal invoice", "evidence_id": evidence_id,
                                       "resolved_raw_invoice": "SI-1"})
            self.assertEqual(code, 200, data)
            code, _ = self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
            self.assertEqual(code, 200)
            _, d = self.ca.call("GET", f"/api/jobs/{job}")
            by_raw = {r["invoice_no"]: r for r in d["results"] if r["source"] == "books"}
            self.assertEqual(by_raw["SI-1"]["eligibility"]["claim_ready_amount"], "1800.00")
            self.assertEqual(by_raw["SI1"]["eligibility"]["claim_ready_amount"], "0.00")
            self.assertIn("INVOICE_NORM_COLLISION", by_raw["SI1"]["blockers"])
            self.assertEqual(d["summary"]["claim_ready_amount"], "1800.00")

    def test_tampered_evidence_reopens_resolution_and_drops_claim_ready(self):
        job = self._new_job("Tamper Co", "27AABCT7788K1Z")
        MH = "27AAKCS1234A1ZS"
        self.ca.call("POST", f"/api/jobs/{job}/upload",
                     {"kind": "books", "filename": "b.csv", "content_text": books_csv([("T-1", MH, "10000", "900.00", "900.00", "0.00")])})
        # mismatch portal to create a blocking exception, then resolve it with evidence
        portal = books_csv([("T-1", MH, "9000", "810.00", "810.00", "0.00")])
        self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "gstr2b", "filename": "p.csv", "content_text": portal})
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        exc = next(e for e in d["exceptions"] if e["status"] == "open" and e["type"] == "AMOUNT_MISMATCH")
        evidence_id = upload_verified_evidence(self.staff, job, exc["id"], verifier=self.ca)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/resolve-exception/{exc['id']}",
                               {"note": "supplier confirmed amount", "evidence_id": evidence_id})
        self.assertEqual(code, 200)
        # tamper with the stored evidence bytes, then rerun: resolution must reopen
        c = server.conn()
        path = c.execute("SELECT storage_path FROM evidence_documents WHERE id=?", (evidence_id,)).fetchone()["storage_path"]
        c.close()
        with open(os.path.join(server.DATA_DIR, path), "wb") as f:
            f.write(b"tampered")
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
        self.assertEqual(code, 200)
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        exc2 = next(e for e in d["exceptions"] if e["type"] == "AMOUNT_MISMATCH")
        self.assertEqual(exc2["status"], "open")
        self.assertEqual(d["summary"]["claim_ready_amount"], "0.00")
        self.assertTrue(any(a["action"] == "evidence_backed_resolution_reopened" for a in d["audit"]))

    def test_rcm_substantive_stage_separation(self):
        job = self._new_job("RCM Stage Co", "27AABCR9900L1Z")
        MH = "27AAKCS1234A1ZS"
        books = (HDR.replace("ims_applicable,itc_category_applicable", "rcm_flag,rcm_tax_paid,rcm_payment_ref,ims_applicable,itc_category_applicable")
                 if False else
                 "invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,rcm_flag,rcm_tax_paid,rcm_payment_ref,ims_applicable,itc_category_applicable\n"
                 f"RCM-9,2026-11-01,{MH},MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,Y,Y,CHALLAN-2026-001,N,N\n")
        portal = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_applicable,itc_category_applicable\n"
                  f"RCM-9,2026-11-01,{MH},MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,N,N\n")
        self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": books})
        self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "gstr2b", "filename": "p.csv", "content_text": portal})
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "0.00")
        # malformed signature rejected at upload
        code, _ = self.staff.call("POST", f"/api/jobs/{job}/evidence/upload",
                                  {"filename": "challan.pdf", "content_type": "application/pdf",
                                   "content_base64": base64.b64encode(b"not a pdf").decode(),
                                   "purpose": "RCM_TAX_PAYMENT", "tax_period": "2026-11", "payment_date": "2026-11-20",
                                   "challan_ref": "CHALLAN-2026-001", "amount": 1800,
                                   "tax_split": {"cgst": 900, "sgst": 900, "igst": 0, "cess": 0},
                                   "supplier_gstin": MH, "invoice_no": "RCM-9", "doc_type": "INV"})
        self.assertEqual(code, 422)
        # valid upload (staff) -> integrity verify by CA -> still NOT claim-ready
        _pdf = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
                b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
                b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\n"
                b"trailer<</Root 1 0 R>>\nstartxref\n0\n%%EOF\n")
        code, up = self.staff.call("POST", f"/api/jobs/{job}/evidence/upload",
                                   {"filename": "challan.pdf", "content_type": "application/pdf",
                                    "content_base64": base64.b64encode(_pdf).decode(),
                                    "purpose": "RCM_TAX_PAYMENT", "tax_period": "2026-11", "payment_date": "2026-11-20",
                                    "challan_ref": "12345678901234", "amount": 1800,
                                    "tax_split": {"cgst": 900, "sgst": 900, "igst": 0, "cess": 0},
                                    "supplier_gstin": MH, "invoice_no": "RCM-9", "doc_type": "INV"})
        self.assertEqual(code, 201, up)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{up['evidence_id']}/verify", {})
        self.assertEqual(code, 200)
        self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "0.00")  # integrity alone is not substantive review
        # staff cannot substantively review; CA without attestation cannot either
        code, _ = self.staff.call("POST", f"/api/jobs/{job}/evidence/{up['evidence_id']}/substantive-verify",
                                  {"attestation": "I reviewed the challan against the invoice and ledger"})
        self.assertEqual(code, 403)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{up['evidence_id']}/substantive-verify", {})
        self.assertEqual(code, 422)
        code, _ = self.ca2.call("POST", f"/api/jobs/{job}/evidence/{up['evidence_id']}/substantive-verify",
                                {"attestation": "I reviewed the challan amount and heads against invoice RCM-9 and the books entry",
                                 "review_notes": "CIN format + split verified against invoice"})
        self.assertEqual(code, 200)
        self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "1800.00")


    def test_collision_wrong_gstin_and_doctype_candidates_rejected(self):
        job = self._new_job("Collision Group Co", "27AABCG3344N1Z")
        MH = "27AAKCS1234A1ZS"; DL = "07AAECM5678B2ZF"
        hdr = "invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,doc_type\n"
        books = (hdr +
                 f"SI-1,2026-11-01,{MH},MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,INV\n"
                 f"SI1,2026-11-01,{MH},MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,INV\n"
                 f"SI 1,2026-11-01,{DL},DL Supplier,10000.00,0.00,0.00,1800.00,11800.00,18,27,INV\n"
                 f"SI 1,2026-11-01,{MH},MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,CN\n")
        code, data = self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": books})
        self.assertEqual(code, 200, data)
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        exc = next(e for e in d["exceptions"] if e["type"] == "INVOICE_NORM_COLLISION" and e["status"] == "open")
        self.assertEqual(exc["supplier_gstin"], MH)
        # "SI 1" exists in the job (DL supplier INV row + MH CN row) but is NOT in the MH/INV group
        code, data = self.ca.call("POST", f"/api/jobs/{job}/resolve-exception/{exc['id']}",
                                  {"note": "try wrong group", "resolved_raw_invoice": "SI 1"})
        self.assertEqual(code, 422, data)
        self.assertEqual(data.get("code"), "RAW_INVOICE_NOT_IN_COLLISION_GROUP")
        # a raw invoice that does not exist at all is likewise rejected for group reasons
        code, data = self.ca.call("POST", f"/api/jobs/{job}/resolve-exception/{exc['id']}",
                                  {"note": "try absent", "resolved_raw_invoice": "ZZ-9"})
        self.assertEqual(code, 422, data)
        self.assertEqual(data.get("code"), "RAW_INVOICE_NOT_IN_COLLISION_GROUP")


if __name__ == "__main__":
    unittest.main()
