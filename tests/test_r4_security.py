"""R4 s.1/2.1/4.1/4.3/8: MFA step-up disable, universal gate on DELETE,
cross-period claim semantics (3 periods), period quarantine, Excel hardening,
legal-hold retention."""
import base64, io, json, os, sys, tempfile, threading, time, unittest, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF, upload_verified_evidence

HDR = "invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_status,itc_category,ims_applicable,itc_category_applicable\n"
def csv_rows(inv, day="05"):
    return (HDR + f"{inv},2026-11-{day},27AAKCS1234A1ZS,MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,accepted,available,Y,Y\n")


class TestR4Security(unittest.TestCase):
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

    def _job(self, cid, period):
        code, d = self.ca.call("POST", "/api/jobs", {"client_id": cid, "period": period})
        self.assertEqual(code, 201, d)
        return d["job_id"]

    def test_a_enroll_only_and_must_change_cannot_delete(self):
        # fresh CA login without enrollment (new client, raw login - no helper auto-enroll)
        raw = Client(self.port)
        code, data = raw.call("POST", "/api/auth/login", {"email": CA[0], "password": CA[1]}, csrf=False)
        # CA was enrolled by helper in setUp - instead simulate enroll-only via a new CA user
        c = server.conn()
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash,must_change_password) VALUES(?,?,?,?,?,?,1)",
                  ("u-new-ca", "firm-sharma", "newca@sharmaca.in", "New CA", "ca", server.hash_password("NewCA-pass-123")))
        c.commit(); c.close()
        raw2 = Client(self.port)
        code, data = raw2.call("POST", "/api/auth/login", {"email": "newca@sharmaca.in", "password": "NewCA-pass-123"}, csrf=False)
        self.assertEqual(code, 200, data); self.assertTrue(data.get("mfa_enrollment_required"))
        raw2.csrf = data["csrf_token"]
        code, _ = raw2.call("DELETE", "/api/clients/cl-acme")
        self.assertEqual(code, 403)
        # must-change (staff variant): gate fires before role check
        c = server.conn()
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash,must_change_password) VALUES(?,?,?,?,?,?,1)",
                  ("u-mc-staff", "firm-sharma", "mc@sharmaca.in", "MC Staff", "staff", server.hash_password("McStaff-123")))
        c.commit(); c.close()
        raw3 = Client(self.port)
        code, data = raw3.call("POST", "/api/auth/login", {"email": "mc@sharmaca.in", "password": "McStaff-123"}, csrf=False)
        self.assertEqual(code, 200, data); self.assertTrue(data.get("must_change_password"))
        raw3.csrf = data["csrf_token"]
        code, data = raw3.call("DELETE", "/api/clients/cl-verde")
        self.assertEqual(code, 403); self.assertEqual(data.get("code"), "PASSWORD_CHANGE_REQUIRED")

    def test_b_mfa_disable_requires_stepup_and_revokes(self):
        cl = Client(self.port); cl.login(*STAFF)
        code, enr = cl.call("POST", "/api/auth/mfa/enroll", {})
        self.assertEqual(code, 200, enr)
        totp = server._totp_code(enr["secret"], int(time.time() // 30))
        code, conf = cl.call("POST", "/api/auth/mfa/confirm", {"code": totp})
        self.assertEqual(code, 200, conf)
        code, _ = cl.call("POST", "/api/auth/mfa/disable", {"password": STAFF[1]})
        self.assertEqual(code, 403)  # password-only prohibited
        # legitimate step-up with current TOTP (next window counter)
        nxt = int(time.time() // 30) + 1
        code, _ = cl.call("POST", "/api/auth/mfa/disable", {"totp": server._totp_code(enr["secret"], nxt)})
        self.assertEqual(code, 200)
        code, _ = cl.call("GET", "/api/auth/me")
        self.assertEqual(code, 401)  # all sessions revoked

    def test_c_cross_period_claimed_vs_portal_only(self):
        code, d = self.ca.call("POST", "/api/clients",
                               {"name": "CrossPeriod Co", "gstin": server.legal_gstin("27AABCC4455G1Z"),
                                "state_code": "27", "contact_email": "cp@example.in"})
        self.assertEqual(code, 201, d)
        cid = d["client_id"]
        # Oct: matched, approved + filed (genuinely claimed)
        oct_job = self._job(cid, "2026-10")
        self.ca.call("POST", f"/api/jobs/{oct_job}/upload", {"kind": "books", "filename": "b.csv", "content_text": csv_rows("CP-1")})
        self.ca.call("POST", f"/api/jobs/{oct_job}/upload", {"kind": "gstr2b", "filename": "p.csv", "content_text": csv_rows("CP-1")})
        code, data = self.ca.call("POST", f"/api/jobs/{oct_job}/approve", {"note": "ok"})
        self.assertEqual(code, 200, data)
        self.ca.call("POST", f"/api/jobs/{oct_job}/record-filing", {"acknowledgement": "ACK-CP-OCT"})
        # Nov: same invoice again -> hard duplicate-claim blocker
        nov_job = self._job(cid, "2026-11")
        self.ca.call("POST", f"/api/jobs/{nov_job}/upload", {"kind": "books", "filename": "b.csv", "content_text": csv_rows("CP-1")})
        self.ca.call("POST", f"/api/jobs/{nov_job}/upload", {"kind": "gstr2b", "filename": "p.csv", "content_text": csv_rows("CP-1")})
        _, d = self.ca.call("GET", f"/api/jobs/{nov_job}")
        self.assertTrue(any(e["type"] == "DUPLICATE_CROSS_PERIOD" for e in d["exceptions"]))
        # Portal-only history must NOT block: Sep portal appearance, Oct books+portal clean otherwise
        code, d2 = self.ca.call("POST", "/api/clients",
                                {"name": "PortalOnly Co", "gstin": server.legal_gstin("27AABCP6677H1Z"),
                                 "state_code": "27", "contact_email": "po@example.in"})
        cid2 = d2["client_id"]
        sep_job = self._job(cid2, "2026-09")
        self.ca.call("POST", f"/api/jobs/{sep_job}/upload", {"kind": "gstr2b", "filename": "p.csv", "content_text": csv_rows("PO-1")})
        oct2 = self._job(cid2, "2026-10")
        self.ca.call("POST", f"/api/jobs/{oct2}/upload", {"kind": "books", "filename": "b.csv", "content_text": csv_rows("PO-1")})
        self.ca.call("POST", f"/api/jobs/{oct2}/upload", {"kind": "gstr2b", "filename": "p.csv", "content_text": csv_rows("PO-1")})
        _, d = self.ca.call("GET", f"/api/jobs/{oct2}")
        types = {e["type"] for e in d["exceptions"] if e["status"] == "open"}
        self.assertNotIn("DUPLICATE_CROSS_PERIOD", types)
        self.assertEqual(d["summary"]["itc_eligible_recommended"], "1800.00")

    def test_d_period_mismatch_quarantined(self):
        # Verde is QRMP: use its quarter-end (M3) job so the QRMP guard doesn't mask the period check
        y, m = map(int, server.current_period().split("-"))
        while m not in (3, 6, 9, 12):
            m += 1
            if m > 12:
                m = 1; y += 1
        code, data = self.ca.call("POST", "/api/jobs", {"client_id": "cl-verde", "period": f"{y:04d}-{m:02d}"})
        self.assertEqual(code, 201, data)
        job = data["job_id"]
        payload = {"retPeriod": "102026", "invoices": [
            {"invoiceNo": "PM-1", "supplierGstin": "29AAKCB9012C3ZR", "supplierName": "KA",
             "taxableValue": 10000, "cgstAmt": 900, "sgstAmt": 900, "igstAmt": 0, "totalInvoiceValue": 11800,
             "placeOfSupply": "29"}]}
        code, data = self.ca.call("POST", f"/api/jobs/{job}/upload",
                                  {"kind": "gstr2b_json", "format": "json", "filename": "oct.json",
                                   "content_text": json.dumps(payload)})
        self.assertEqual(code, 409); self.assertEqual(data.get("code"), "PERIOD_MISMATCH")
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        self.assertTrue(any('"quarantined": true' in (x.get("extracted") or "") and "does not match" in (x.get("extracted") or "") for x in d["documents"]))

    def test_e_excel_bomb_and_entry_limits(self):
        # expansion ratio bomb: 2MB of zeros compresses tiny
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("xl/worksheets/sheet1.xml", "<x>" + ("0" * 2_000_000) + "</x>")
            z.writestr("xl/sharedStrings.xml", "<sst/>")
        code, _ = self.ca.call("POST", "/api/jobs/job-cl-verde-2026-11/upload",
                               {"kind": "excel_books", "format": "excel", "source": "books",
                                "filename": "bomb.xlsx", "content_base64": base64.b64encode(buf.getvalue()).decode()})
        self.assertEqual(code, 422)
        # entry count bomb
        buf2 = io.BytesIO()
        with zipfile.ZipFile(buf2, "w") as z:
            for i in range(201):
                z.writestr(f"f{i}.txt", "x")
            z.writestr("xl/worksheets/sheet1.xml", "<x/>")
        code, _ = self.ca.call("POST", "/api/jobs/job-cl-verde-2026-11/upload",
                               {"kind": "excel_books", "format": "excel", "source": "books",
                                "filename": "many.xlsx", "content_base64": base64.b64encode(buf2.getvalue()).decode()})
        self.assertEqual(code, 422)

    def test_f_legal_hold_blocks_deletion_and_retention_sweep(self):
        job = "job-cl-acme-2026-11"
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        exc = next(e for e in d["exceptions"] if e["status"] == "open")
        evidence_id = upload_verified_evidence(self.ca, job, exc["id"])
        code, _ = self.ca.call("POST", "/api/clients/cl-acme/legal-hold", {"hold": True})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("DELETE", "/api/clients/cl-acme")
        self.assertEqual(code, 409)
        # expire the evidence and sweep: legal hold protects it
        c = server.conn()
        c.execute("UPDATE evidence_documents SET retention_until='2020-01-01' WHERE id=?", (evidence_id,))
        c.commit()
        out = server.retention_sweep(c)
        self.assertEqual(out["evidence_deleted"], 0)
        c.execute("UPDATE clients SET legal_hold=0 WHERE id='cl-acme'")
        c.commit()
        # R10 §1 (Section 36 supersedes R4 document-only expiry): the parent job
        # (2026-11) is statutorily protected for 72 months past its annual-return
        # due date, so an expired document `retention_until` alone still cannot
        # delete evidence whose job remains protected.
        out = server.retention_sweep(c)
        self.assertEqual(out["evidence_deleted"], 0)
        self.assertIn("protected_jobs_retained", out)  # open jobs are not purge candidates; evidence preservation is the assertion
        gone = c.execute("SELECT COUNT(*) n FROM evidence_documents WHERE id=?", (evidence_id,)).fetchone()["n"]
        job_alive = c.execute("SELECT COUNT(*) n FROM jobs WHERE id=?", (job,)).fetchone()["n"]
        c.close()
        self.assertEqual(gone, 1)
        self.assertEqual(job_alive, 1)


if __name__ == "__main__":
    unittest.main()
