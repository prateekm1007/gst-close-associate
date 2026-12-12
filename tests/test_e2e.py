"""R4 s.3/s.8: complete QRMP quarter lifecycle end-to-end (M1/M2 PMT-06 jobs,
M3 return job with GSTR-2BQ ingestion), periods derived from the run date so
the test is calendar-robust. Failure injection at document, communication,
approval and filing stages."""
import hashlib, hmac, json, os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF, upload_verified_evidence

_HDR = "invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_status,itc_category,ims_applicable,itc_category_applicable\n"
def _books(d1):
    return (_HDR +
            f"E-1,{d1},27AAKCS1234A1ZS,MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,accepted,available,Y,Y\n"
            f"E-2,{d1},27AAKCS1234A1ZS,MH Supplier,20000.00,1800.00,1800.00,0.00,23600.00,18,27,accepted,available,Y,Y\n")
def _portal(d1):
    return (_HDR +
            f"E-1,{d1},27AAKCS1234A1ZS,MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,accepted,available,Y,Y\n"
            f"E-2,{d1},27AAKCS1234A1ZS,MH Supplier,19000.00,1710.00,1710.00,0.00,22420.00,18,27,accepted,available,Y,Y\n")  # E-2 amount mismatch


def _last_quarter_m3(today_period):
    """Most recent completed quarter-end month <= today_period (YYYY-MM)."""
    y, m = map(int, today_period.split("-"))
    for delta in range(0, 4):
        mm = m - delta
        yy = y
        while mm < 1:
            mm += 12; yy -= 1
        if mm in (3, 6, 9, 12):
            return f"{yy:04d}-{mm:02d}"
    raise AssertionError("unreachable")


class TestE2EQRMP(unittest.TestCase):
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
        cls.srv.shutdown(); cls.srv.server_close()

    def test_qrmp_quarter_lifecycle(self):
        m3 = _last_quarter_m3(server.current_period())
        y, m = map(int, m3.split("-"))
        m1_total = y * 12 + m - 2
        m1 = f"{(m1_total - 1) // 12:04d}-{(m1_total - 1) % 12 + 1:02d}"
        m2_total = y * 12 + m - 1
        m2 = f"{(m2_total - 1) // 12:04d}-{(m2_total - 1) % 12 + 1:02d}"
        code, data = self.ca.call("POST", "/api/clients",
                                  {"name": "E2E Retail LLP", "gstin": server.legal_gstin("27AABCE3344F1Z"),
                                   "state_code": "27", "contact_email": "e2e@example.in", "is_qrmp": "Y"})
        self.assertEqual(code, 201, data)
        cid = data["client_id"]
        jobs = {}
        for per in (m1, m2, m3):
            code, data = self.ca.call("POST", "/api/jobs", {"client_id": cid, "period": per})
            self.assertEqual(code, 201, data)
            jobs[per] = data["job_id"]
        # M1/M2 are PMT-06 payment jobs, not return prep
        _, d1 = self.ca.call("GET", f"/api/jobs/{jobs[m1]}")
        self.assertEqual(d1["obligation_kind"], "pmt06_payment")
        self.assertEqual(d1["due_date"], d1["schedule"]["pmt06_due"])
        # monthly GSTR-2B does not exist for QRMP M1/M2 -> portal upload rejected
        code, _ = self.ca.call("POST", f"/api/jobs/{jobs[m1]}/upload",
                               {"kind": "gstr2b", "filename": "p.csv", "content_text": _portal(f"{m1}-05")})
        self.assertEqual(code, 409)
        # M1/M2 are payment-only jobs: obligations asserted, no return ingestion
        # (books for the quarter are ingested once, on the M3 return job below -
        # re-ingesting the same invoices would correctly trip cross-period repeat)
        # M3: return preparation with GSTR-2BQ ingestion (quarter books+portal)
        job = jobs[m3]
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/upload",
                               {"kind": "books", "filename": "b.csv", "content_text": _books(f"{m1}-05")})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/upload",
                               {"kind": "gstr2bq", "source": "gstr2bq", "filename": "2bq.csv", "content_text": _portal(f"{m1}-05")})
        self.assertEqual(code, 200, _)
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        kinds = [o["kind"] for o in d["obligations"]]
        self.assertIn("quarterly_return_preparation", kinds)
        self.assertIn("gstr2bq_ingestion", kinds)
        # Maharashtra Category X: GSTR-3B 22nd, GSTR-1 13th (hand-derived from calendar rules)
        after_y, after_m = (y + (m == 12)), (m % 12) + 1
        self.assertEqual(d["schedule"]["gstr3b_due"], f"{after_y:04d}-{after_m:02d}-22")
        self.assertEqual(d["schedule"]["gstr1_due"], f"{after_y:04d}-{after_m:02d}-13")
        # exception -> blocks approval
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        e2 = [x for x in d["exceptions"] if x["invoice_no"] == "E-2" and x["type"] == "AMOUNT_MISMATCH"][0]
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "try"})
        self.assertEqual(code, 409)
        # verified-sender webhook reply -> awaiting verification only
        payload = {"firm_id": "firm-sharma", "job_id": job, "event_id": "e2e-evt-1", "provider": "whatsapp",
                   "from_addr": "e2e@example.in",
                   "note": "Supplier issued corrected invoice", "evidence_ref": "evidence://e2-corrected.pdf",
                   "attachments": [{"filename": "corrected.pdf", "content_type": "application/pdf",
                                    "size_bytes": 5000, "sha256": "def456"}]}
        raw = json.dumps(payload).encode()
        sig = hmac.new(b"e2e-webhook-secret", raw, hashlib.sha256).hexdigest()
        code, data = self.ca.call("POST", "/api/webhooks/inbound", payload, csrf=False,
                                  extra_headers={"X-Webhook-Signature": sig})
        self.assertEqual(code, 200, data); self.assertEqual(data["resolved"], 0)
        # evidence-gated resolution (staff is unassigned to this client -> 404; CA without evidence -> 422)
        code, _ = self.staff.call("POST", f"/api/jobs/{job}/resolve-exception/{e2['id']}",
                                  {"note": "x", "evidence_id": "whatever"})
        self.assertEqual(code, 404)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/resolve-exception/{e2['id']}", {"note": "looks fine"})
        self.assertEqual(code, 422)
        evidence_id = upload_verified_evidence(self.ca, job, e2["id"], b"corrected invoice bytes")
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/resolve-exception/{e2['id']}",
                               {"note": "corrected invoice verified", "evidence_id": evidence_id})
        self.assertEqual(code, 200)
        # approve -> stale on changed data -> re-approve -> acknowledgement -> close
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "reviewed"})
        self.assertEqual(code, 200, data)
        changed = _books(f"{m1}-05").replace("20000.00,1800.00,1800.00,0.00,23600.00", "21000.00,1890.00,1890.00,0.00,24780.00")
        self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": changed})
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/record-filing", {"acknowledgement": "ACK-STALE"})
        self.assertEqual(code, 409)
        self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": _books(f"{m1}-05")})
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        for e in d["exceptions"]:
            if e["status"] in ("open", "awaiting_verification"):
                ev = upload_verified_evidence(self.ca, job, e["id"], b"re-verification")
                self.ca.call("POST", f"/api/jobs/{job}/resolve-exception/{e['id']}", {"note": "re-verified", "evidence_id": ev})
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "re-reviewed"})
        self.assertEqual(code, 200, data)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/record-filing", {"acknowledgement": "ACK-E2E-Q"})
        self.assertEqual(code, 200, data)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/close", {})
        self.assertEqual(code, 200)


if __name__ == "__main__":
    unittest.main()
