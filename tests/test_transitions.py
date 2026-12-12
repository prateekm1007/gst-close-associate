"""R2 Rule 2 / D-19: central transition enforcement against every API path."""
import os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF

VERDE = "job-cl-verde-2026-11"
NORTH = "job-cl-northwind-2026-11"
MATCHED_BOOKS = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_status,itc_category,ims_applicable,itc_category_applicable\n"
                 "V-1,2026-11-02,27AAKCS1234A1ZS,MH Supplier,10000.00,0.00,0.00,1800.00,11800.00,18,29,accepted,available,Y,Y\n")
MATCHED_PORTAL = MATCHED_BOOKS


class TestTransitions(unittest.TestCase):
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

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def test_approve_before_reconciliation_and_close_before_filing(self):
        code, data = self.ca.call("POST", f"/api/jobs/{VERDE}/approve", {"note": "x"})
        self.assertEqual(code, 409)
        code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/close", {})
        self.assertEqual(code, 409)
        code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/record-filing", {"acknowledgement": "ACK-EARLY"})
        self.assertEqual(code, 409)

    def _verde_m3_job(self):
        # Verde is QRMP: use the most recent quarter-end (M3) period job for portal uploads
        y, m = map(int, server.current_period().split("-"))
        while m not in (3, 6, 9, 12):
            m += 1
            if m > 12:
                m = 1; y += 1
        per = f"{y:04d}-{m:02d}"
        code, data = self.ca.call("POST", "/api/jobs", {"client_id": "cl-verde", "period": per})
        self.assertEqual(code, 201, data)
        return data["job_id"]

    def test_full_lifecycle_terminal_guards(self):
        VERDE = self._verde_m3_job()
        code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/upload",
                               {"kind": "books", "filename": "b.csv", "content_text": MATCHED_BOOKS})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/upload",
                               {"kind": "gstr2b", "filename": "p.csv", "content_text": MATCHED_PORTAL})
        self.assertEqual(code, 200)
        code, _ = self.staff.call("POST", f"/api/jobs/{VERDE}/record-filing", {"acknowledgement": "ACK-STAFF"})
        self.assertEqual(code, 403)  # CA-only recording, even before approval
        code, data = self.ca.call("POST", f"/api/jobs/{VERDE}/approve", {"note": "ok"})
        self.assertEqual(code, 200, data)
        code, _ = self.staff.call("POST", f"/api/jobs/{VERDE}/record-filing", {"acknowledgement": "ACK-STAFF"})
        self.assertEqual(code, 403)  # staff cannot record even after approval
        code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/record-filing", {"acknowledgement": "ACK-VERDE-1"})
        self.assertEqual(code, 200)
        # filed: only close permitted
        code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/upload",
                               {"kind": "books", "filename": "b.csv", "content_text": MATCHED_BOOKS})
        self.assertEqual(code, 409)
        code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/close", {})
        self.assertEqual(code, 200)
        # closed: every mutation path must 409
        for path, body in [(f"/api/jobs/{VERDE}/upload", {"kind": "books", "filename": "b.csv", "content_text": MATCHED_BOOKS}),
                           (f"/api/jobs/{VERDE}/run-reconciliation", {}),
                           (f"/api/jobs/{VERDE}/approve", {"note": "again"}),
                           (f"/api/jobs/{VERDE}/record-filing", {"acknowledgement": "ACK-2"}),
                           (f"/api/jobs/{VERDE}/client-reply", {"note": "late", "event_id": "late-1"}),
                           (f"/api/jobs/{VERDE}/request-documents", {"channel": "email"}),
                           (f"/api/jobs/{VERDE}/resolve-exception/nope", {"note": "x", "evidence_ref": "y"})]:
            code, _ = self.ca.call("POST", path, body)
            self.assertEqual(code, 409, f"{path} -> {code}")

    def test_concurrent_double_approve_exactly_one_wins(self):
        code, _ = self.ca.call("POST", f"/api/jobs/{NORTH}/upload",
                               {"kind": "books", "filename": "b.csv", "content_text": MATCHED_BOOKS})
        self.assertEqual(code, 200)
        code, _ = self.ca.call("POST", f"/api/jobs/{NORTH}/upload",
                               {"kind": "gstr2b", "filename": "p.csv", "content_text": MATCHED_PORTAL})
        self.assertEqual(code, 200)
        results = []
        def worker():
            cl = Client(self.port); cl.login(*CA)
            code, _d = cl.call("POST", f"/api/jobs/{NORTH}/approve", {"note": "race"})
            results.append(code)
        ts = [threading.Thread(target=worker) for _ in range(2)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(sorted(results), [200, 409])


if __name__ == "__main__":
    unittest.main()
