"""R7 WS5: DB failure mid-ingest rolls back fully - no partial rows, no orphan files."""
import os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA

NORTH = "job-cl-northwind-2026-11"
BOOKS = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply\n"
         "RB-1,2026-11-01,27AAKCS1234A1ZS,MH Supplier,10000.00,0.00,0.00,1800.00,11800.00,18,24\n")


class TestRollback(unittest.TestCase):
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

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def _import_files(self):
        base = os.path.join(server.DATA_DIR, "imports")
        found = []
        if os.path.isdir(base):
            for root, _d, files in os.walk(base):
                found += [os.path.join(root, f) for f in files]
        return found

    def test_db_failure_rolls_back_no_orphans_no_partial_rows(self):
        before = set(self._import_files())  # seed imports retained from demo seeding
        c = server.conn()
        c.execute("CREATE TRIGGER fail_inv BEFORE INSERT ON invoices BEGIN SELECT RAISE(ABORT,'injected-db-failure'); END")
        c.commit(); c.close()
        code, data = self.ca.call("POST", f"/api/jobs/{NORTH}/upload",
                                  {"kind": "books", "filename": "rb.csv", "content_text": BOOKS})
        self.assertEqual(code, 500, data)
        self.assertEqual(set(self._import_files()), before)  # staged file discarded, nothing orphaned
        _, d = self.ca.call("GET", f"/api/jobs/{NORTH}")
        self.assertFalse(any(r["invoice_no"] == "RB-1" for r in d["results"]))  # no partial rows
        # remove trigger: same upload now succeeds and retains its original
        c = server.conn(); c.execute("DROP TRIGGER fail_inv"); c.commit(); c.close()
        code, data = self.ca.call("POST", f"/api/jobs/{NORTH}/upload",
                                  {"kind": "books", "filename": "rb.csv", "content_text": BOOKS})
        self.assertEqual(code, 200, data)
        files = sorted(set(self._import_files()) - before)
        self.assertEqual(len(files), 1)
        # orphan sweep removes an unreferenced planted file and keeps referenced ones
        stray = os.path.join(os.path.dirname(files[0]), "stray.tmp")
        with open(stray, "wb") as f:
            f.write(b"orphan")
        c = server.conn(); out = server.sweep_orphan_imports(c); c.commit(); c.close()
        self.assertGreaterEqual(out["orphans_removed"], 1)
        self.assertTrue(os.path.exists(files[0]))


if __name__ == "__main__":
    unittest.main()
