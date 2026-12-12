"""R5 WS4: versioned adapters, provenance, quarantine atomicity (no partial ingestion)."""
import json, os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
import gst_import
from test_api import Client, CA

VERDE = "job-cl-northwind-2026-11"  # monthly filer (Verde QRMP Nov job rejects portal uploads by design)


class TestAdaptersUnit(unittest.TestCase):
    def test_json_sections_flattened(self):
        payload = {"b2b": [{"invoiceNo": "B-1", "taxableValue": 100}],
                   "cdnr": [{"invoiceNo": "CN-9", "noteType": "C"}],
                   "imps": [{"invoiceNo": "IMP-1"}]}
        rows, meta = gst_import.JsonPortalAdapter().parse(json.dumps(payload))
        self.assertEqual([r["invoice_no"] for r in rows], ["B-1", "CN-9", "IMP-1"])
        self.assertEqual(meta["parser_version"], gst_import.PARSER_VERSION)

    def test_unknown_format_quarantined(self):
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.JsonPortalAdapter().parse('{"hello": "world"}')
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.CsvAdapter().parse("foo,bar\n1,2")


class TestImportAtomicity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ca = Client(cls.port); cls.ca.login(*CA)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def test_failed_parse_ingests_nothing(self):
        books = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply\n"
                 "A-1,2026-11-01,27AAKCS1234A1ZS,MH Supplier,10000.00,0.00,0.00,1800.00,11800.00,18,24\n")
        code, _ = self.ca.call("POST", f"/api/jobs/{VERDE}/upload",
                               {"kind": "books", "filename": "b.csv", "content_text": books})
        self.assertEqual(code, 200)
        _, before = self.ca.call("GET", f"/api/jobs/{VERDE}")
        n_results = len(before["results"])
        # garbage JSON must quarantine without touching existing invoices
        code, data = self.ca.call("POST", f"/api/jobs/{VERDE}/upload",
                                  {"kind": "gstr2b_json", "format": "json", "filename": "bad.json",
                                   "content_text": '{"totally": "unexpected", "shape": 42}'})
        self.assertEqual(code, 422, data)
        _, after = self.ca.call("GET", f"/api/jobs/{VERDE}")
        self.assertEqual(len(after["results"]), n_results)
        self.assertTrue(any(r["invoice_no"] == "A-1" for r in after["results"]))


if __name__ == "__main__":
    unittest.main()
