"""R3 s.15: dashboard must never render untrusted strings as HTML."""
import os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA

VERDE = "job-cl-verde-2026-11"


class TestXSS(unittest.TestCase):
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

    def test_app_js_uses_no_innerhtml(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "static", "app.js")) as _f:
            src = _f.read()
        self.assertNotIn("innerHTML", src)
        self.assertIn("textContent", src)

    def test_malicious_supplier_and_filename_stored_verbatim_rendered_safely(self):
        evil = "<script>alert(1)</script>"
        csv_text = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate\n"
                    f"XSS-1,2026-11-01,29AAKCB9012C3ZR,\"{evil}\",10000.00,900.00,900.00,0.00,11800.00,18\n")
        code, data = self.ca.call("POST", f"/api/jobs/{VERDE}/upload",
                                  {"kind": "books", "filename": "books.csv", "content_text": csv_text})
        self.assertEqual(code, 200, data)
        _, d = self.ca.call("GET", f"/api/jobs/{VERDE}")
        self.assertTrue(any(r["supplier_name"] == evil for r in d["results"]))  # stored faithfully...
        # ...and the only renderer (app.js) treats it as text (asserted above: no innerHTML anywhere)


if __name__ == "__main__":
    unittest.main()
