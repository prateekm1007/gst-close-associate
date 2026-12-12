"""R8 WS2/WS4: sparse XLSX via public API, JSON wrapper/depth/con conflict handling,
shared schema-drift policy, CSV extra cells."""
import base64, io, json, os, sys, tempfile, threading, unittest, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
import gst_import
from test_api import Client, CA

NORTH = "job-cl-northwind-2026-11"


def sparse_valid_xlsx():
    shared = ["Invoice No", "Supplier GSTIN", "Taxable Value", "CGST Amount", "SGST Amount", "IGST Amount",
              "Place of Supply", "S-9", "27AAKCS1234A1ZS", "10000", "0", "0", "1800", "24"]
    def si(vals):
        return "".join(f"<si><t>{x}</t></si>" for x in vals)
    sheet = ('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
             '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c>'
             '<c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c><c r="F1" t="s"><v>5</v></c><c r="G1" t="s"><v>6</v></c></row>'
             '<row r="2"><c r="A2" t="s"><v>7</v></c><c r="B2" t="s"><v>8</v></c><c r="C2" t="s"><v>9</v></c>'
             '<c r="F2" t="s"><v>12</v></c><c r="G2" t="s"><v>13</v></c></row>'
             '</sheetData></worksheet>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("xl/sharedStrings.xml", f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">{si(shared)}</sst>')
        z.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


class TestR8ImportUnit(unittest.TestCase):
    def test_json_wrapper_only_and_mixed_sections(self):
        payload = {"wrapper": {"inner": [{"invoiceNo": "W-1", "taxableValue": 500}]},
                   "b2b": [{"invoiceNo": "W-2", "taxableValue": 600}]}
        rows, _ = gst_import.JsonPortalAdapter().parse(json.dumps(payload))
        self.assertEqual({r["invoice_no"] for r in rows}, {"W-1", "W-2"})

    def test_json_excessive_depth_quarantined_not_skipped(self):
        node = {"invoiceNo": "D-1", "taxableValue": 1}
        for _ in range(8):
            node = {"level": node}
        payload = {"deep": node}
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.JsonPortalAdapter().parse(json.dumps(payload))

    def test_json_wrapper_material_unknown_quarantined(self):
        payload = {"totalTaxAmount": 12345, "invoices": [{"invoiceNo": "W-9", "taxableValue": 1}]}
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.JsonPortalAdapter().parse(json.dumps(payload))

    def test_csv_extra_cells_quarantined(self):
        text = "invoice_no,taxable\nJ-1,100,EXTRA\n"
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.CsvAdapter().parse(text)

    def test_csv_unknown_itc_field_quarantined(self):
        text = "Invoice No,ITC Reversal Amount\nJ-1,500\n"
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.CsvAdapter().parse(text)


class TestR8ImportAPI(unittest.TestCase):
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

    def test_sparse_xlsx_via_public_api(self):
        raw = sparse_valid_xlsx()
        code, data = self.ca.call("POST", f"/api/jobs/{NORTH}/upload",
                                  {"kind": "excel_books", "format": "excel", "source": "books",
                                   "filename": "sparse.xlsx", "content_base64": base64.b64encode(raw).decode()})
        self.assertEqual(code, 200, data)
        _, d = self.ca.call("GET", f"/api/jobs/{NORTH}")
        row = next(r for r in d["results"] if r["invoice_no"] == "S-9")
        self.assertEqual(row["supplier_gstin"], "27AAKCS1234A1ZS")
        self.assertEqual(row["taxable"], "10000.00")
        self.assertEqual(row["tax"], "1800.00")

    def test_unknown_material_xlsx_header_quarantined_no_partial_rows(self):
        # reuse sparse builder but rename a header cell value to a material unknown:
        # rebuild with an extra unknown header column "Blocked Credit Amount"
        shared = ["Invoice No", "Blocked Credit Amount", "Taxable Value", "X-5", "10"]
        def si(vals):
            return "".join(f"<si><t>{x}</t></si>" for x in vals)
        sheet = ('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                 '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row>'
                 '<row r="2"><c r="A2" t="s"><v>3</v></c><c r="B2" t="s"><v>4</v></c><c r="C2" t="s"><v>4</v></c></row>'
                 '</sheetData></worksheet>')
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("xl/sharedStrings.xml", f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">{si(shared)}</sst>')
            z.writestr("xl/worksheets/sheet1.xml", sheet)
        code, data = self.ca.call("POST", f"/api/jobs/{NORTH}/upload",
                                  {"kind": "excel_books", "format": "excel", "source": "books",
                                   "filename": "unknown.xlsx", "content_base64": base64.b64encode(buf.getvalue()).decode()})
        self.assertEqual(code, 422, data)
        _, d = self.ca.call("GET", f"/api/jobs/{NORTH}")
        self.assertFalse(any(r["invoice_no"] == "X-5" for r in d["results"]))


if __name__ == "__main__":
    unittest.main()
