"""R6 WS2/3/4: coordinate-based XLSX, canonical CSV aliases via API, JSON resilience."""
import base64, io, json, os, sys, tempfile, threading, unittest, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
import gst_import
from test_api import Client, CA

NORTH = "job-cl-northwind-2026-11"


def sparse_xlsx():
    """Header A,B,C,D,E; data row with ONLY B and D cells set (A/C/E missing)."""
    shared = ["Invoice No", "Supplier GSTIN", "Taxable", "CGST", "Total", "KEPT-B", "KEPT-D"]
    def si(v):
        return "".join(f"<si><t>{x}</t></si>" for x in shared)
    sheet = ('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
             '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c>'
             '<c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c></row>'
             '<row r="2"><c r="B2" t="s"><v>5</v></c><c r="D2" t="s"><v>6</v></c></row>'
             '</sheetData></worksheet>')
    # B2/D2 are placeholder strings; invoice_no (col A) deliberately absent in data row ->
    # row must be skipped, NOT misaligned from C (which would invent taxable values).
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("xl/sharedStrings.xml", f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">{si(shared)}</sst>')
        z.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


def sparse_xlsx_valid():
    shared = ["Invoice No", "Supplier GSTIN", "Taxable", "CGST", "Total", "S-9", "29AAKCB9012C3ZR", "10000", "900", "11800"]
    def si_list(vals):
        return "".join(f"<si><t>{x}</t></si>" for x in vals)
    sheet = ('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
             '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c>'
             '<c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c></row>'
             '<row r="2"><c r="A2" t="s"><v>5</v></c><c r="B2" t="s"><v>6</v></c><c r="C2" t="s"><v>7</v></c>'
             '<c r="D2" t="s"><v>8</v></c><c r="E2" t="s"><v>9</v></c></row>'
             '</sheetData></worksheet>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("xl/sharedStrings.xml", f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">{si_list(shared)}</sst>')
        z.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


class TestXLSXCoords(unittest.TestCase):
    def test_sparse_row_not_misaligned(self):
        rows, _ = gst_import.ExcelAdapter().parse(sparse_xlsx_valid())
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["invoice_no"], "S-9")
        self.assertEqual(rows[0]["supplier_gstin"], "29AAKCB9012C3ZR")
        self.assertEqual(rows[0]["taxable"], "10000")
        self.assertEqual(rows[0]["cgst"], "900")

    def test_missing_invoice_cell_row_skipped_not_shifted(self):
        rows, _ = gst_import.ExcelAdapter().parse(sparse_xlsx())
        self.assertEqual(rows, [])  # B/D-only row has no invoice number at col A -> skipped, not shifted

    def test_duplicate_cell_ref_and_bad_shared_index_quarantined(self):
        dup = sparse_xlsx_valid().replace(b"</sheetData>", b"")  # placeholder guard (no-op if absent)
        # build duplicate-ref variant directly
        buf = io.BytesIO()
        sheet = ('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                 '<row r="1"><c r="A1" t="inlineStr"><is><t>Invoice No</t></is></c></row>'
                 '<row r="2"><c r="A2" t="inlineStr"><is><t>X-1</t></is></c><c r="A2" t="inlineStr"><is><t>X-2</t></is></c></row>'
                 '</sheetData></worksheet>')
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("xl/worksheets/sheet1.xml", sheet)
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.ExcelAdapter().parse(buf.getvalue())
        # invalid shared-string index
        buf2 = io.BytesIO()
        sheet2 = ('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                  '<row r="1"><c r="A1" t="s"><v>99</v></c></row></sheetData></worksheet>')
        with zipfile.ZipFile(buf2, "w") as z:
            z.writestr("xl/sharedStrings.xml", '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>Invoice No</t></si></sst>')
            z.writestr("xl/worksheets/sheet1.xml", sheet2)
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.ExcelAdapter().parse(buf2.getvalue())


class TestCSVAndJSONAPI(unittest.TestCase):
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

    def test_csv_alias_headers_ingested_via_adapter(self):
        csv_text = ("Invoice Number,Invoice Date,Supplier GSTIN,Supplier Name,Taxable Value,CGST Amount,SGST Amount,IGST Amount,Total Invoice Value,Tax Rate,Place of Supply\n"
                    "AL-1,2026-11-01,27AAKCS1234A1ZS,MH Supplier,10000,0,0,1800,11800,18,24\n")
        code, data = self.ca.call("POST", f"/api/jobs/{NORTH}/upload",
                                  {"kind": "books", "filename": "alias.csv", "content_text": csv_text})
        self.assertEqual(code, 200, data)
        _, d = self.ca.call("GET", f"/api/jobs/{NORTH}")
        row = next(r for r in d["results"] if r["invoice_no"] == "AL-1")
        self.assertEqual(row["supplier_gstin"], "27AAKCS1234A1ZS")
        self.assertEqual(row["taxable"], "10000.00")
        doc = [x for x in d["documents"] if x["kind"] == "books"][0]
        self.assertIn("gst-import-2026.1", doc["extracted"])  # versioned adapter provenance

    def test_csv_duplicate_canonical_headers_quarantined(self):
        csv_text = ("Invoice No,Invoice Number,Taxable\nAL-9,AL-9,100\n")
        code, _ = self.ca.call("POST", f"/api/jobs/{NORTH}/upload",
                               {"kind": "books", "filename": "dup.csv", "content_text": csv_text})
        self.assertEqual(code, 422)

    def test_json_conflicting_duplicate_sections_quarantined(self):
        payload = {"b2b": [{"invoiceNo": "J-DUP", "supplierGstin": "27AAKCS1234A1ZS", "taxableValue": 100}],
                   "cdnr": [{"invoiceNo": "J-DUP", "supplierGstin": "27AAKCS1234A1ZS", "taxableValue": 999}]}
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.JsonPortalAdapter().parse(json.dumps(payload))

    def test_json_unknown_material_field_quarantined(self):
        payload = {"invoices": [{"invoiceNo": "J-9", "taxableValue": 100, "mysteryTaxAmount": 5}]}
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.JsonPortalAdapter().parse(json.dumps(payload))


if __name__ == "__main__":
    unittest.main()
