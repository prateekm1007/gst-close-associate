"""R3 s.12: authorised portal JSON + Excel imports with provenance."""
import base64, io, json, os, sys, tempfile, threading, unittest, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA

VERDE = "job-cl-verde-2026-11"


def make_xlsx(headers, rows):
    buf = io.BytesIO()
    shared = []
    def sidx(v):
        if v not in shared:
            shared.append(v)
        return shared.index(v)
    def cell(ref, v, t="s"):
        return f'<c r="{ref}" t="{t}"><v>{sidx(str(v)) if t=="s" else v}</v></c>'
    all_rows = [headers] + rows
    sheet_rows = ""
    for ri, r in enumerate(all_rows, start=1):
        cells = "".join(cell(f"{chr(65+ci)}{ri}", v) for ci, v in enumerate(r))
        sheet_rows += f'<row r="{ri}">{cells}</row>'
    sst = "".join(f"<si><t>{v}</t></si>" for v in shared)
    sheet = f'<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{sheet_rows}</sheetData></worksheet>'
    sst_xml = f'<?xml version="1.0"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{len(shared)}" uniqueCount="{len(shared)}">{sst}</sst>'
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("xl/sharedStrings.xml", sst_xml)
        z.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


class TestGSTImport(unittest.TestCase):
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

    def test_portal_json_nested_sections_flattened_with_provenance(self):
        payload = {
            "generationDate": "2026-12-05", "retPeriod": "122026",
            "data": {"docdata": [
                {"invoiceNo": "J-1", "invoiceDate": "2026-11-03", "supplierGstin": "27AAKCS1234A1ZS",
                 "supplierName": "MH Supplier", "taxableValue": 10000, "cgstAmt": 900, "sgstAmt": 900,
                 "igstAmt": 0, "totalInvoiceValue": 11800, "placeOfSupply": "29",
                 "imsStatus": "accepted", "itcCategory": "available",
                 "imsApplicable": "Y", "itcCategoryApplicable": "Y"},
            ]},
        }
        # Verde is QRMP: portal data belongs on the quarter-end (Dec/M3) job as GSTR-2BQ-era ingestion,
        # not the Nov (M2) job - R4 QRMP guard. Create the Dec job and ingest both there.
        code, data = self.ca.call("POST", "/api/jobs", {"client_id": "cl-verde", "period": "2026-12"})
        self.assertEqual(code, 201, data)
        dec_job = data["job_id"]
        # supplier MH(27) -> Verde(KA 29) destination POS 29 = inter-state IGST in books;
        # portal JSON carries CGST/SGST split -> per-head mismatch is the expected finding.
        books = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply\n"
                 "J-1,2026-11-03,27AAKCS1234A1ZS,MH Supplier,10000.00,0.00,0.00,1800.00,11800.00,18,29\n")
        code, data = self.ca.call("POST", f"/api/jobs/{dec_job}/upload",
                                  {"kind": "books", "filename": "books.csv", "content_text": books})
        self.assertEqual(code, 200, data)
        code, data = self.ca.call("POST", f"/api/jobs/{dec_job}/upload",
                                  {"kind": "gstr2b_json", "format": "json", "filename": "gstr2b.json",
                                   "content_text": json.dumps(payload)})
        self.assertEqual(code, 200, data)
        self.assertEqual(data["rows"], 1)
        _, d = self.ca.call("GET", f"/api/jobs/{dec_job}")
        doc = [x for x in d["documents"] if x["kind"] == "gstr2b"][0]
        self.assertIn("122026", doc["extracted"])  # period provenance retained

    def test_excel_upload_ingests_rows(self):
        headers = ["Invoice No", "Date", "Supplier GSTIN", "Supplier Name", "Taxable", "CGST", "SGST", "IGST", "Total", "GST Rate"]
        rows = [["X-1", "2026-11-04", "29AAKCB9012C3ZR", "KA Supplier", "10000", "900", "900", "0", "11800", "18"]]
        raw = make_xlsx(headers, rows)
        code, data = self.ca.call("POST", f"/api/jobs/{VERDE}/upload",
                                  {"kind": "excel_books", "format": "excel", "source": "books",
                                   "filename": "books.xlsx", "content_base64": base64.b64encode(raw).decode()})
        self.assertEqual(code, 200, data)
        self.assertEqual(data["rows"], 1)
        _, d = self.ca.call("GET", f"/api/jobs/{VERDE}")
        self.assertTrue(any(x["kind"] == "books" for x in d["documents"]))


if __name__ == "__main__":
    unittest.main()
