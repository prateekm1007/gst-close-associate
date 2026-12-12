"""R9 WS4/WS5: schema-drift policy across formats, JSON wrapper/depth handling,
staged-promotion crash recovery, backup failure cleanup."""
import base64, io, json, os, sys, tempfile, threading, unittest, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
import gst_import
from test_api import Client, CA

NORTH = "job-cl-northwind-2026-11"


class TestSchemaDrift(unittest.TestCase):
    def test_unknown_material_fields_all_formats_quarantine(self):
        # CSV: unknown ITC field
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.CsvAdapter().parse("Invoice No,ITC Reversal Amount,Taxable Value\nJ-1,500,1000\n")
        # JSON: unknown liability field on a row
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.JsonPortalAdapter().parse(json.dumps(
                {"invoices": [{"invoiceNo": "J-2", "taxableValue": 100, "reverseChargeLiability": 50}]}))
        # JSON: wrapper-level material field
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.JsonPortalAdapter().parse(json.dumps(
                {"totalTaxLiability": 999, "invoices": [{"invoiceNo": "J-3", "taxableValue": 100}]}))
        # harmless unknown metadata is preserved, not quarantined
        rows, meta = gst_import.CsvAdapter().parse("Invoice No,Taxable Value,ErpInternalNote\nJ-4,100,hello\n")
        self.assertEqual(rows[0]["invoice_no"], "J-4")
        self.assertIn("ErpInternalNote", meta["unknown_fields"])

    def test_json_wrapper_only_and_mixed_sections(self):
        payload = [{"data": [{"invoiceNo": "W-1", "taxableValue": 5}]},
                   {"invoiceNo": "W-2", "taxableValue": 6}]
        rows, _ = gst_import.JsonPortalAdapter().parse(json.dumps(payload))
        self.assertEqual({r["invoice_no"] for r in rows}, {"W-1", "W-2"})

    def test_json_depth_budget_quarantines(self):
        node = {"invoiceNo": "D-1", "taxableValue": 1}
        for _ in range(7):
            node = {"level": node}
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.JsonPortalAdapter().parse(json.dumps({"deep": node}))


class TestStagedRecovery(unittest.TestCase):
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

    def test_crash_after_commit_promoted_by_recovery_sweep(self):
        # Simulate crash after DB commit but before promotion: insert rows with a staged
        # list that is never promoted, commit, then run recovery.
        books = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply\n"
                 "CR-1,2026-11-01,24AAQCS3456D1ZA,GJ Supplier,10000.00,900.00,900.00,0.00,11800.00,18,24\n")
        staged = []
        c = server.conn()
        n = server._ingest_csv(c, "firm-sharma", NORTH, "books", books, "crash.csv", "tester", _staged=staged)
        self.assertEqual(n, 1)
        c.commit()  # DB committed; promotion deliberately NOT run (simulated crash)
        self.assertEqual(len(staged), 1)
        staging_path, final_path = staged[0]
        self.assertTrue(os.path.exists(staging_path))
        self.assertFalse(os.path.exists(final_path))
        out = server.sweep_orphan_imports(c)
        c.commit(); c.close()
        self.assertEqual(out["promoted"], 1)
        self.assertTrue(os.path.exists(final_path))
        # idempotent: second sweep promotes nothing and deletes nothing referenced
        c = server.conn()
        out2 = server.sweep_orphan_imports(c)
        c.commit(); c.close()
        self.assertEqual(out2["promoted"], 0)
        # hash-mismatched staged file for a committed doc -> marked unavailable, not retained
        staged2 = []
        c = server.conn()
        server._ingest_csv(c, "firm-sharma", NORTH, "books", books, "crash2.csv", "tester", _staged=staged2)
        c.commit()
        src, dst = staged2[0]
        with open(src, "wb") as f:
            f.write(b"corrupted-after-commit")
        out3 = server.sweep_orphan_imports(c)
        c.commit()
        doc = c.execute("SELECT extracted FROM documents WHERE storage_path=?", (os.path.relpath(dst, server.DATA_DIR),)).fetchone()
        c.close()
        self.assertEqual(out3["marked_unavailable"], 1)
        self.assertIn("original_unavailable", doc["extracted"])

    def test_xlsx_sparse_via_api(self):
        shared = ["Invoice No", "Supplier GSTIN", "Taxable Value", "CGST Amount", "SGST Amount", "IGST Amount",
                  "Place of Supply", "SX-1", "24AAQCS3456D1ZA", "10000", "900", "900", "0", "24"]
        def si(vals):
            return "".join(f"<si><t>{x}</t></si>" for x in vals)
        sheet = ('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                 '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c>'
                 '<c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c><c r="F1" t="s"><v>5</v></c><c r="G1" t="s"><v>6</v></c></row>'
                 '<row r="2"><c r="A2" t="s"><v>7</v></c><c r="B2" t="s"><v>8</v></c><c r="C2" t="s"><v>9</v></c>'
                 '<c r="D2" t="s"><v>10</v></c><c r="E2" t="s"><v>11</v></c><c r="F2" t="s"><v>12</v></c><c r="G2" t="s"><v>13</v></c></row>'
                 '</sheetData></worksheet>')
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("xl/sharedStrings.xml", f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">{si(shared)}</sst>')
            z.writestr("xl/worksheets/sheet1.xml", sheet)
        code, data = self.ca.call("POST", f"/api/jobs/{NORTH}/upload",
                                  {"kind": "excel_books", "format": "excel", "source": "books",
                                   "filename": "sx.xlsx", "content_base64": base64.b64encode(buf.getvalue()).decode()})
        self.assertEqual(code, 200, data)
        _, d = self.ca.call("GET", f"/api/jobs/{NORTH}")
        row = next(r for r in d["results"] if r["invoice_no"] == "SX-1")
        self.assertEqual(row["supplier_gstin"], "24AAQCS3456D1ZA")
        self.assertEqual(row["taxable"], "10000.00")


if __name__ == "__main__":
    unittest.main()
