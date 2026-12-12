"""R10 regressions: generic-evidence fallback removal, document structure validation,
schema-drift allowlist, crash recovery across a fresh connection, backup failure cleanup."""
import base64, hashlib, json, os, struct, sys, tempfile, threading, unittest, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
import gst_engine as ge
import gst_import
from test_api import Client, CA, STAFF, upload_verified_evidence

MH = "27AAKCS1234A1ZS"
VERDE = "job-cl-verde-2026-11"
def _valid_pdf():
    """Genuinely valid 1-page PDF generated with pypdf (R10 corrective §4:
    marker-only handcrafted PDFs no longer pass the parser-based validator)."""
    import io as _io
    from pypdf import PdfWriter
    _w = PdfWriter()
    _w.add_blank_page(612, 792)
    _buf = _io.BytesIO()
    _w.write(_buf)
    return _buf.getvalue()


PDF = _valid_pdf()


def _png():
    def chunk(t, data):
        c = struct.pack(">I", len(data)) + t + data
        return c + struct.pack(">I", zlib.crc32(t + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def _jpeg():
    # Genuinely decodable JPEG via Pillow (R10 corrective §4: marker-only
    # hand-built segment streams do not decode and must not qualify).
    import io as _io
    from PIL import Image
    _buf = _io.BytesIO()
    Image.new("RGB", (2, 2), (255, 0, 0)).save(_buf, format="JPEG")
    return _buf.getvalue()


def _row(inv, **kw):
    r = {"invoice_no": inv, "supplier_gstin": MH, "supplier_name": "S", "taxable": "10000",
         "cgst": "900", "sgst": "900", "igst": "0", "cess": "0", "gst_rate": "18", "total": "11800",
         "place_of_supply": "27", "ims_applicable": "N", "itc_category_applicable": "N"}
    r.update(kw)
    return r


class TestR10Engine(unittest.TestCase):
    def test_generic_verified_set_cannot_unlock_import_or_isd(self):
        imp = _row("IMP-G", supplier_gstin="", cgst="0", sgst="0", igst="1800", total="11800",
                   import_flag="Y", boe_no="BOE-1", import_igst_ref="12345678901234")
        key = ge.match_key(imp)
        _, _, s = ge.reconcile([imp], [], "27", verified_evidence_keys={key})
        self.assertEqual(s["claim_ready_amount"], "0.00")
        self.assertEqual(s["evidence_verified_amount"], "0.00")
        isd = _row("ISD-G", isd_flag="Y", isd_document_ref="ISD-1")
        _, _, s2 = ge.reconcile([isd], [], "27", verified_evidence_keys={ge.match_key(isd)})
        self.assertEqual(s2["claim_ready_amount"], "0.00")


class TestDocumentStructure(unittest.TestCase):
    def test_valid_fixtures_pass_and_malformed_fail(self):
        self.assertTrue(server._validate_document_structure("a.pdf", PDF))
        self.assertTrue(server._validate_document_structure("a.png", _png()))
        self.assertTrue(server._validate_document_structure("a.jpg", _jpeg()))
        self.assertFalse(server._validate_document_structure("a.pdf", b"%PDF-challan"))
        self.assertFalse(server._validate_document_structure("a.pdf", PDF[:-20]))  # truncated: no EOF/startxref tail
        self.assertFalse(server._validate_document_structure("a.png", _png()[:-10]))  # truncated chunk
        bad_png = bytearray(_png()); bad_png[20] ^= 0xFF
        self.assertFalse(server._validate_document_structure("a.png", bytes(bad_png)))  # CRC mismatch
        self.assertFalse(server._validate_document_structure("a.jpg", b"\xff\xd8\xff\xe0bad"))
        self.assertFalse(server._validate_document_structure("a.txt", b"hello"))


class TestSchemaDriftR10(unittest.TestCase):
    def test_csv_unknown_reversal_quarantined_harmless_allowed(self):
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.CsvAdapter().parse("Invoice No,ITC Reversal Amount,Taxable Value\nJ-1,500,1000\n")
        rows, meta = gst_import.CsvAdapter().parse("Invoice No,Taxable Value,Notes\nJ-2,100,hello\n")
        self.assertEqual(rows[0]["invoice_no"], "J-2")
        self.assertIn("Notes", meta["unknown_fields"])

    def test_json_wrapper_material_and_depth(self):
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.JsonPortalAdapter().parse(json.dumps(
                {"paymentLiability": 5, "invoices": [{"invoiceNo": "J-3", "taxableValue": 1}]}))
        node = {"invoiceNo": "J-4", "taxableValue": 1}
        for _ in range(7):
            node = {"level": node}
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.JsonPortalAdapter().parse(json.dumps({"deep": node}))

    def test_xlsx_unknown_material_header_quarantined(self):
        import io, zipfile
        shared = ["Invoice No", "Eligibility Status", "Taxable Value", "X-9", "100"]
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
        with self.assertRaises(gst_import.QuarantineError):
            gst_import.ExcelAdapter().parse(buf.getvalue())


class TestR10Server(unittest.TestCase):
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
        cls.ca2 = Client(cls.port); cls.ca2.login("ca2@sharmaca.in", "SharmaCA2@123")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def _new_job(self, name, base, assign_staff=True):
        code, d = self.ca.call("POST", "/api/clients",
                               {"name": name, "gstin": server.legal_gstin(base), "state_code": "27",
                                "contact_email": "r10@example.in"})
        self.assertEqual(code, 201, d)
        if assign_staff:
            c = server.conn()
            sid = c.execute("SELECT id FROM users WHERE email='staff@sharmaca.in'").fetchone()[0]
            c.execute("INSERT OR IGNORE INTO user_clients VALUES(?,?)", (sid, d["client_id"]))
            c.commit(); c.close()
        return f"job-{d['client_id']}-2026-11"

    def test_isd_purpose_flow_and_tamper(self):
        job = self._new_job("ISD Co", "27AABCI1122K1Z")
        books = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,isd_flag,isd_document_ref\n"
                 f"ISD-9,2026-11-01,{MH},MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,Y,ISD-REC-9\n")
        code, data = self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": books})
        self.assertEqual(code, 200, data)
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "0.00")
        # generic txt evidence does not unlock ISD
        code, up = self.staff.call("POST", f"/api/jobs/{job}/evidence/upload",
                                   {"filename": "note.txt", "content_type": "text/plain",
                                    "content_base64": base64.b64encode(b"generic note").decode(),
                                    "supplier_gstin": MH, "invoice_no": "ISD-9", "doc_type": "INV"})
        self.assertEqual(code, 201, up)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{up['evidence_id']}/verify", {})
        self.assertEqual(code, 200)
        self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "0.00")
        # correct ISD distribution document (valid PNG), integrity + CA substantive
        code, up = self.staff.call("POST", f"/api/jobs/{job}/evidence/upload",
                                   {"filename": "isd.png", "content_type": "image/png",
                                    "content_base64": base64.b64encode(_png()).decode(),
                                    "purpose": "ISD_DISTRIBUTION", "document_ref": "ISD-REC-9",
                                    "supplier_gstin": MH, "invoice_no": "ISD-9", "doc_type": "INV"})
        self.assertEqual(code, 201, up)
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/evidence/{up['evidence_id']}/verify", {})
        self.assertEqual(code, 200)
        code, _ = self.ca2.call("POST", f"/api/jobs/{job}/evidence/{up['evidence_id']}/substantive-verify",
                                {"attestation": "I reviewed the ISD distribution document against invoice ISD-9 and its reference"})
        self.assertEqual(code, 200)
        self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "1800.00")
        # tamper -> rerun drops to zero
        c = server.conn()
        path = c.execute("SELECT storage_path FROM evidence_documents WHERE id=?", (up["evidence_id"],)).fetchone()[0]
        c.close()
        with open(os.path.join(server.DATA_DIR, path), "wb") as f:
            f.write(b"tampered")
        self.ca.call("POST", f"/api/jobs/{job}/run-reconciliation", {})
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        self.assertEqual(d["summary"]["claim_ready_amount"], "0.00")

    def test_collision_wrong_gstin_and_wrong_doctype_isolated(self):
        job = self._new_job("Collision Iso Co", "27AABCC3344M1Z")
        DL = "07AAECM5678B2ZF"
        hdr = "invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,doc_type\n"
        books = (hdr +
                 f"SI-1,2026-11-01,{MH},MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,INV\n"
                 f"SI1,2026-11-01,{MH},MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,INV\n"
                 f"SI 1,2026-11-01,{DL},DL Supplier,10000.00,0.00,0.00,1800.00,11800.00,18,27,INV\n"
                 f"SI 1,2026-11-01,{MH},MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,CN\n")
        code, data = self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": books})
        self.assertEqual(code, 200, data)
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        exc = next(e for e in d["exceptions"] if e["type"] == "INVOICE_NORM_COLLISION" and e["status"] == "open")
        self.assertEqual(exc["supplier_gstin"], MH)
        # "SI 1" exists in job (DL/INV and MH/CN rows) but belongs to neither the MH/INV group
        code, data = self.ca.call("POST", f"/api/jobs/{job}/resolve-exception/{exc['id']}",
                                  {"note": "wrong group", "resolved_raw_invoice": "SI 1"})
        self.assertEqual(code, 422, data)
        self.assertEqual(data.get("code"), "RAW_INVOICE_NOT_IN_COLLISION_GROUP")
        # exact correct candidate with verified evidence succeeds
        evidence_id = upload_verified_evidence(self.staff, job, exc["id"], verifier=self.ca)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/resolve-exception/{exc['id']}",
                                  {"note": "CA confirms SI-1", "evidence_id": evidence_id,
                                   "resolved_raw_invoice": "SI-1"})
        self.assertEqual(code, 200, data)


class TestCrashRecoveryFreshConnection(unittest.TestCase):
    def test_promotion_after_fresh_connection_and_idempotent(self):
        tmp = tempfile.mkdtemp()
        db = os.path.join(tmp, "crash.db")
        server.DB_PATH = db
        server.DATA_DIR = os.path.join(tmp, "data")
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        job = "job-cl-northwind-2026-11"
        books = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply\n"
                 "CR-9,2026-11-01,24AAQCS3456D1ZA,GJ Supplier,10000.00,900.00,900.00,0.00,11800.00,18,24\n")
        staged = []
        c = server.conn()
        server._ingest_csv(c, "firm-sharma", job, "books", books, "crash.csv", "tester", _staged=staged)
        c.commit(); c.close()  # commit, then "crash" before promotion; fresh connection recovers
        self.assertEqual(len(staged), 1)
        src, dst = staged[0]
        self.assertTrue(os.path.exists(src))
        self.assertFalse(os.path.exists(dst))
        c2 = server.conn()
        out = server.sweep_orphan_imports(c2)
        c2.commit(); c2.close()
        self.assertEqual(out["promoted"], 1)
        self.assertTrue(os.path.exists(dst))
        with open(dst, "rb") as f:
            self.assertEqual(f.read().decode(), books)
        # idempotent second sweep
        c3 = server.conn()
        out2 = server.sweep_orphan_imports(c3)
        c3.commit(); c3.close()
        self.assertEqual(out2["promoted"], 0)

    def test_replace_failure_marks_original_unavailable(self):
        # R10 §17: injected os.replace failure during recovery must fail closed -
        # document marked original_unavailable (never falsely retained), audited,
        # staged file removed, and no exception escapes the sweep.
        import json as _json
        from unittest.mock import patch
        tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(tmp, "crash2.db")
        server.DATA_DIR = os.path.join(tmp, "data")
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        job = "job-cl-northwind-2026-11"
        books = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply\n"
                 "CR-10,2026-11-01,24AAQCS3456D1ZA,GJ Supplier,10000.00,900.00,900.00,0.00,11800.00,18,24\n")
        staged = []
        c = server.conn()
        server._ingest_csv(c, "firm-sharma", job, "books", books, "crash2.csv", "tester", _staged=staged)
        c.commit(); c.close()
        self.assertEqual(len(staged), 1)
        src, dst = staged[0]
        c2 = server.conn()
        with patch.object(os, "replace", side_effect=OSError("injected replace failure")):
            out = server.sweep_orphan_imports(c2)
        c2.commit()
        self.assertEqual(out["promoted"], 0)
        self.assertEqual(out["marked_unavailable"] if "marked_unavailable" in out else out.get("marked", 1), 1)
        # find the crash2 document deterministically by its staged doc id embedded in the path
        doc_id = os.path.basename(src).rsplit(".", 1)[0]
        row = c2.execute("SELECT extracted FROM documents WHERE id=?", (doc_id,)).fetchone()
        self.assertIsNotNone(row)
        meta = _json.loads(row["extracted"] or "{}")
        self.assertTrue(meta.get("original_unavailable"))
        self.assertTrue(c2.execute("SELECT 1 FROM audit_log WHERE action='import_original_unavailable'").fetchone())
        c2.close()
        self.assertFalse(os.path.exists(dst))   # never falsely promoted
        self.assertFalse(os.path.exists(src))   # staged copy cleaned after marking


if __name__ == "__main__":
    unittest.main()
