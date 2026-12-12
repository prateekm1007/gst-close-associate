import csv, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import gst_engine as e

ROOT = os.path.join(os.path.dirname(__file__), "..", "sample_data")
def load(name):
    return list(csv.DictReader(open(os.path.join(ROOT, name))))

class TestGSTIN(unittest.TestCase):
    def test_valid(self):
        self.assertTrue(e.validate_gstin("27AAKCS1234A1ZS")[0])
    def test_bad_checksum(self):
        ok, why = e.validate_gstin("27AAKCS1234A1ZX")
        self.assertFalse(ok); self.assertIn("checksum", why)

class TestReconcile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results, cls.excs, cls.summary = e.reconcile(
            load("purchase_register.csv"), load("gstr2b.csv"), "27")

    def test_summary(self):
        s = self.summary
        self.assertEqual(s["books_count"], 9)
        self.assertEqual(s["matched"], 3)
        self.assertEqual(s["itc_as_per_books"], "91800.00")
        self.assertEqual(s["itc_as_per_gstr2b"], "68400.00")
        self.assertEqual(s["itc_eligible_recommended"], "41400.00")  # matched only
        self.assertEqual(s["itc_at_risk"], "50400.00")

    def test_exception_taxonomy(self):
        types = {(x["type"], x["invoice_no"]) for x in self.excs}
        for expected in [("AMOUNT_MISMATCH", "GJ-55"), ("TAX_MISMATCH", "TN-19"),
                         ("MISSING_IN_2B", "MH-900"), ("DUPLICATE_INVOICE", "SI-001"),
                         ("INVALID_GSTIN", "XX-500"), ("TAX_HEAD_MISMATCH", "DL-103"),
                         ("MISSING_IN_BOOKS", "TN-88")]:
            self.assertIn(expected, types)

    def test_extraction(self):
        fields, conf = e.extract_invoice_text(open(os.path.join(ROOT, "invoice_text.txt")).read())
        self.assertEqual(fields["invoice_no"], "SI-777")
        self.assertEqual(fields["supplier_gstin"], "27AAKCS1234A1ZS")
        self.assertGreater(conf["supplier_gstin"], 0.9)

if __name__ == "__main__":
    unittest.main()
