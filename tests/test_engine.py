import csv, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import gst_engine as e

ROOT = os.path.join(os.path.dirname(__file__), "..", "sample_data")
def load(name):
    with open(os.path.join(ROOT, name), newline="") as f:
        return list(csv.DictReader(f))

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
        with open(os.path.join(ROOT, "invoice_text.txt")) as f:
            fields, conf = e.extract_invoice_text(f.read())
        self.assertEqual(fields["invoice_no"], "SI-777")
        self.assertEqual(fields["supplier_gstin"], "27AAKCS1234A1ZS")
        self.assertGreater(conf["supplier_gstin"], 0.9)

class TestPreR1Regressions(unittest.TestCase):
    """Permanent regressions for the three defects found in pre-R1 development.
    Expected values below are hand-calculated constants, not engine outputs."""

    def test_regression_portal_itc_includes_matched_rows(self):
        # Bug 1 (pre-R1): portal ITC summed only missing-in-books rows (4500).
        # Hand sum of all 7 portal tax amounts: 18000+9000+14400+9900+3600+9000+4500 = 68400.
        _, _, s = e.reconcile(load("purchase_register.csv"), load("gstr2b.csv"), "27")
        self.assertEqual(s["itc_as_per_gstr2b"], "68400.00")
        self.assertEqual(s["portal_reported_itc"], "68400.00")

    def test_regression_tax_mismatch_not_amount_mismatch(self):
        # Bug 2 (pre-R1): TN-19 has same taxable, different tax -> TAX_MISMATCH.
        _, excs, _ = e.reconcile(load("purchase_register.csv"), load("gstr2b.csv"), "27")
        self.assertIn(("TAX_MISMATCH", "TN-19"), {(x["type"], x["invoice_no"]) for x in excs})

    def test_regression_extraction_not_word_supplier(self):
        # Bug 3 (pre-R1): invoice number extraction captured the word "Supplier".
        with open(os.path.join(ROOT, "invoice_text.txt")) as f:
            fields, _ = e.extract_invoice_text(f.read())
        self.assertEqual(fields["invoice_no"], "SI-777")

    def test_filing_schedules(self):
        # R3 corrected calendar (supersedes R2's universal-25th expectations):
        # monthly GSTR-1 11th / 3B 20th; QRMP GSTR-1 13th, state-wise 3B, IFF 13th, PMT-06 25th.
        self.assertEqual(e.filing_schedule("2026-11")["gstr1_due"], "2026-12-11")
        self.assertEqual(e.filing_schedule("2026-11")["gstr3b_due"], "2026-12-20")
        q = e.filing_schedule("2026-12", is_qrmp=True)  # no state -> Category Y default 24th, labelled
        self.assertEqual(q["gstr1_due"], "2027-01-13")
        self.assertEqual(q["gstr3b_due"], "2027-01-24")
        self.assertEqual(q["pmt06_due"], "2027-01-25")
        self.assertEqual(q["invoice_upload_due"], "2027-01-13")
        qx = e.filing_schedule("2026-12", is_qrmp=True, state_code="27")  # Maharashtra = Category X
        self.assertEqual(qx["gstr3b_due"], "2027-01-22")
        self.assertEqual(qx["state_category"], "X")
        q2 = e.filing_schedule("2027-02", is_qrmp=True, state_code="29")  # Karnataka = Category X, Jan-Mar quarter
        self.assertEqual(q2["quarter_end_period"], "2027-03")
        self.assertEqual(q2["gstr3b_due"], "2027-04-22")
        self.assertEqual(q2["gstr1_due"], "2027-04-13")


if __name__ == "__main__":
    unittest.main()
