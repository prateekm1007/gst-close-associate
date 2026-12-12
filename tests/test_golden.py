"""R1 Phase 6 golden dataset.

Every expected total below was calculated BY HAND from the fixture rows
(shown in comments) - never by calling the engine under test.
Supplier GSTINs are format-valid (checksum-verified during fixture design);
recipient GSTIN is built with the checksum helper purely as fixture input.
"""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import gst_engine as e

MH = "27AAKCS1234A1ZS"; DL = "07AAECM5678B2ZF"; GJ = "24AAQCS3456D1ZA"
RECIPIENT = "27AABCA7788B1Z" + e.gstin_checksum_digit("27AABCA7788B1Z")
OTHER_RECIPIENT = "07AAECM5678B2ZF"  # a different, format-valid GSTIN

def row(inv, gstin, name, taxable, cgst="0", sgst="0", igst="0", cess="0", total=None, **kw):
    # R3: explicit non-applicability by default; rows with an IMS status/category
    # carry it explicitly, so missing values are never silently assumed.
    r = {"invoice_no": inv, "date": "2026-11-05", "supplier_gstin": gstin, "supplier_name": name, "taxable": taxable,
         "cgst": cgst, "sgst": sgst, "igst": igst, "cess": cess, "gst_rate": "18", "place_of_supply": "27",
         "ims_applicable": "N", "itc_category_applicable": "N"}
    r["total"] = total if total is not None else str(float(taxable) + float(cgst) + float(sgst) + float(igst) + float(cess))
    r.update(kw)
    return r

BOOKS = [
    row("INV-A1", MH, "MH Supplier", "100000", cgst="9000", sgst="9000", cess="1000"),            # tax 19000 incl cess
    row("INV-A2", DL, "DL Supplier", "50000", igst="9000"),                                        # IMS pending in portal
    row("INV-A3", GJ, "GJ Supplier", "20000", igst="3600"),                                        # 2B unavailable
    row("CN-1", MH, "MH Supplier", "10000", cgst="900", sgst="900", doc_type="CN", original_invoice_no="INV-A1", original_invoice_date="2026-11-04"),
    row("DN-1", DL, "DL Supplier", "5000", igst="900", doc_type="DN", original_invoice_no="INV-A2", original_invoice_date="2026-11-06"),
    row("RCM-1", MH, "MH Supplier", "10000", cgst="900", sgst="900", rcm_flag="Y", rcm_tax_paid="N"),
    row("INV-IMP", "", "Foreign Supplier", "100000", igst="18000", import_flag="Y", boe_no="BOE-2026-001", import_igst_ref="IGST-CHALLAN-001"),
    row("ISD-1", MH, "MH Supplier", "10000", cgst="900", sgst="900", isd_flag="Y", isd_document_ref="ISD-DOC-001"),
    row("INV-A9", DL, "DL Supplier", "30000", igst="5400"),                                       # superseded original
    row("INV-A9", DL, "DL Supplier", "32000", igst="5760", is_amendment="Y", amends_invoice_no="INV-A9", original_invoice_date="2026-11-10"),
    row("POS-1", MH, "MH Supplier", "10000", cgst="900", sgst="900", place_of_supply="29"),        # POS inter-state, booked intra
    row("REC-1", MH, "MH Supplier", "10000", cgst="900", sgst="900", recipient_gstin=OTHER_RECIPIENT),
    row("PX-1", MH, "MH Supplier", "10000", cgst="900", sgst="900"),                               # cross-period duplicate
    row("INV-R1", MH, "MH Supplier", "33333", cgst="2999.97", sgst="2999.97"),                     # rounding within tolerance
    row("INV-R2", MH, "MH Supplier", "33333", cgst="3050", sgst="2950"),                           # per-head asymmetry
    row("INV-REV", MH, "MH Supplier", "10000", cgst="900", sgst="900"),                            # 2B reversal category
    row("INV-IMSR", DL, "DL Supplier", "10000", igst="1800"),                                      # IMS rejected
]
PORTAL = [
    row("INV-A1", MH, "MH Supplier", "100000", cgst="9000", sgst="9000", cess="1000", ims_status="accepted", itc_category="available"),
    row("INV-A2", DL, "DL Supplier", "50000", igst="9000", ims_status="pending"),
    row("INV-A3", GJ, "GJ Supplier", "20000", igst="3600", itc_category="unavailable"),
    row("CN-1", MH, "MH Supplier", "10000", cgst="900", sgst="900", doc_type="CN", ims_status="accepted"),
    row("DN-1", DL, "DL Supplier", "5000", igst="900", doc_type="DN", ims_status="no_action"),
    row("RCM-1", MH, "MH Supplier", "10000", cgst="900", sgst="900"),
    row("INV-A9", DL, "DL Supplier", "32000", igst="5760", ims_status="accepted"),                 # amended values only
    row("POS-1", MH, "MH Supplier", "10000", igst="1800", place_of_supply="29"),
    row("REC-1", MH, "MH Supplier", "10000", cgst="900", sgst="900"),
    row("INV-R1", MH, "MH Supplier", "33333", cgst="3000", sgst="3000"),
    row("INV-R2", MH, "MH Supplier", "33333", cgst="3000", sgst="3000"),
    row("INV-REV", MH, "MH Supplier", "10000", cgst="900", sgst="900", itc_category="reversal"),
    row("INV-IMSR", DL, "DL Supplier", "10000", igst="1800", ims_status="rejected"),
]

# HAND TOTALS (see fixture comments):
# books (excl. superseded INV-A9 original 5400): 19000+9000+3600-1800+900+1800+18000+1800+5760
#   +1800+1800+1800+5999.94+6000+1800+1800 = 79059.94
# portal: 19000+9000+3600-1800+900+1800+5760+1800+1800+6000+6000+1800+1800 = 57460.00
# eligible: INV-A1 19000 + CN -1800 + DN 900 + amended 5760 + INV-R1 5999.94 = 29859.94
EXPECTED_BOOKS = "79059.94"; EXPECTED_PORTAL = "57460.00"; EXPECTED_ELIGIBLE = "29859.94"


class TestGolden(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        prior = {e.match_key(r) for r in BOOKS if r["invoice_no"] == "PX-1"}
        cls.results, cls.excs, cls.s = e.reconcile(BOOKS, PORTAL, "27", RECIPIENT, prior_period_keys=prior)

    def test_five_layer_separation(self):
        s = self.s
        self.assertEqual(s["book_reported_itc"], EXPECTED_BOOKS)
        self.assertEqual(s["portal_reported_itc"], EXPECTED_PORTAL)
        self.assertEqual(s["itc_eligible_recommended"], EXPECTED_ELIGIBLE)   # layer 4
        # R5 unified-gate layers, hand-derived: potential = matched gross (57459.94 normal) + import 18000 + ISD 1800
        self.assertEqual(s["potential_amount"], "77259.94")
        self.assertEqual(s["evidence_verified_amount"], "29859.94")  # import/ISD unverified in this fixture
        self.assertEqual(s["claim_ready_amount"], "29859.94")
        self.assertEqual(s["reported_amount"], EXPECTED_BOOKS)
        self.assertIsNone(s["ca_approved_itc"])                              # layer 5: engine never approves
        # R4: unsupported import/ISD amounts stay IN at-risk (only evidence-verified amounts leave it)
        self.assertEqual(s["itc_at_risk"], "49200.00")                       # 79059.94-29859.94-0(verified)-0

    def test_buckets(self):
        b = self.s["potential_eligibility"]
        self.assertEqual(b["ims_pending"], "9000.00")
        self.assertEqual(b["itc_unavailable"], "3600.00")
        self.assertEqual(b["rcm_conditional"], "1800.00")
        self.assertEqual(b["reversals"], "1800.00")
        self.assertEqual(b["ims_rejected"], "1800.00")
        self.assertEqual(b["import_itc"], "18000.00")
        self.assertEqual(b["isd_itc"], "1800.00")
        self.assertEqual(b["duplicate"], "1800.00")

    def test_statuses(self):
        by_inv = {}
        for r in self.results:
            if r["source"] == "books":
                by_inv.setdefault(r["invoice_no"], []).append(r["status"])
        self.assertEqual(by_inv["INV-A1"], ["MATCHED"])
        self.assertIn("AMENDED_SUPERSEDED", by_inv["INV-A9"])
        self.assertIn("MATCHED", by_inv["INV-A9"])
        self.assertEqual(by_inv["CN-1"], ["MATCHED_CN"])
        self.assertEqual(by_inv["DN-1"], ["MATCHED_DN"])
        self.assertEqual(by_inv["INV-A2"], ["IMS_PENDING"])
        self.assertEqual(by_inv["INV-A3"], ["ITC_UNAVAILABLE"])
        self.assertEqual(by_inv["PX-1"], ["DUPLICATE_CROSS_PERIOD"])
        # R4: references alone are unverified - statuses reflect that until evidence docs are verified
        self.assertEqual(by_inv["INV-IMP"], ["IMPORT_UNVERIFIED"])
        self.assertEqual(by_inv["ISD-1"], ["ISD_UNVERIFIED"])
        self.assertEqual(self.s["matched"], 3)  # INV-A1, amended INV-A9, INV-R1

    def test_exception_taxonomy(self):
        types = {(x["type"], x["invoice_no"]) for x in self.excs}
        for expected in [("IMS_PENDING", "INV-A2"), ("ITC_UNAVAILABLE", "INV-A3"),
                         ("RCM_ITC_CONDITIONAL", "RCM-1"), ("DUPLICATE_CROSS_PERIOD", "PX-1"),
                         ("TAX_HEAD_MISMATCH", "POS-1"), ("TAX_HEAD_MISMATCH", "INV-R2"),
                         ("PER_HEAD_MISMATCH", "INV-R2"),
                         ("RECIPIENT_MISMATCH", "REC-1"), ("ITC_REVERSAL", "INV-REV"),
                         ("IMS_REJECTED", "INV-IMSR")]:
            self.assertIn(expected, types, expected)

    def test_uncertain_never_eligible(self):
        # IMS-pending / unavailable / RCM-unpaid amounts must not be in eligible total.
        if self.s["itc_eligible_recommended"] == EXPECTED_ELIGIBLE:
            pass  # exact hand total already excludes them
        else:
            self.fail(f"eligible {self.s['itc_eligible_recommended']} != hand-calculated {EXPECTED_ELIGIBLE}")


if __name__ == "__main__":
    unittest.main()
