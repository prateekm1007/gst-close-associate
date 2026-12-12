"""R2 Rule 6: property/invariant tests + regeneration + rule-set versioning.
Invariants are stated independently of the engine (sums computed in-test from
the generated fixtures' own parameters, fixed seed for reproducibility)."""
import os, random, sys, unittest
from decimal import Decimal
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import gst_engine as e

MH = "27AAKCS1234A1ZS"


def row(inv, taxable, tax, **kw):
    # explicit category applicability (R3 unknown-semantics): fixtures state it, never assumed
    r = {"invoice_no": inv, "date": "2026-11-05", "supplier_gstin": MH, "supplier_name": "Prop Supplier",
         "taxable": str(taxable), "cgst": str(Decimal(tax) / 2), "sgst": str(Decimal(tax) / 2),
         "igst": "0", "cess": "0", "gst_rate": "18", "itc_category_applicable": "N", "place_of_supply": "27",
         "total": str(Decimal(taxable) + Decimal(tax))}
    r.update(kw)
    return r


class TestPropertyGST(unittest.TestCase):
    def test_determinism_and_idempotent_rerun(self):
        rng = random.Random(42)
        books, portal, accepted_tax = [], [], []
        for i in range(20):
            taxable = Decimal(rng.randrange(1000, 90000))
            tax = (taxable * Decimal("0.18")).quantize(Decimal("0.01"))
            b = row(f"P-{i}", taxable, tax)
            books.append(b)
            mode = i % 4
            if mode == 0:      # accepted IMS -> eligible
                portal.append(dict(b, ims_status="accepted")); accepted_tax.append(tax)
            elif mode == 1:    # pending IMS -> conditional, never eligible
                portal.append(dict(b, ims_status="pending"))
            elif mode == 2:    # absent from portal
                pass
            else:              # accepted -> eligible
                portal.append(dict(b, ims_status="accepted")); accepted_tax.append(tax)
        r1 = e.reconcile(books, portal, "27")
        r2 = e.reconcile(books, portal, "27")
        self.assertEqual(r1, r2)  # rerunning unchanged data: identical results
        # eligible == hand sum of accepted-IMS taxes generated above (not engine-derived)
        self.assertEqual(Decimal(r1[2]["itc_eligible_recommended"]),
                         sum(accepted_tax, Decimal("0")))
        # every blocking exception carries evidence
        for x in r1[1]:
            if x["blocks_filing"]:
                self.assertTrue(x["evidence"], x)
        # book ITC equals the fixture's own tax sum (independent in-test arithmetic)
        self.assertEqual(Decimal(r1[2]["book_reported_itc"]),
                         sum((Decimal(b["cgst"]) + Decimal(b["sgst"]) for b in books), Decimal("0")))

    def test_gstr2b_regeneration_scenario(self):
        b = row("REG-1", "10000", "1800")
        _, exc1, s1 = e.reconcile([b], [], "27")
        self.assertEqual(s1["itc_eligible_recommended"], "0.00")
        self.assertIn(("MISSING_IN_2B", "REG-1"), {(x["type"], x["invoice_no"]) for x in exc1})
        # supplier regenerates/files late: same invoice now in 2B (IMS no-action)
        _, exc2, s2 = e.reconcile([b], [dict(b, ims_status="no_action")], "27")
        self.assertEqual(s2["itc_eligible_recommended"], "1800.00")
        self.assertEqual(s2["matched"], 1)
        self.assertNotIn("MISSING_IN_2B", {x["type"] for x in exc2})

    def test_rule_set_version_and_gstin_status_semantics(self):
        _, _, s = e.reconcile([], [], "27")
        self.assertEqual(s["rule_set_version"], e.RULE_SET_VERSION)
        st = e.gstin_registration_status("27AAKCS1234A1ZS")
        self.assertTrue(st["format_valid"])
        self.assertEqual(st["registration_status"], "unknown_offline_check_only")
        bad = e.gstin_registration_status("27AAKCS1234A1ZX")
        self.assertFalse(bad["format_valid"])


if __name__ == "__main__":
    unittest.main()
