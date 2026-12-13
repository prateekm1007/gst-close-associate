"""R3 engine semantics: unknown IMS/category, duplicate portal ambiguity,
line-level aggregation, claimed-vs-book cross-period, evidence-field gates."""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import gst_engine as e

MH = "27AAKCS1234A1ZS"
def row(inv, taxable="10000", cgst="900", sgst="900", igst="0", total="11800", **kw):
    r = {"invoice_no": inv, "date": "2026-11-05", "supplier_gstin": MH, "supplier_name": "S", "taxable": taxable,
         "cgst": cgst, "sgst": sgst, "igst": igst, "cess": "0", "gst_rate": "18", "total": total,
         "place_of_supply": "27"}
    r.update(kw)
    return r

class TestEngineR3(unittest.TestCase):
    def test_missing_ims_and_category_are_unknown_not_eligible(self):
        b = row("U-1")
        p = row("U-1")  # no ims_status, no applicability, no category
        _, excs, s = e.reconcile([b], [p], "27")
        types = {x["type"] for x in excs}
        self.assertIn("ITC_CATEGORY_UNKNOWN", types)
        self.assertEqual(s["itc_eligible_recommended"], "0.00")
        self.assertEqual(s["potential_eligibility"]["category_unknown"], "1800.00")

    def test_duplicate_portal_never_silently_first(self):
        b = row("D-1")
        p1 = row("D-1", ims_applicable="N", itc_category_applicable="N")
        p2 = row("D-1", ims_applicable="N", itc_category_applicable="N")
        res, excs, s = e.reconcile([b], [p1, p2], "27")
        self.assertIn("DUPLICATE_PORTAL_RECORD", {x["type"] for x in excs})
        self.assertEqual([r["status"] for r in res if r["source"] == "books"], ["DUPLICATE_PORTAL_RECORD"])
        self.assertEqual(s["itc_eligible_recommended"], "0.00")
        # order independence
        res2, _, _ = e.reconcile([b], [p2, p1], "27")
        self.assertEqual([r["status"] for r in res2 if r["source"] == "books"], ["DUPLICATE_PORTAL_RECORD"])

    def test_line_rows_aggregate_to_invoice(self):
        books = [row("L-1", taxable="6000", cgst="540", sgst="540", total="7080", source_level="line"),
                 row("L-1", taxable="4000", cgst="360", sgst="360", total="4720", source_level="line")]
        portal = [row("L-1", ims_applicable="N", itc_category_applicable="N")]
        _, _, s = e.reconcile(books, portal, "27")
        self.assertEqual(s["matched"], 1)
        self.assertEqual(s["itc_eligible_recommended"], "1800.00")

    def test_prior_book_repeat_warns_but_claimed_blocks(self):
        b = row("X-1")
        p = row("X-1", ims_applicable="N", itc_category_applicable="N")
        key = e.match_key(b)
        _, excs1, s1 = e.reconcile([b], [p], "27", prior_book_keys={key})
        self.assertIn("CROSS_PERIOD_BOOK_REPEAT", {x["type"] for x in excs1})
        self.assertEqual(s1["itc_eligible_recommended"], "0.00")
        _, excs2, _ = e.reconcile([b], [p], "27", prior_claimed_keys={key})
        self.assertIn("DUPLICATE_CROSS_PERIOD", {x["type"] for x in excs2})

    def test_rcm_requires_payment_reference_and_import_requires_boe(self):
        b = row("RCM-X", rcm_flag="Y", rcm_tax_paid="Y")  # paid but no payment ref
        p = row("RCM-X", ims_applicable="N", itc_category_applicable="N")
        _, excs, s = e.reconcile([b], [p], "27")
        self.assertIn("RCM_ITC_CONDITIONAL", {x["type"] for x in excs})
        self.assertEqual(s["itc_eligible_recommended"], "0.00")
        imp = row("IMP-X", igst="1800", cgst="0", sgst="0", total="11800", import_flag="Y", supplier_gstin="")
        _, excs2, _ = e.reconcile([imp], [], "27")
        self.assertIn("IMPORT_EVIDENCE_MISSING", {x["type"] for x in excs2})

    def test_blocked_credit_excluded_even_when_matched(self):
        b = row("B-1", blocked_credit_flag="Y")  # user flag only -> UNCLASSIFIED (no legal determination implied)
        p = row("B-1", ims_applicable="N", itc_category_applicable="N")
        _, excs, s = e.reconcile([b], [p], "27")
        self.assertIn("BLOCKED_CREDIT_UNCLASSIFIED", {x["type"] for x in excs})
        self.assertEqual(s["itc_eligible_recommended"], "0.00")
        self.assertEqual(s["potential_eligibility"]["blocked_credits"], "1800.00")
        b2 = row("B-1", blocked_credit_flag="Y", blocked_category="17(5)(b) motor vehicles",
                 blocked_source="ca-classification", blocked_rule_version="GST-RULES-2026.1", blocked_reviewer="ca@firm.in")
        _, excs2, _ = e.reconcile([b2], [p], "27")
        self.assertIn("BLOCKED_CREDIT_175", {x["type"] for x in excs2})

    def test_pos_unknown_and_head_logic(self):
        # missing POS -> POS_UNKNOWN, never claim-ready
        b = row("POS-X"); del b["place_of_supply"]
        p = row("POS-X", ims_applicable="N", itc_category_applicable="N")
        _, excs, s = e.reconcile([b], [p], "27")
        self.assertIn("POS_UNKNOWN", {x["type"] for x in excs})
        self.assertEqual(s["itc_eligible_recommended"], "0.00")
        # inter-state: supplier MH(27), POS 29 -> IGST correct, CGST wrong
        ok = row("POS-Y", cgst="0", sgst="0", igst="1800", place_of_supply="29")
        _, excs2, s2 = e.reconcile([ok], [dict(ok, ims_applicable="N", itc_category_applicable="N")], "27")
        self.assertNotIn("TAX_HEAD_MISMATCH", {x["type"] for x in excs2})
        self.assertEqual(s2["itc_eligible_recommended"], "1800.00")
        bad = row("POS-Z", place_of_supply="29")  # CGST booked on inter-state
        _, excs3, _ = e.reconcile([bad], [dict(bad, ims_applicable="N", itc_category_applicable="N")], "27")
        self.assertIn("TAX_HEAD_MISMATCH", {x["type"] for x in excs3})

    def test_rcm_requires_clean_match(self):
        # paid + reference but amount mismatch with portal -> NOT eligible
        b = row("RCM-Y", rcm_flag="Y", rcm_tax_paid="Y", rcm_payment_ref="CH-1")
        p = row("RCM-Y", taxable="9000", cgst="810", sgst="810", total="10620", ims_applicable="N", itc_category_applicable="N")
        _, excs, s = e.reconcile([b], [p], "27")
        self.assertEqual(s["itc_eligible_recommended"], "0.00")
        self.assertIn("RCM_ITC_CONDITIONAL", {x["type"] for x in excs})
        # clean RCM WITH verified payment evidence document -> eligible (R6: flag+ref alone is not proof)
        b2 = row("RCM-Z", rcm_flag="Y", rcm_tax_paid="Y", rcm_payment_ref="CH-2")
        p2 = row("RCM-Z", ims_applicable="N", itc_category_applicable="N")
        _, _, s2 = e.reconcile([b2], [p2], "27", rcm_verified_keys={e.match_key(b2)})
        self.assertEqual(s2["itc_eligible_recommended"], "1800.00")
        # same clean RCM without verified evidence -> conditional, not eligible
        _, excs3, s3 = e.reconcile([b2], [p2], "27")
        self.assertEqual(s3["itc_eligible_recommended"], "0.00")
        self.assertIn("RCM_ITC_CONDITIONAL", {x["type"] for x in excs3})

    def test_verified_evidence_never_overrides_common_blockers(self):
        # import with verified evidence but ALSO a blocked-credit flag: evidence-verified layer
        # counts it, claim-ready must be 0 (common blocker wins)
        imp = row("IMP-V", igst="1800", cgst="0", sgst="0", import_flag="Y", supplier_gstin="",
                  boe_no="BOE-1", import_igst_ref="CH-1", blocked_credit_flag="Y",
                  blocked_category="17(5)(b)", blocked_source="ca", blocked_rule_version="GST-RULES-2026.1", blocked_reviewer="ca@x.in")
        key = e.match_key(imp)
        # R10: generic legacy set alone must NOT unlock import (purpose sets required)
        _, _, s0 = e.reconcile([imp], [], "27", verified_evidence_keys={key})
        self.assertEqual(s0["evidence_verified_amount"], "0.00")
        self.assertEqual(s0["claim_ready_amount"], "0.00")
        _, _, s = e.reconcile([imp], [], "27", import_boe_keys={key}, import_igst_keys={key})
        self.assertEqual(s["evidence_verified_amount"], "1800.00")
        self.assertEqual(s["claim_ready_amount"], "0.00")
        self.assertEqual(s["itc_at_risk"], "1800.00")
        # clean verified import -> claim-ready
        imp2 = row("IMP-V", igst="1800", cgst="0", sgst="0", import_flag="Y", supplier_gstin="",
                   boe_no="BOE-1", import_igst_ref="CH-1")
        _, _, s2 = e.reconcile([imp2], [], "27", import_boe_keys={key}, import_igst_keys={key})
        self.assertEqual(s2["claim_ready_amount"], "1800.00")
        self.assertEqual(s2["itc_at_risk"], "0.00")
        # duplicate normal invoice with verified evidence key passed: blocker still wins
        b = row("DUP-V")
        p = row("DUP-V", ims_applicable="N", itc_category_applicable="N")
        _, _, s3 = e.reconcile([b, dict(b)], [p], "27", verified_evidence_keys={e.match_key(b)})
        # first occurrence clean+matched = 1800 claim-ready; duplicate occurrence = 0
        self.assertEqual(s3["claim_ready_amount"], "1800.00")
        dup_rows = [r for r in e.reconcile([b, dict(b)], [p], "27")[0] if r["source"] == "books"]
        self.assertIn("DUPLICATE_INVOICE", dup_rows[1]["blockers"])
        self.assertEqual(dup_rows[1]["eligibility"]["claim_ready_amount"], "0.00")


if __name__ == "__main__":
    unittest.main()
