"""Gate 6 (Round 8): Rule 37 180-day proportionate reversal + re-availment,
Section 16(2)(b) receipt gate (incl. partial/lot receipt), QRMP Rule 61
category re-verification. Hand-calculated expectations (never derived from
the code under test); authorities cited per case.

Base invoice (hand calc): taxable 100000.00, CGST 9000 + SGST 9000 = ITC
18000.00, total 118000.00, invoice date 2026-01-10 -> 180-day deadline
2026-07-09 (Jan10 +180d). Authority: CGST Rule 37(1) as substituted w.e.f.
01.10.2022 (NN 19/2022-CT) with proportionate reversal restored by
NN 26/2022-CT dt 26.12.2022; s.16(2) provisos 2-3; Rule 37(2)/(4) re-avail.
Receipt: s.16(2)(b) + Explanation + lots proviso; Circular 241/35/2024-GST.
"""
import os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import gst_engine
import server
from test_api import Client, CA

MH = "27AAKCS1234A1ZS"
CLIENT_GSTIN = server.legal_gstin("27AABCZ1212J1Z")  # checksum-valid recipient GSTIN


def _inv(no, date="2026-01-10", total="118000.00", taxable="100000.00", **extra):
    row = {"invoice_no": no, "date": date, "supplier_gstin": MH, "supplier_name": "MH Supplier",
           "taxable": taxable, "cgst": "9000.00", "sgst": "9000.00", "igst": "0.00", "cess": "0.00",
           "total": total, "gst_rate": "18", "place_of_supply": "27",
           "ims_status": "accepted", "itc_category": "available",
           "ims_applicable": "Y", "itc_category_applicable": "Y", "doc_type": "INV"}
    row.update(extra)
    return row


def _portal(no, date="2026-01-10", total="118000.00", taxable="100000.00"):
    return _inv(no, date=date, total=total, taxable=taxable)


def _run(books, eval_date="2026-08-15", **kw):
    _seen_inv = []
    for b in books:
        if str(b.get("doc_type", "INV")).upper() == "INV" and b["invoice_no"] not in _seen_inv:
            _seen_inv.append(b["invoice_no"])
    portal = [_portal(no, date=next(b.get("date", "2026-01-10") for b in books if b["invoice_no"] == no),
                      total=next(b.get("total", "118000.00") for b in books if b["invoice_no"] == no),
                      taxable=next(b.get("taxable", "100000.00") for b in books if b["invoice_no"] == no))
              for no in _seen_inv]
    return gst_engine.reconcile(books, portal,
                                buyer_state="27", recipient_gstin=CLIENT_GSTIN,
                                claim_period="2026-01", return_filing_date=eval_date, **kw)


def _by_no(results):
    return {r["invoice_no"]: r for r in results if r["source"] == "books"}


class TestGate6Rule37(unittest.TestCase):
    def test_a_full_unpaid_after_180_reverses_all(self):
        res, excs, summ = _run([_inv("R37-1", paid_amount="0", paid_date="")])
        r = _by_no(res)["R37-1"]
        self.assertEqual(r["eligibility"]["claim_ready_amount"], "0.00")
        self.assertEqual(r["eligibility"]["evidence_verified_amount"], "18000.00")  # verified layer stays gross
        self.assertIn("RULE37_REVERSAL", r["blockers"])
        self.assertEqual(summ["rule37_reversal_amount"], "18000.00")
        self.assertTrue(summ["rule37_tracked"])
        self.assertTrue(any(e["type"] == "RULE37_REVERSAL" and e["blocks_filing"] for e in excs))

    def test_b_partial_payment_within_180_reverses_proportion(self):
        # paid 47200 (40% of 118000) on 2026-03-01 (within window) -> ready 40% of 18000 = 7200
        res, excs, summ = _run([_inv("R37-2", paid_amount="47200.00", paid_date="2026-03-01")])
        r = _by_no(res)["R37-2"]
        self.assertEqual(r["eligibility"]["claim_ready_amount"], "7200.00")
        self.assertEqual(summ["rule37_reversal_amount"], "10800.00")  # 60% of 18000

    def test_c_boundary_paid_on_day180_and_eval_on_day180(self):
        # paid in full exactly on deadline 2026-07-09 -> no reversal
        res, _, _ = _run([_inv("R37-3", paid_amount="118000.00", paid_date="2026-07-09")], eval_date="2026-08-15")
        r = _by_no(res)["R37-3"]
        self.assertEqual(r["eligibility"]["claim_ready_amount"], "18000.00")
        self.assertEqual(r["eligibility"]["rule37"]["status"], "paid_in_full")
        # evaluation exactly on deadline with nothing paid -> still within window
        res, _, _ = _run([_inv("R37-3", paid_amount="0", paid_date="")], eval_date="2026-07-09")
        r = _by_no(res)["R37-3"]
        self.assertEqual(r["eligibility"]["claim_ready_amount"], "18000.00")
        self.assertEqual(r["eligibility"]["rule37"]["status"], "within_180_days")
        # one day later -> reversal due in full
        res, _, _ = _run([_inv("R37-3", paid_amount="0", paid_date="")], eval_date="2026-07-10")
        r = _by_no(res)["R37-3"]
        self.assertEqual(r["eligibility"]["claim_ready_amount"], "0.00")
        self.assertEqual(r["eligibility"]["rule37"]["status"], "reversal_due")

    def test_d_reavail_on_subsequent_full_payment(self):
        res, excs, summ = _run([_inv("R37-4", paid_amount="118000.00", paid_date="2026-08-01")], eval_date="2026-08-15")
        r = _by_no(res)["R37-4"]
        self.assertEqual(r["eligibility"]["claim_ready_amount"], "18000.00")  # Rule 37(2) re-avail
        self.assertEqual(r["eligibility"]["rule37"]["status"], "reavail")
        self.assertNotIn("RULE37_REVERSAL", r["blockers"])
        self.assertEqual(summ["rule37_reversal_amount"], "0.00")

    def test_e_rcm_exempt_and_deemed_paid_exempt(self):
        # RCM supplies are expressly excluded from Rule 37(1)
        res, _, _ = _run([_inv("R37-5", rcm_flag="Y", rcm_tax_paid="Y", rcm_payment_ref="CHLN1",
                               paid_amount="0", paid_date="")])
        r = _by_no(res)["R37-5"]
        self.assertNotIn("RULE37_REVERSAL", r["blockers"])
        # Schedule I / s.15(2)(b) deemed-paid amounts are exempt
        res, _, _ = _run([_inv("R37-6", payment_deemed_paid="Y", paid_amount="0", paid_date="")])
        r = _by_no(res)["R37-6"]
        self.assertEqual(r["eligibility"]["claim_ready_amount"], "18000.00")
        self.assertEqual(r["eligibility"]["rule37"]["status"], "deemed_paid")

    def test_f_invalid_paid_amount_fails_closed(self):
        res, _, _ = _run([_inv("R37-7", paid_amount="not-a-number", paid_date="2026-03-01")])
        r = _by_no(res)["R37-7"]
        self.assertIn("RULE37_PAYMENT_DATA_INVALID", r["blockers"])
        self.assertEqual(r["eligibility"]["claim_ready_amount"], "0.00")


class TestGate6Receipt(unittest.TestCase):
    def test_g_not_received_blocks_fully(self):
        res, excs, _ = _run([_inv("REC-1", receipt_status="not_received", paid_amount="118000.00", paid_date="2026-02-01")])
        r = _by_no(res)["REC-1"]
        self.assertIn("RECEIPT_NOT_EVIDENCED", r["blockers"])
        self.assertEqual(r["eligibility"]["claim_ready_amount"], "0.00")
        self.assertEqual(r["eligibility"]["evidence_verified_amount"], "18000.00")

    def test_h_partial_receipt_limited_to_received_fraction(self):
        # received 60000 of 100000 taxable -> 60% of 18000 = 10800
        res, _, _ = _run([_inv("REC-2", receipt_status="partial", receipt_value="60000.00",
                               paid_amount="118000.00", paid_date="2026-02-01")])
        r = _by_no(res)["REC-2"]
        self.assertEqual(r["eligibility"]["claim_ready_amount"], "10800.00")
        self.assertIn("RECEIPT_PARTIAL", r["blockers"])
        # last lot received -> full
        res, _, _ = _run([_inv("REC-2", receipt_status="received",
                               paid_amount="118000.00", paid_date="2026-02-01")])
        self.assertEqual(_by_no(res)["REC-2"]["eligibility"]["claim_ready_amount"], "18000.00")

    def test_i_partial_unquantified_blocks(self):
        res, _, _ = _run([_inv("REC-3", receipt_status="partial", receipt_value="")])
        r = _by_no(res)["REC-3"]
        self.assertIn("RECEIPT_PARTIAL_UNQUANTIFIED", r["blockers"])
        self.assertEqual(r["eligibility"]["claim_ready_amount"], "0.00")

    def test_j_tracked_regime_unrecorded_blocks_other_passes(self):
        books = [_inv("REC-4", receipt_status="received", paid_amount="118000.00", paid_date="2026-02-01"),
                 _inv("REC-5", paid_amount="118000.00", paid_date="2026-02-01")]  # receipt unrecorded
        # portal rows must mirror both invoices (helper does)
        res, _, summ = _run(books)
        by = _by_no(res)
        self.assertEqual(by["REC-4"]["eligibility"]["claim_ready_amount"], "18000.00")
        self.assertIn("RECEIPT_NOT_EVIDENCED", by["REC-5"]["blockers"])
        self.assertEqual(by["REC-5"]["eligibility"]["claim_ready_amount"], "0.00")
        self.assertTrue(summ["receipt_tracked"])

    def test_k_untracked_regime_labelled_not_tracked(self):
        res, _, summ = _run([_inv("REC-6"), _inv("REC-7")])  # no receipt/payment fields at all
        by = _by_no(res)
        self.assertEqual(by["REC-6"]["eligibility"]["claim_ready_amount"], "18000.00")
        self.assertEqual(by["REC-6"]["eligibility"]["receipt"], {"tracked": False, "status": "NOT_TRACKED"})
        self.assertEqual(summ["receipt_not_tracked_count"], 2)
        self.assertFalse(summ["receipt_tracked"])
        self.assertFalse(summ["rule37_tracked"])

    def test_l_combined_partial_receipt_and_partial_payment(self):
        # receipt 50% (50000/100000) x paid 40% (47200/118000) -> 18000*0.5*0.4 = 3600
        res, _, summ = _run([_inv("REC-8", receipt_status="partial", receipt_value="50000.00",
                                  paid_amount="47200.00", paid_date="2026-03-01")])
        r = _by_no(res)["REC-8"]
        self.assertEqual(r["eligibility"]["claim_ready_amount"], "3600.00")
        self.assertEqual(set(r["blockers"]), {"RECEIPT_PARTIAL", "RULE37_REVERSAL"})

    def test_m_duplicate_second_row_never_ready(self):
        row = _inv("REC-9", receipt_status="received", paid_amount="118000.00", paid_date="2026-02-01")
        res, _, summ = _run([dict(row), dict(row)])
        readys = sorted(float(r["eligibility"]["claim_ready_amount"]) for r in res if r["invoice_no"] == "REC-9")
        self.assertEqual(readys, [0.0, 18000.0])  # claimed exactly once


class TestGate6QrmpTable(unittest.TestCase):
    # CGST Rule 61(6) Category A (22nd) incl. UTs; Category B (24th) is every
    # other state code. Sources: NN 82/2020-CT dt 10.11.2020 substituting
    # Rule 61 w.e.f. 01.01.2021; GSTN QRMP advisory; Circular 143/13/2020-GST.
    CAT_A = {"22", "23", "24", "26", "27", "29", "30", "31", "32", "33", "34", "35", "36", "37"}
    CAT_B = {"01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14",
             "15", "16", "17", "18", "19", "20", "21", "28", "38"}

    def test_n_qrmp_categories_match_rule61(self):
        self.assertTrue(self.CAT_A <= gst_engine.QRMP_3B_CATEGORY_X)
        self.assertFalse(self.CAT_B & gst_engine.QRMP_3B_CATEGORY_X)
        for code in sorted(self.CAT_A):
            sched = gst_engine.filing_schedule("2026-04", True, code)  # Apr-Jun quarter -> July due
            self.assertEqual(sched["gstr3b_due"], "2026-07-22", code)
        for code in sorted(self.CAT_B):
            sched = gst_engine.filing_schedule("2026-04", True, code)
            self.assertEqual(sched["gstr3b_due"], "2026-07-24", code)


HDR6 = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,"
        "ims_status,itc_category,ims_applicable,itc_category_applicable,receipt_status,receipt_value,paid_amount,paid_date\n")
BOOKS6 = HDR6 + (
    "G6-A,2026-01-10,27AAKCS1234A1ZS,MH Supplier,100000.00,9000.00,9000.00,0.00,118000.00,18,27,accepted,available,Y,Y,received,,118000.00,2026-03-01\n"
    "G6-B,2026-01-10,27AAKCS1234A1ZS,MH Supplier,100000.00,9000.00,9000.00,0.00,118000.00,18,27,accepted,available,Y,Y,received,,0,\n"
    "G6-C,2026-01-10,27AAKCS1234A1ZS,MH Supplier,100000.00,9000.00,9000.00,0.00,118000.00,18,27,accepted,available,Y,Y,not_received,,118000.00,2026-03-01\n"
)
PORTAL6 = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,"
           "ims_status,itc_category,ims_applicable,itc_category_applicable\n"
           "G6-A,2026-01-10,27AAKCS1234A1ZS,MH Supplier,100000.00,9000.00,9000.00,0.00,118000.00,18,27,accepted,available,Y,Y\n"
           "G6-B,2026-01-10,27AAKCS1234A1ZS,MH Supplier,100000.00,9000.00,9000.00,0.00,118000.00,18,27,accepted,available,Y,Y\n"
           "G6-C,2026-01-10,27AAKCS1234A1ZS,MH Supplier,100000.00,9000.00,9000.00,0.00,118000.00,18,27,accepted,available,Y,Y\n")


class TestGate6ApiWiring(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls._saved_db = server.DB_PATH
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
        server.DB_PATH = cls._saved_db

    def test_o_api_receipt_and_rule37_through_upload_and_reconcile(self):
        code, d = self.ca.call("POST", "/api/clients",
                               {"name": "Gate6 Co", "gstin": server.legal_gstin("27AABCZ4242K1Z"),
                                "state_code": "27", "contact_email": "x@example.in"})
        self.assertEqual(code, 201, d)
        cid = d["client_id"]
        # Job period 2026-07: intended-due evaluation 2026-08-20 is AFTER the
        # 180-day deadline (2026-07-09, Rule 37 engaged) but BEFORE the
        # s.16(4) deadline (2026-11-30).
        code, d = self.ca.call("POST", "/api/jobs", {"client_id": cid, "period": "2026-07"})
        self.assertEqual(code, 201, d)
        job = d["job_id"]
        code, d = self.ca.call("POST", f"/api/jobs/{job}/upload",
                               {"kind": "books", "filename": "books6.csv", "content_text": BOOKS6})
        self.assertEqual(code, 200, d)  # new columns are canonical fields, not drift
        code, d = self.ca.call("POST", f"/api/jobs/{job}/upload",
                               {"kind": "gstr2b", "filename": "portal6.csv", "content_text": PORTAL6})
        self.assertEqual(code, 200, d)
        _, det = self.ca.call("GET", f"/api/jobs/{job}")
        # G6-A received + paid in full within 180d -> 18000; G6-B unpaid -> Rule 37
        # reversal to 0; G6-C not received -> s.16(2)(b) block to 0.
        self.assertEqual(det["summary"]["claim_ready_amount"], "18000.00", det["summary"])
        self.assertEqual(det["summary"]["rule37_reversal_amount"], "18000.00")
        types = {e["type"]: e["invoice_no"] for e in det["exceptions"] if e["status"] == "open"}
        self.assertEqual(types.get("RULE37_REVERSAL"), "G6-B")
        self.assertEqual(types.get("RECEIPT_NOT_EVIDENCED"), "G6-C")


if __name__ == "__main__":
    unittest.main()
