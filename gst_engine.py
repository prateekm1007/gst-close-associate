"""Deterministic GST accounting engine (R1 Phase 2).

Principles:
- Decimal arithmetic only. No LLM participates in any financial calculation.
- Five ITC layers are kept separate and never conflated:
    1. book_reported_itc      2. portal_reported_itc (GSTR-2B)
    3. reconciliation results 4. rule-based potential eligibility
    5. ca_approved_itc (None until a CA approval snapshot binds it - server.py)
- An uncertain transaction is NEVER silently classified eligible: IMS-pending,
  IMS-unknown, unpaid-RCM and 2B-unavailable/rejected rows land in
  conditional/ineligible buckets with an exception, not in the eligible total.
- GSTIN format+checksum validation is NOT proof of active registration.
- Every result carries evidence (source rows / keys / values compared).
"""
import re
from datetime import date
from decimal import Decimal, ROUND_HALF_UP

TOLERANCE = Decimal("1.00")  # per-head monetary tolerance (Rs), configurable per firm

GSTIN_RE = re.compile(r"^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$")

# Versioned rule set (Rule 6): every summary stamps the rules that produced it,
# so a future statutory change is a new version, never a silent edit.
RULE_SET_VERSION = "GST-RULES-2026.1"
RULE_SET_EFFECTIVE = "2026-04-01"

DOC_INV, DOC_CN, DOC_DN = "INV", "CN", "DN"
IMS_STATES = ("accepted", "rejected", "pending", "no_action")
ITC_CATEGORIES = ("available", "unavailable", "reversal", "rejected")


def D(v):
    if v is None or v == "":
        return Decimal("0")
    return Decimal(str(v).replace(",", "").strip())


def q(v):
    return Decimal(v).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def tax_of(row):
    """Total tax incl. cess (R1 fix for baseline defect D-11)."""
    return q(D(row.get("cgst")) + D(row.get("sgst")) + D(row.get("igst")) + D(row.get("cess")))


def gst_of(row):
    """GST excluding cess (for rate checks)."""
    return q(D(row.get("cgst")) + D(row.get("sgst")) + D(row.get("igst")))


def norm_doc_type(row):
    t = (row.get("doc_type") or "INV").strip().upper()
    if t in ("CN", "CREDIT_NOTE", "CREDITNOTE", "CR"):
        return DOC_CN
    if t in ("DN", "DEBIT_NOTE", "DEBITNOTE", "DB"):
        return DOC_DN
    return DOC_INV


def signed_amounts(row):
    """Credit notes reduce taxable/tax regardless of sign convention in source."""
    sign = Decimal("-1") if norm_doc_type(row) == DOC_CN else Decimal("1")
    return sign * abs(D(row.get("taxable"))), sign * abs(tax_of(row))


def truthy(v):
    return str(v or "").strip().upper() in ("Y", "YES", "TRUE", "1")


def gstin_checksum_digit(first14):
    chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    total, factor = 0, 1
    for ch in first14:
        code = chars.index(ch)
        prod = factor * code
        total += prod // 36 + prod % 36
        factor = 2 if factor == 1 else 1
    return chars[(36 - (total % 36)) % 36]


def validate_gstin(gstin):
    """Format + checksum only. Explicitly NOT proof of active registration."""
    g = (gstin or "").strip().upper()
    if not GSTIN_RE.match(g):
        return False, "GSTIN does not match 15-char format (state+PAN+entity+check digit); format/checksum validity does not prove active registration"
    if not (1 <= int(g[:2]) <= 38):
        return False, "GSTIN state code out of range"
    if gstin_checksum_digit(g[:14]) != g[14]:
        return False, "GSTIN checksum digit mismatch (format/checksum validity does not prove active registration)"
    return True, ""


def gstin_registration_status(gstin):
    """Explicitly separates format validity from registration status.
    Offline checks can NEVER prove a GSTIN is actively registered."""
    ok, _ = validate_gstin(gstin)
    return {"gstin": (gstin or "").strip().upper(), "format_valid": ok,
            "registration_status": "unknown_offline_check_only",
            "note": "Format/checksum validity does not prove active registration; verify on the GST portal before reliance."}


def normalize_invoice_no(no):
    return re.sub(r"[^A-Z0-9]", "", (no or "").upper())


def head_mismatch(row, buyer_state):
    """Expected tax head from place-of-supply (fallback: supplier state) vs recipient state."""
    if truthy(row.get("import_flag")):
        return None  # imports are IGST via bill of entry, not POS-head logic
    pos = (row.get("place_of_supply") or "").strip()[:2]
    supplier_state = (row.get("supplier_gstin") or "")[:2]
    effective_pos = pos if pos.isdigit() else supplier_state
    if not effective_pos.isdigit() or not buyer_state:
        return None
    cgst, sgst, igst = D(row.get("cgst")), D(row.get("sgst")), D(row.get("igst"))
    if effective_pos == buyer_state:  # intra-state w.r.t. place of supply
        if igst != 0 and cgst == 0 and sgst == 0:
            return (f"Place of supply is intra-state ({effective_pos}) but tax booked as IGST "
                    f"instead of CGST+SGST")
    else:
        if igst == 0 and (cgst > 0 or sgst > 0):
            return (f"Place of supply is inter-state (POS {effective_pos}, recipient {buyer_state}) "
                    f"but tax booked as CGST+SGST instead of IGST")
    # per-head symmetry: intra-state CGST must equal SGST (within tolerance)
    if effective_pos == buyer_state and abs(q(cgst) - q(sgst)) > TOLERANCE and (cgst > 0 or sgst > 0):
        return "CGST and SGST amounts differ on an intra-state supply (per-head mismatch)"
    return None


def validate_row(row, buyer_state="", recipient_gstin=""):
    errors = []
    if not truthy(row.get("import_flag")):  # imports carry BoE no., not a supplier GSTIN
        ok, reason = validate_gstin(row.get("supplier_gstin", ""))
        if not ok:
            errors.append(("INVALID_GSTIN", reason))
    rec = (row.get("recipient_gstin") or "").strip().upper()
    if rec:
        ok, reason = validate_gstin(rec)
        if not ok:
            errors.append(("INVALID_RECIPIENT_GSTIN", reason))
        elif recipient_gstin and rec != recipient_gstin.upper():
            errors.append(("RECIPIENT_MISMATCH",
                           f"Recipient GSTIN {rec} on document != client GSTIN {recipient_gstin.upper()}"))
    expected_total = abs(D(row.get("taxable"))) + abs(tax_of(row))
    if row.get("total") not in (None, "") and abs(q(expected_total) - q(abs(D(row.get("total"))))) > TOLERANCE:
        errors.append(("ARITHMETIC_MISMATCH",
                       f"|Taxable|+|tax incl cess| (Rs {q(expected_total)}) != |invoice total| (Rs {q(abs(D(row.get('total'))))})"))
    hm = head_mismatch(row, buyer_state)
    if hm:
        errors.append(("TAX_HEAD_MISMATCH", hm))
    r = row.get("gst_rate")
    if r not in (None, "") and D(row.get("taxable")) != 0:
        exp_tax = q(abs(D(row.get("taxable"))) * D(r) / Decimal("100"))
        if abs(q(gst_of(row)) - exp_tax) > TOLERANCE:  # cess excluded from rate check
            errors.append(("RATE_MISMATCH", f"GST (excl cess) Rs {q(gst_of(row))} != {r}% of taxable (Rs {exp_tax})"))
    return errors


def match_key(row):
    """Includes document type: a credit note never matches an invoice with the same number."""
    return ((row.get("supplier_gstin") or "").strip().upper(),
            normalize_invoice_no(row.get("invoice_no")), norm_doc_type(row))


def cross_period_keys(rows):
    return {match_key(r) for r in rows}


def ims_state(row):
    v = (row.get("ims_status") or "").strip().lower()
    return v if v else "not_applicable"


def itc_category(row):
    v = (row.get("itc_category") or "").strip().lower()
    return v if v else "not_specified"


def filing_schedule(period, is_qrmp=False):
    """Statutory due dates. period = YYYY-MM (return month).
    Monthly: GSTR-1 11th, GSTR-3B 20th of following month.
    QRMP: quarterly GSTR-1/3B on 25th of month after quarter-end; monthly IFF
    (invoice upload facility) by 13th of following month. Quarters: Apr-Jun,
    Jul-Sep, Oct-Dec, Jan-Mar. Dates are computed, not hardcoded per period."""
    y, m = map(int, period.split("-"))
    nxt = date(y + (m == 12), (m % 12) + 1, 1)
    if not is_qrmp:
        return {"period": period, "filing_type": "monthly",
                "gstr1_due": date(nxt.year, nxt.month, 11).isoformat(),
                "gstr3b_due": date(nxt.year, nxt.month, 20).isoformat(),
                "invoice_upload_due": None}
    # quarter-end month containing `period`
    q_end_month = ((m - 1) // 3 + 1) * 3
    after_q = date(y + (q_end_month == 12), (q_end_month % 12) + 1, 25)
    return {"period": period, "filing_type": "qrmp_quarterly",
            "quarter_end_period": f"{y:04d}-{q_end_month:02d}",
            "gstr1_due": after_q.isoformat(), "gstr3b_due": after_q.isoformat(),
            "invoice_upload_due": date(nxt.year, nxt.month, 13).isoformat()}


def reconcile(books, portal, buyer_state="", recipient_gstin="", tolerance=TOLERANCE,
              prior_period_keys=None):
    """Returns (results, exceptions, summary). Pure & deterministic.
    prior_period_keys: set of match_key()s from earlier periods of the same
    client, for cross-period duplicate detection."""
    tol = D(tolerance)
    prior_period_keys = prior_period_keys or set()
    portal_by_key = {}
    for p in portal:
        portal_by_key.setdefault(match_key(p), []).append(p)
    books_inv_keys = {(r.get("supplier_gstin", "").strip().upper(),
                       normalize_invoice_no(r.get("invoice_no"))) for r in books
                      if norm_doc_type(r) == DOC_INV}

    # amendments: amendment rows supersede their originals
    superseded = set()
    for b in books:
        amends = (b.get("amends_invoice_no") or "").strip()
        if truthy(b.get("is_amendment")) or amends:
            target = ((b.get("supplier_gstin") or "").strip().upper(), normalize_invoice_no(amends))
            if target in books_inv_keys and amends:
                superseded.add(target)

    results, exceptions = [], []
    seen = {}

    def exc(kind, severity, row, explanation, action, owner, blocks, evidence, doc_type=None):
        exceptions.append({
            "type": kind, "severity": severity, "invoice_no": row.get("invoice_no", ""),
            "supplier_gstin": row.get("supplier_gstin", ""), "supplier_name": row.get("supplier_name", ""),
            "doc_type": doc_type or norm_doc_type(row),
            "explanation": explanation, "recommended_action": action, "owner": owner,
            "blocks_filing": blocks, "evidence": evidence,
            "amount": str(signed_amounts(row)[1]),
        })

    buckets = {"eligible": Decimal("0"), "ims_pending": Decimal("0"), "ims_unknown": Decimal("0"),
               "rcm_conditional": Decimal("0"), "itc_unavailable": Decimal("0"), "itc_rejected": Decimal("0"),
               "ims_rejected": Decimal("0"), "reversals": Decimal("0"), "invalid": Decimal("0"),
               "duplicate": Decimal("0"), "import_itc": Decimal("0"), "isd_itc": Decimal("0")}

    for b in books:
        key = match_key(b)
        doc = norm_doc_type(b)
        s_taxable, s_tax = signed_amounts(b)
        total_b = q(abs(D(b.get("total"))) if b.get("total") not in (None, "")
                    else abs(D(b.get("taxable"))) + abs(tax_of(b)))
        # superseded originals: recorded, excluded from ITC layers
        orig_key2 = (key[0], key[1])
        if doc == DOC_INV and orig_key2 in superseded and not (b.get("amends_invoice_no") or truthy(b.get("is_amendment"))):
            results.append({"source": "books", "status": "AMENDED_SUPERSEDED",
                            "invoice_no": b.get("invoice_no", ""), "supplier_gstin": b.get("supplier_gstin", ""),
                            "supplier_name": b.get("supplier_name", ""), "doc_type": doc,
                            "taxable": str(q(s_taxable)), "tax": "0.00", "total": str(total_b),
                            "evidence": f"superseded by amendment referencing {b.get('invoice_no')}"})
            continue

        seen[key] = seen.get(key, 0) + 1
        verrors = validate_row(b, buyer_state, recipient_gstin)
        p_list = portal_by_key.get(key, [])
        p = p_list[0] if p_list else None
        status = "MATCHED" if doc == DOC_INV else ("MATCHED_CN" if doc == DOC_CN else "MATCHED_DN")

        if truthy(b.get("is_amendment")) or (b.get("amends_invoice_no") or "").strip():
            amends = (b.get("amends_invoice_no") or "").strip()
            if amends and ((b.get("supplier_gstin") or "").strip().upper(),
                           normalize_invoice_no(amends)) not in books_inv_keys:
                exc("AMENDMENT_WITHOUT_ORIGINAL", "high", b,
                    f"Amendment for {b.get('invoice_no')} references original {amends} which is not in the purchase register.",
                    "Obtain the original invoice; an amendment cannot be evaluated alone.", "staff", True,
                    f"books:{b.get('invoice_no')} amends={amends} original:absent")
                status = "AMENDMENT_WITHOUT_ORIGINAL"

        if doc in (DOC_CN, DOC_DN):
            orig = (b.get("original_invoice_no") or "").strip()
            if orig and ((b.get("supplier_gstin") or "").strip().upper(),
                         normalize_invoice_no(orig)) not in books_inv_keys:
                exc("NOTE_WITHOUT_ORIGINAL", "high", b,
                    f"{'Credit' if doc == DOC_CN else 'Debit'} note {b.get('invoice_no')} references original {orig} not in books.",
                    "Link the note to its original invoice or remove it from this period.", "staff", True,
                    f"books:{b.get('invoice_no')} original={orig} :absent")
                if status.startswith("MATCHED"):
                    status = "NOTE_WITHOUT_ORIGINAL"

        if seen[key] > 1:
            status = "DUPLICATE_INVOICE"
            exc(status, "high", b,
                f"{doc} {b.get('invoice_no')} from {b.get('supplier_name')} appears more than once in the purchase register.",
                "Confirm with supplier / remove duplicate entry before claiming ITC twice.", "client", True,
                f"books:{b.get('invoice_no')} occurrence={seen[key]}")
            buckets["duplicate"] += abs(s_tax)
        elif key in prior_period_keys:
            status = "DUPLICATE_CROSS_PERIOD"
            exc(status, "high", b,
                f"{doc} {b.get('invoice_no')} also appeared in an earlier period for this client (cross-period duplicate).",
                "Verify period; remove from the wrong period before claiming ITC.", "staff", True,
                f"books:{b.get('invoice_no')} in prior_period_keys")
            buckets["duplicate"] += abs(s_tax)

        for code, reason in verrors:
            if code == "INVALID_GSTIN":
                if status == "MATCHED":
                    status = code
                exc(code, "high", b, f"{reason}. Supplier: {b.get('supplier_name')} ({b.get('supplier_gstin')}).",
                    "Ask supplier for correct GSTIN; do not claim ITC until validated. Format validity does not prove registration.",
                    "client", True, f"books:{b.get('invoice_no')}")
                buckets["invalid"] += abs(s_tax)
            elif code == "TAX_HEAD_MISMATCH":
                exc(code, "medium", b, reason + f" ({b.get('invoice_no')}).",
                    "CA to reclassify tax head in workpaper; totals unchanged.", "ca", False,
                    f"books:{b.get('invoice_no')} pos={b.get('place_of_supply','')} buyer={buyer_state}")
                if status == "MATCHED":
                    status = code
            else:
                exc(code, "medium", b, reason, "Correct the books entry or obtain revised invoice.", "staff", True,
                    f"books:{b.get('invoice_no')}")
                if status == "MATCHED":
                    status = code

        # separate channels: imports (BoE) and ISD are never expected in GSTR-2B supplier invoices
        if truthy(b.get("import_flag")):
            if status in ("MATCHED", "MATCHED_CN", "MATCHED_DN"):
                status = "IMPORT_ITC"
            buckets["import_itc"] += s_tax
            exc("IMPORT_ITC_CHANNEL", "info", b,
                f"Import invoice {b.get('invoice_no')}: IGST via bill of entry (tax Rs {s_tax}), claimed outside GSTR-2B matching.",
                "CA to verify BoE IGST payment evidence before claim.", "ca", False,
                f"books:{b.get('invoice_no')} import")
            results.append({"source": "books", "status": status, "invoice_no": b.get("invoice_no", ""),
                            "supplier_gstin": b.get("supplier_gstin", ""), "supplier_name": b.get("supplier_name", ""),
                            "doc_type": doc, "taxable": str(q(s_taxable)), "tax": str(s_tax), "total": str(total_b),
                            "evidence": f"books:{b.get('invoice_no')}"})
            continue
        if truthy(b.get("isd_flag")):
            if status.startswith("MATCHED"):
                status = "ISD_ITC"
            buckets["isd_itc"] += s_tax
            results.append({"source": "books", "status": status, "invoice_no": b.get("invoice_no", ""),
                            "supplier_gstin": b.get("supplier_gstin", ""), "supplier_name": b.get("supplier_name", ""),
                            "doc_type": doc, "taxable": str(q(s_taxable)), "tax": str(s_tax), "total": str(total_b),
                            "evidence": f"books:{b.get('invoice_no')} isd"})
            continue

        if p is None:
            if status.startswith("MATCHED"):
                status = "MISSING_IN_2B"
            exc("MISSING_IN_2B", "high", b,
                f"In purchase register (tax Rs {s_tax}) but not in GSTR-2B for this period. ITC of Rs {s_tax} is at risk.",
                "Follow up supplier; hold ITC claim until it appears in 2B or document reason.", "client", True,
                f"books:{b.get('invoice_no')} vs gstr2b:absent")
        else:
            p_taxable, p_tax = signed_amounts(p)
            total_p = q(abs(D(p.get("total"))) if p.get("total") not in (None, "")
                        else abs(D(p.get("taxable"))) + abs(tax_of(p)))
            taxable_same = abs(abs(D(b.get("taxable"))) - abs(D(p.get("taxable")))) <= tol
            if abs(total_b - total_p) > tol and status.startswith("MATCHED") and not (taxable_same and abs(abs(s_tax) - abs(p_tax)) > tol):
                status = "AMOUNT_MISMATCH"
                exc(status, "high", b,
                    f"Matched but amount differs: books Rs {total_b} vs GSTR-2B Rs {total_p}.",
                    "Ask supplier for corrected invoice / credit note; claim ITC only on 2B-reported tax.", "client", True,
                    f"books:{b.get('invoice_no')}={total_b} gstr2b={total_p}")
            elif abs(abs(s_tax) - abs(p_tax)) > tol and status.startswith("MATCHED"):
                status = "TAX_MISMATCH"
                exc(status, "high", b,
                    f"Matched but tax differs: books Rs {s_tax} vs GSTR-2B Rs {p_tax}.",
                    "Claim ITC as per GSTR-2B; ask supplier to rectify if books are correct.", "client", True,
                    f"books:{b.get('invoice_no')} tax books={s_tax} 2b={p_tax}")

            # portal gates: 2B category + IMS. Uncertain => conditional/ineligible, never eligible.
            cat, ims = itc_category(p), ims_state(p)
            gate_applied = False
            if cat == "unavailable":
                status = "ITC_UNAVAILABLE"; gate_applied = True
                exc("ITC_UNAVAILABLE", "high", b,
                    f"GSTR-2B reports {b.get('invoice_no')} as ITC unavailable (tax Rs {p_tax}); not eligible.",
                    "Do not claim; obtain supplier clarification / CA decision recorded with evidence.", "client", True,
                    f"gstr2b:{p.get('invoice_no')} category=unavailable")
                buckets["itc_unavailable"] += abs(p_tax)
            elif cat == "rejected":
                status = "ITC_REJECTED"; gate_applied = True
                exc("ITC_REJECTED", "high", b,
                    f"GSTR-2B reports {b.get('invoice_no')} as rejected (tax Rs {p_tax}); not eligible.",
                    "Do not claim; resolve with supplier and record evidence.", "client", True,
                    f"gstr2b:{p.get('invoice_no')} category=rejected")
                buckets["itc_rejected"] += abs(p_tax)
            elif cat == "reversal":
                status = "ITC_REVERSAL"; gate_applied = True
                buckets["reversals"] += abs(p_tax)
                exc("ITC_REVERSAL", "medium", b,
                    f"GSTR-2B category 'reversal' for {b.get('invoice_no')}: Rs {p_tax} treated as reversal, excluded from eligible ITC.",
                    "CA to confirm reversal treatment in GSTR-3B.", "ca", True,
                    f"gstr2b:{p.get('invoice_no')} category=reversal")
            elif cat not in ("available", "not_specified"):
                status = "ITC_CATEGORY_UNKNOWN"; gate_applied = True
                buckets["ims_unknown"] += abs(p_tax)
                exc("ITC_CATEGORY_UNKNOWN", "high", b,
                    f"Unknown GSTR-2B ITC category '{cat}' for {b.get('invoice_no')}; treated as conditional, not eligible.",
                    "CA to map this 2B category before claim.", "ca", True,
                    f"gstr2b:{p.get('invoice_no')} category={cat}")
            elif ims == "pending":
                status = "IMS_PENDING"; gate_applied = True
                buckets["ims_pending"] += abs(p_tax)
                exc("IMS_PENDING", "high", b,
                    f"IMS action still pending for {b.get('invoice_no')} (tax Rs {p_tax}); ITC not yet available to recipient.",
                    "Recipient to accept/reject in IMS before claim; hold ITC meanwhile.", "client", True,
                    f"gstr2b:{p.get('invoice_no')} ims=pending")
            elif ims == "rejected":
                status = "IMS_REJECTED"; gate_applied = True
                buckets["ims_rejected"] += abs(p_tax)
                exc("IMS_REJECTED", "high", b,
                    f"Recipient rejected {b.get('invoice_no')} in IMS (tax Rs {p_tax}); ITC unavailable.",
                    "Do not claim. Revisit only with documented IMS re-action evidence.", "ca", True,
                    f"gstr2b:{p.get('invoice_no')} ims=rejected")
            elif ims not in ("accepted", "no_action", "not_applicable"):
                status = "IMS_UNKNOWN"; gate_applied = True
                buckets["ims_unknown"] += abs(p_tax)
                exc("IMS_UNKNOWN", "high", b,
                    f"Unknown IMS state '{ims}' for {b.get('invoice_no')}; treated as conditional, not eligible.",
                    "CA to confirm IMS status from portal export.", "ca", True,
                    f"gstr2b:{p.get('invoice_no')} ims={ims}")

            if truthy(b.get("rcm_flag")) and not gate_applied:
                if truthy(b.get("rcm_tax_paid")):
                    buckets["eligible"] += s_tax
                else:
                    status = "RCM_CONDITIONAL"; gate_applied = True
                    buckets["rcm_conditional"] += abs(s_tax)
                    exc("RCM_ITC_CONDITIONAL", "high", b,
                        f"Reverse-charge invoice {b.get('invoice_no')} matched in 2B but RCM tax payment not evidenced (tax Rs {s_tax}); ITC conditional.",
                        "Evidence RCM tax payment in cash ledger before claiming.", "client", True,
                        f"books:{b.get('invoice_no')} rcm_tax_paid=N")
            elif not gate_applied and status.startswith("MATCHED"):
                buckets["eligible"] += s_tax

        results.append({"source": "books", "status": status, "invoice_no": b.get("invoice_no", ""),
                        "supplier_gstin": b.get("supplier_gstin", ""), "supplier_name": b.get("supplier_name", ""),
                        "doc_type": doc, "taxable": str(q(s_taxable)), "tax": str(s_tax), "total": str(total_b),
                        "evidence": f"books:{b.get('invoice_no')} vs gstr2b:{p.get('invoice_no') if p else 'absent'}"})

    books_keys = {match_key(b) for b in books}
    for p in portal:
        if match_key(p) not in books_keys:
            p_taxable, p_tax = signed_amounts(p)
            exc("MISSING_IN_BOOKS", "medium", p,
                f"Reflected in GSTR-2B (tax Rs {p_tax}) but missing from purchase register.",
                "Record the purchase in books from GSTR-2B data or confirm it belongs to another period.", "staff", False,
                f"gstr2b:{p.get('invoice_no')} vs books:absent")
            results.append({"source": "gstr2b", "status": "MISSING_IN_BOOKS", "invoice_no": p.get("invoice_no", ""),
                            "supplier_gstin": p.get("supplier_gstin", ""), "supplier_name": p.get("supplier_name", ""),
                            "doc_type": norm_doc_type(p), "taxable": str(q(p_taxable)), "tax": str(p_tax),
                            "total": str(q(abs(D(p.get("total"))) if p.get("total") not in (None, "") else abs(D(p.get("taxable"))) + abs(tax_of(p)))),
                            "evidence": f"gstr2b:{p.get('invoice_no')} vs books:absent"})

    book_reported = sum(D(r["tax"]) for r in results if r["source"] == "books" and r["status"] != "AMENDED_SUPERSEDED")
    portal_reported = sum(signed_amounts(p)[1] for p in portal)
    eligible = buckets["eligible"]
    summary = {
        # layers 1-2: reported
        "book_reported_itc": str(q(book_reported)), "portal_reported_itc": str(q(portal_reported)),
        "itc_as_per_books": str(q(book_reported)), "itc_as_per_gstr2b": str(q(portal_reported)),
        # layer 3: reconciliation counts
        "books_count": len(books), "portal_count": len(portal),
        "matched": sum(1 for r in results if r["status"] == "MATCHED"),
        "matched_cn": sum(1 for r in results if r["status"] == "MATCHED_CN"),
        "matched_dn": sum(1 for r in results if r["status"] == "MATCHED_DN"),
        "exceptions": len(exceptions), "blocking": sum(1 for e in exceptions if e["blocks_filing"]),
        # layer 4: rule-based potential eligibility (layer 5, ca_approved_itc, is set by server on approval)
        "itc_eligible_recommended": str(q(eligible)),
        "potential_eligibility": {k: str(q(v)) for k, v in buckets.items()},
        "itc_at_risk": str(q(book_reported - eligible - buckets["import_itc"] - buckets["isd_itc"])),
        "ca_approved_itc": None,
        "rule_set_version": RULE_SET_VERSION, "rule_set_effective": RULE_SET_EFFECTIVE,
    }
    summary["match_rate"] = round(100.0 * summary["matched"] / summary["books_count"], 1) if books else 100.0
    return results, exceptions, summary


# ---------- document extraction (text invoices) ----------
def extract_invoice_text(text):
    """Best-effort extraction from pasted/OCR'd text with per-field confidence.
    Low-confidence values must be human-verified; callers must not auto-file them."""
    fields, conf = {}, {}
    m = re.search(r"\b([0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b", text.upper())
    fields["supplier_gstin"] = m.group(1) if m else ""
    conf["supplier_gstin"] = 0.95 if m and validate_gstin(m.group(1))[0] else (0.5 if m else 0.0)
    m = (re.search(r"(?:invoice|inv\.?|bill)\s*(?:no\.?|number|#)\s*[:\-]?\s*([A-Za-z0-9][A-Za-z0-9/\-]{2,19})", text, re.I)
         or re.search(r"(?:invoice|bill)\s*[:\-]\s*([A-Za-z0-9][A-Za-z0-9/\-]{2,19})", text, re.I))
    cand = m.group(1).strip(" .") if m else ""
    if cand.lower() in ("supplier", "seller", "total", "date", "gstin", "taxable"):
        cand = ""
    fields["invoice_no"] = cand
    conf["invoice_no"] = 0.85 if m else 0.0
    m = re.search(r"(?:taxable|assessable)[^\d]*([\d,]+\.\d{2})", text, re.I)
    fields["taxable"] = m.group(1) if m else ""
    conf["taxable"] = 0.8 if m else 0.0
    for label, key in ((r"cgst", "cgst"), (r"sgst", "sgst"), (r"igst", "igst"),
                       (r"(?:invoice\s*)?total", "total")):
        m = re.search(label + r"[^\d]*([\d,]+\.\d{2})", text, re.I)
        fields[key] = m.group(1) if m else ""
        conf[key] = 0.8 if m else 0.0
    m = re.search(r"(?m)^\s*(?:supplier|seller|from)\s*(.+)$", text, re.I)
    fields["supplier_name"] = m.group(1).strip()[:80] if m else ""
    conf["supplier_name"] = 0.7 if m else 0.0
    return fields, conf
