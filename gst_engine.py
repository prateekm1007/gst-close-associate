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
# GST-RULES-2026.2 (Gate 6): adds Rule 37 proportionate reversal/re-avail
# (NN 19/2022-CT as restored proportionately by NN 26/2022-CT) and the
# Section 16(2)(b) receipt gate incl. lots proviso + Circular 241/35/2024-GST.
RULE_SET_VERSION = "GST-RULES-2026.2"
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


def head_mismatch(row, buyer_state=""):
    """Expected tax head from SUPPLIER STATE vs PLACE OF SUPPLY (R4 s.2.2).
    The supplier GSTIN state is never used as a POS proxy: when POS is not
    explicitly stated, validate_row raises POS_UNKNOWN instead."""
    if truthy(row.get("import_flag")):
        return None  # imports are IGST via bill of entry, not POS-head logic
    pos = (row.get("place_of_supply") or "").strip()[:2]
    if not pos.isdigit():
        return None  # POS_UNKNOWN raised by validate_row
    supplier_state = (row.get("supplier_gstin") or "")[:2]
    if not supplier_state.isdigit():
        return None
    cgst, sgst, igst = D(row.get("cgst")), D(row.get("sgst")), D(row.get("igst"))
    if supplier_state == pos:  # intra-state supply
        if igst != 0 and cgst == 0 and sgst == 0:
            return (f"Intra-state supply (supplier/POS {pos}) booked with IGST "
                    f"instead of CGST+SGST")
        if abs(q(cgst) - q(sgst)) > TOLERANCE and (cgst > 0 or sgst > 0):
            return "CGST and SGST amounts differ on an intra-state supply (per-head mismatch)"
    else:
        if igst == 0 and (cgst > 0 or sgst > 0):
            return (f"Inter-state supply (supplier {supplier_state}, POS {pos}) "
                    f"booked as CGST+SGST instead of IGST")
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
    if not truthy(row.get("import_flag")) and not (row.get("place_of_supply") or "").strip()[:2].isdigit():
        errors.append(("POS_UNKNOWN",
                       "Place of supply is not stated on the document; tax-head treatment cannot be determined. "
                       "Supporting POS information is required before ITC can be treated as claim-ready."))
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


def _applicable(row, key):
    """Explicit applicability flag: 'N'/'NO'/'FALSE' = not applicable.
    Absent/empty = applicability itself is unknown (never assume)."""
    v = (row.get(key) or "").strip().upper()
    if v in ("N", "NO", "FALSE"):
        return False
    if v in ("Y", "YES", "TRUE"):
        return True
    return None


def ims_state(row):
    """R3: missing IMS status is UNKNOWN unless the record explicitly states
    IMS does not apply (ims_applicable=N). Only genuine non-IMS records are
    'not_applicable'. Unknown never enters eligible ITC."""
    v = (row.get("ims_status") or "").strip().lower()
    if v:
        return v if v in IMS_STATES else "unknown"
    if _applicable(row, "ims_applicable") is False:
        return "not_applicable"
    return "unknown"


def itc_category(row):
    """R3: missing 2B ITC category is UNKNOWN unless explicitly not applicable."""
    v = (row.get("itc_category") or "").strip().lower()
    if v:
        return v if v in ITC_CATEGORIES else "unknown"
    if _applicable(row, "itc_category_applicable") is False:
        return "not_specified"
    return "unknown"


def receipt_assessment(row):
    """Section 16(2)(b) receipt gate data (Gate 6). Authorities: CGST Act
    s.16(2)(b) + Explanation (deemed receipt on direction incl. title
    transfer before/during movement; services to any person on direction
    and account — Explanation substituted w.e.f. 01.02.2019); s.16(2)
    proviso (goods in lots/instalments: credit on receipt of last lot);
    Circular 241/35/2024-GST dt 31.12.2024 (EXW handover to transporter =
    deemed receipt). Conservative product model for partial/lot receipt:
    claim-ready never exceeds the received fraction (receipt_value /
    taxable) until receipt is complete — never over-claims vs the statute.
    Returns {status, fraction(Decimal)}: received | partial |
    partial_unquantified | not_received | unrecorded | unknown."""
    st = str(row.get("receipt_status") or "").strip().lower()
    if st == "received":
        return {"status": "received", "fraction": Decimal("1")}
    if st == "partial":
        try:
            rv = D(str(row.get("receipt_value") or "").replace(",", "").strip())
        except Exception:
            return {"status": "partial_unquantified", "fraction": Decimal("0")}
        taxable = abs(D(row.get("taxable") or 0))
        if rv <= 0 or taxable <= 0:
            return {"status": "partial_unquantified", "fraction": Decimal("0")}
        frac = rv / taxable
        if frac >= 1:
            return {"status": "received", "fraction": Decimal("1")}
        return {"status": "partial", "fraction": frac}
    if st == "not_received":
        return {"status": "not_received", "fraction": Decimal("0")}
    if st == "":
        return {"status": "unrecorded", "fraction": Decimal("0")}
    return {"status": "unknown", "fraction": Decimal("0")}


def rule37_assessment(row, eval_date, total):
    """Rule 37 180-day non-payment position (Gate 6). Authorities: CGST
    Rule 37(1) substituted w.e.f. 01.10.2022 (NN 19/2022-CT dt 28.09.2022),
    proportionate-to-unpaid restored retrospectively w.e.f. 01.10.2022 by
    NN 26/2022-CT dt 26.12.2022; s.16(2) second proviso (180 days from
    invoice issue; RCM supplies excluded), third proviso + Rule 37(2)
    (re-avail on subsequent payment), Rule 37(4) (s.16(4) does not bar
    re-availment); Rule 37(1) provisos (Schedule I supplies and s.15(2)(b)
    additions deemed paid). `paid_amount`/`paid_date` are the recipient's
    cumulative payment record for value+tax on this invoice as of the
    evaluation date. Returns provenance dict; status one of deemed_paid,
    not_evaluable, invalid_amount, not_applicable_zero_total,
    within_180_days, paid_in_full, reavail, reversal_due."""
    if truthy(row.get("payment_deemed_paid")):
        return {"status": "deemed_paid"}
    inv = _parse_invoice_date(row.get("date"))
    if inv is None:
        return {"status": "not_evaluable", "reason": "invoice_date_unparseable"}
    deadline = _add_days(inv, 180)
    prov = {"invoice_date": inv.isoformat(), "deadline_180d": deadline.isoformat()}
    raw = str(row.get("paid_amount") or "").strip()
    try:
        paid = D(raw.replace(",", "")) if raw else Decimal("0")
    except Exception:
        return {"status": "invalid_amount", **prov}
    paid_date = _parse_invoice_date(row.get("paid_date"))
    prov["paid_amount"] = str(q(paid))
    prov["paid_date"] = paid_date.isoformat() if paid_date else None
    if eval_date is None:
        return {"status": "not_evaluable", "reason": "evaluation_date_unavailable", **prov}
    if total <= 0:
        return {"status": "not_applicable_zero_total", **prov}
    if eval_date <= deadline:
        return {"status": "within_180_days", **prov}
    unpaid = total - paid
    if unpaid < 0:
        unpaid = Decimal("0")
    prov["unpaid_amount"] = str(q(unpaid))
    if unpaid == 0:
        return {"status": "reavail" if (paid_date and paid_date > deadline) else "paid_in_full", **prov}
    paid_fraction = (paid / total) if paid > 0 else Decimal("0")
    if paid_fraction > 1:
        paid_fraction = Decimal("1")
    return {"status": "reversal_due", "paid_fraction": paid_fraction, **prov}


# QRMP quarterly GSTR-3B due day by state category — CGST Rule 61(6) as
# substituted w.e.f. 01.01.2021 (NN 82/2020-CT dt 10.11.2020; scheme per
# NN 84/2020-CT dt 10.11.2020 + Circular 143/13/2020-GST): Category X -> 22nd,
# Category Y -> 24th. Gate-6 re-verification (2026-12): the code set below
# matches Rule 61 exactly incl. UTs (26 Daman&Diu/Dadra&Nagar Haveli,
# 31 Lakshadweep, 34 Puducherry, 35 A&N); tested in test_r10_corrective12.
# PMT-06 monthly payment -> 25th. IFF -> 13th. Verify against portal at deployment;
# the table is versioned via RULE_SET_VERSION.
QRMP_3B_CATEGORY_X = {"22", "23", "24", "27", "29", "30", "32", "33", "36", "37",  # CG MP GJ MH KA GA KL TN TS AP
                      "25", "26", "34", "35", "31"}  # Daman&Diu, Dadra&DNH, Puducherry, A&N, Lakshadweep

# Effective-dated statutory extensions (R4 s.3): each entry may override due days
# for a period range and optional state. Empty by default - add entries only from
# verified portal notifications, with effective dates. Structure:
# {"effective_from": "2026-10", "effective_to": "2026-12", "state_code": "27"|"*",
#  "gstr3b_day": 25, "gstr1_day": 15, "description": "Notification xx/2026 ..."}
CALENDAR_EXTENSIONS = []


def gstr2bq_available_date(quarter_end_period):
    """GSTR-2BQ for the quarter is generated on the 14th of the month following
    quarter-end (portal guidance). QRMP taxpayers have no monthly GSTR-2B in M1/M2."""
    y, m = map(int, quarter_end_period.split("-"))
    return date(y + (m == 12), (m % 12) + 1, 14).isoformat()


def quarterly_obligations(period, is_qrmp=False, state_code=""):
    """Distinct QRMP obligations per month of the quarter (R4 s.3)."""
    y, m = map(int, period.split("-"))
    sched = filing_schedule(period, is_qrmp, state_code)
    if not is_qrmp:
        return [{"kind": "monthly_return", "period": period, "gstr1_due": sched["gstr1_due"],
                 "gstr3b_due": sched["gstr3b_due"]}]
    month_in_quarter = (m - 1) % 3 + 1
    if month_in_quarter in (1, 2):
        return [{"kind": "pmt06_payment", "period": period, "due": sched["pmt06_due"]},
                {"kind": "iff_optional_upload", "period": period, "due": sched["invoice_upload_due"]}]
    return [{"kind": "quarterly_return_preparation", "period": period,
             "gstr1_due": sched["gstr1_due"], "gstr3b_due": sched["gstr3b_due"]},
            {"kind": "gstr2bq_ingestion", "period": period,
             "available_on": gstr2bq_available_date(sched["quarter_end_period"])}]


def aggregate_line_rows(rows):
    """Invoice-level rows pass through. Line-level rows (source_level=line) are
    summed per (GSTIN, invoice, doc_type) into one invoice-level record so a
    multi-line invoice is matched once, deterministically."""
    out, groups = [], {}
    for r in rows:
        if str(r.get("source_level") or "").strip().lower() == "line":
            k = match_key(r)
            if k not in groups:
                g = dict(r)
                for f in ("taxable", "cgst", "sgst", "igst", "cess", "total"):
                    g[f] = D(r.get(f))
                groups[k] = g
            else:
                g = groups[k]
                for f in ("taxable", "cgst", "sgst", "igst", "cess", "total"):
                    g[f] = D(g.get(f)) + D(r.get(f))
        else:
            out.append(r)
    for g in groups.values():
        g = dict(g)
        for f in ("taxable", "cgst", "sgst", "igst", "cess", "total"):
            g[f] = str(q(D(g.get(f))))
        out.append(g)
    return out


def filing_schedule(period, is_qrmp=False, state_code=""):
    """Statutory due dates (R3 corrected calendar, rule-set GST-RULES-2026.1).
    Monthly filers: GSTR-1 11th, GSTR-3B 20th of following month.
    QRMP taxpayers: quarterly GSTR-1 on the 13th of the month after quarter-end;
    quarterly GSTR-3B on the 22nd (Category X states) or 24th (Category Y) by
    state of registration; monthly PMT-06 tax payment on the 25th of the month
    following the tax period; IFF invoice upload on the 13th. Quarters:
    Apr-Jun, Jul-Sep, Oct-Dec, Jan-Mar. Unknown state defaults to Category Y
    (24th) and says so in the output - never silently assumes 25th."""
    y, m = map(int, period.split("-"))
    nxt = date(y + (m == 12), (m % 12) + 1, 1)
    if not is_qrmp:
        return {"period": period, "filing_type": "monthly",
                "gstr1_due": date(nxt.year, nxt.month, 11).isoformat(),
                "gstr3b_due": date(nxt.year, nxt.month, 20).isoformat(),
                "pmt06_due": None, "invoice_upload_due": None,
                "calendar_rule_version": RULE_SET_VERSION}
    q_end_month = ((m - 1) // 3 + 1) * 3
    after_q_y, after_q_m = y + (q_end_month == 12), (q_end_month % 12) + 1
    sc = str(state_code or "").strip()
    if sc in QRMP_3B_CATEGORY_X:
        day3b, category = 22, "X"
    elif sc:
        day3b, category = 24, "Y"
    else:
        day3b, category = 24, "unknown_default_Y"
    # effective-dated statutory extensions override the default day within their window
    for ext in CALENDAR_EXTENSIONS:
        if ext.get("effective_from", "") <= period <= ext.get("effective_to", "9999-12"):
            if ext.get("state_code", "*") in ("*", sc):
                if ext.get("gstr3b_day"):
                    day3b = int(ext["gstr3b_day"])
    return {"period": period, "filing_type": "qrmp_quarterly", "state_code": sc,
            "state_category": category,
            "quarter_end_period": f"{y:04d}-{q_end_month:02d}",
            "gstr1_due": date(after_q_y, after_q_m, 13).isoformat(),
            "gstr3b_due": date(after_q_y, after_q_m, day3b).isoformat(),
            "pmt06_due": date(nxt.year, nxt.month, 25).isoformat(),
            "invoice_upload_due": date(nxt.year, nxt.month, 13).isoformat(),
            "calendar_rule_version": RULE_SET_VERSION}


def _parse_invoice_date(v):
    from datetime import datetime as _dt
    s = str(v or "").strip()
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%Y/%m/%d"):
        try:
            return _dt.strptime(s, fmt).date()
        except Exception:
            continue
    return None


def s16_deadline(invoice_date_str, annual_return_dates=None):
    """Section 16(4) deadline: 30 November following the invoice's financial
    year, or the annual return furnishing date for that FY, whichever is earlier.
    Returns (deadline_date, fy_start_year) or (None, None) if date unparseable."""
    d = _parse_invoice_date(invoice_date_str)
    if d is None:
        return None, None
    fy_start = d.year if d.month >= 4 else d.year - 1
    deadline = date(fy_start + 1, 11, 30)
    if annual_return_dates:
        filed_raw = annual_return_dates.get(fy_start) or annual_return_dates.get(str(fy_start))
        filed = _parse_invoice_date(filed_raw) if filed_raw else None
        if filed and filed < deadline:
            deadline = filed
    return deadline, fy_start


# Section 16(5) (CGST Act, inserted by Finance (No.2) Act 2024 s.118 w.e.f.
# 01-07-2017): notwithstanding s.16(4), ITC on invoices/debit notes pertaining
# to FY2017-18, 2018-19, 2019-20 or 2020-21 may be taken in any s.39 return
# FILED UP TO 30 November 2021. This is a statutory eligibility rule: it does
# not depend on any product evidence document (the CA approval gate at filing
# remains the internal control, recorded separately).
S16_5_FYS = {2017, 2018, 2019, 2020}
S16_5_CLAIM_BY = date(2021, 11, 30)


def _add_days(d, n):
    from datetime import timedelta as _td
    return d + _td(days=n)


def _add_months_to_date(d, months):
    import calendar as _cal
    total = d.year * 12 + (d.month - 1) + int(months)
    y, m0 = divmod(total, 12)
    m = m0 + 1
    return date(y, m, min(d.day, _cal.monthrange(y, m)[1]))


def _parse_claim_period(v):
    """Canonical claim-period syntax YYYY-MM with a valid month (corrective §6).
    Suffixes, padding variants and malformed values are rejected, never trimmed."""
    import re as _re
    s = str(v or "")
    if not _re.fullmatch(r"\d{4}-\d{2}", s):
        return None
    y, m = int(s[:4]), int(s[5:7])
    if not (1 <= m <= 12):
        return None
    return y, m


def s16_evaluation_date(return_filing_date=None, claim_period=None, books=None,
                        is_qrmp=False, buyer_state=""):
    """Explicit return-filing/evaluation date for the s.16 time-limit test.

    Priority: (1) the ACTUAL s.39 return filing date when supplied (filing-time
    re-evaluation); (2) the INTENDED statutory GSTR-3B due date for the claim
    period (monthly 20th of next month; QRMP quarter-end 22nd/24th by state) —
    an explicit modelled filing date, never the tax-period end; (3) fail
    closed (None, basis='unavailable_fail_closed') when neither exists or the
    supplied date is unparseable. Returns (date_or_None, basis)."""
    if return_filing_date:
        d = _parse_invoice_date(return_filing_date)
        return (d, "actual_return_filing_date") if d else (None, "unavailable_fail_closed")
    if claim_period not in (None, "") and _parse_claim_period(claim_period) is None:
        return None, "unavailable_fail_closed"  # malformed supplied period: never trimmed/accepted
    period = str(claim_period or "") or None
    if not period and books:
        months = [str(r.get("date") or "")[:7] for r in books if str(r.get("date") or "")[:4].isdigit()]
        period = max(months) if months else None
    if period:
        try:
            due = filing_schedule(period, is_qrmp, buyer_state)["gstr3b_due"]
            d = _parse_invoice_date(due)
            if d:
                return d, "intended_statutory_due_date"
        except Exception:
            pass
    return None, "unavailable_fail_closed"


def reconcile(books, portal, buyer_state="", recipient_gstin="", tolerance=TOLERANCE,
              prior_period_keys=None, prior_book_keys=None, prior_claimed_keys=None,
              prior_portal_keys=None, verified_evidence_keys=None, resolved_blockers=None,
              rcm_verified_keys=None, import_boe_keys=None, import_igst_keys=None, isd_verified_keys=None,
              claim_period=None, annual_return_dates=None, return_filing_date=None, is_qrmp=False,
              filing_date_basis=None,
              cancellation_order_date=None, cancellation_effective_date=None, revocation_order_date=None,
              s16_exception_keys=None):
    """Returns (results, exceptions, summary). Pure & deterministic, order-independent.
    prior_claimed_keys: match_key()s whose ITC was already claimed+approved/filed in
    an earlier period (hard duplicate). prior_book_keys: earlier-period book entries
    not claimed (warning). prior_portal_keys: earlier GSTR-2B appearances alone NEVER
    block (a portal appearance is not a claim). verified_evidence_keys: match_keys
    with server-verified evidence documents bound (import/ISD verified amounts)."""
    tol = D(tolerance)
    # Section 16 time-limit evaluation date (R10 corrective §2): explicit actual
    # filing date if supplied, else the intended statutory GSTR-3B due date for
    # the claim period, else fail closed. The tax-period END is never used.
    _claim_date, _filing_basis = s16_evaluation_date(
        return_filing_date, claim_period, books, is_qrmp=is_qrmp, buyer_state=buyer_state)
    if filing_date_basis and _claim_date is not None:
        _filing_basis = filing_date_basis
    # Actual RETURN period interval for s.16(6) (corrective §3): monthly filers
    # claim by calendar month; QRMP filers file GSTR-3B QUARTERLY (M3 job), so
    # the return period is the whole quarter containing the claim month.
    # Missing/malformed period -> (None, None) -> fail closed in 16(6).
    _claim_period_start = None
    _claim_period_end = None
    _cp_parsed = _parse_claim_period(claim_period) if claim_period not in (None, "") else None
    if _cp_parsed is not None:
        try:
            _cy2, _cm2 = _cp_parsed
            if is_qrmp:
                _qm = ((_cm2 - 1) // 3) * 3 + 1
                _claim_period_start = date(_cy2, _qm, 1)
                _claim_period_end = _add_days(_add_months_to_date(_claim_period_start, 3), -1)
            else:
                _claim_period_start = date(_cy2, _cm2, 1)
                _claim_period_end = _add_days(_add_months_to_date(_claim_period_start, 1), -1)
        except Exception:
            _claim_period_start = None
            _claim_period_end = None
    prior_claimed_keys = set(prior_claimed_keys or set()) | set(prior_period_keys or set())
    prior_book_keys = set(prior_book_keys or set())
    prior_portal_keys = set(prior_portal_keys or set())  # informational only - never a blocker
    verified_evidence_keys = set(verified_evidence_keys or set())
    # R7: resolved blockers are EXACT raw-invoice identities:
    # {(exception_type, supplier_gstin, raw_invoice_no_exact, doc_type)} - a group-level
    # normalised key must never authorise a different raw invoice.
    resolved_blockers = set(resolved_blockers or set())
    rcm_verified_keys = set(rcm_verified_keys or set())
    # R10 WS4: NO generic fallback. Only purpose-specific verified sets may satisfy
    # import/ISD gates - verified_evidence_keys is accepted for signature
    # compatibility but deliberately has no eligibility effect.
    import_boe_keys = set(import_boe_keys or set())
    import_igst_keys = set(import_igst_keys or set())
    isd_verified_keys = set(isd_verified_keys or set())
    books = aggregate_line_rows(list(books))
    portal = aggregate_line_rows(list(portal))
    # Gate 6 tracked regimes (per run, INV rows): receipt/payment enforcement
    # activates when the purchase register actually carries receipt/payment
    # tracking for this job. Untracked legacy datasets are labelled
    # NOT_TRACKED in per-invoice provenance + summary counts (never silent).
    _receipt_tracked = any(norm_doc_type(b) == DOC_INV and (str(b.get("receipt_status") or "").strip() or str(b.get("receipt_value") or "").strip()) for b in books)
    _payment_tracked = any(norm_doc_type(b) == DOC_INV and (str(b.get("paid_amount") or "").strip() or str(b.get("paid_date") or "").strip() or truthy(b.get("payment_deemed_paid"))) for b in books)
    _rule37_reversal_total = Decimal("0")
    _receipt_untracked_count = 0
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
    layer_totals = {"potential": Decimal("0"), "evidence_verified": Decimal("0"), "claim_ready": Decimal("0")}

    def _eligibility_decision(blockers, key, channel, potential, verified, raw_invoice=""):
        """Unified eligibility gate (R5 WS1 / R6 WS1): one deterministic decision for
        every channel, driven by EXPLICIT per-row blockers (R6 fix: global pre-loop
        exceptions such as norm collisions are recorded explicitly per row, not via
        exception-list slicing). Verified evidence NEVER overrides a blocker:
        claim-ready requires the verified amount AND an empty blocker set.
        Severity (info/medium/high) is presentation only - blockers are blockers."""
        uniq = sorted({b for b in blockers if (b, key[0], raw_invoice, key[2]) not in resolved_blockers})
        ready = verified if not uniq else Decimal("0")
        return ({"channel": channel, "blockers": uniq,
                 "potential_amount": str(q(potential)), "evidence_verified_amount": str(q(verified)),
                 "claim_ready_amount": str(q(ready)), "rule_version": RULE_SET_VERSION}, ready)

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
               "category_unknown": Decimal("0"), "rcm_conditional": Decimal("0"), "itc_unavailable": Decimal("0"),
               "itc_rejected": Decimal("0"), "ims_rejected": Decimal("0"), "reversals": Decimal("0"),
               "invalid": Decimal("0"), "duplicate": Decimal("0"), "import_itc": Decimal("0"),
               "isd_itc": Decimal("0"), "import_verified": Decimal("0"), "isd_verified": Decimal("0"),
               "blocked_credits": Decimal("0"), "per_head_mismatch": Decimal("0")}

    # --- R3: validate the PORTAL dataset independently (never trust it blindly) ---
    invalid_portal_keys = set()
    for p in portal:
        for code, reason in validate_row(p, buyer_state, recipient_gstin):
            if code == "RATE_MISMATCH":
                continue  # portal-stated rate anomalies surface as TAX_MISMATCH/per-head findings, not malformed-row invalidation
            invalid_portal_keys.add(match_key(p))
            exc(f"PORTAL_{code}", "high", p,
                f"Portal (GSTR-2B) row {p.get('invoice_no')} failed validation: {reason}",
                "Obtain a corrected GSTR-2B download; do not claim ITC against a malformed portal row.",
                "staff", True, f"gstr2b:{p.get('invoice_no')} code={code}")
    # --- R3: duplicate portal records are ambiguous - never silently pick the first ---
    dup_portal_keys = {k for k, v in portal_by_key.items() if len(v) > 1}
    for k in sorted(dup_portal_keys):
        p0 = portal_by_key[k][0]
        exc("DUPLICATE_PORTAL_RECORD", "high", p0,
            f"GSTR-2B contains {len(portal_by_key[k])} records for {p0.get('invoice_no')} ({k[0]}); matching is ambiguous.",
            "Regenerate GSTR-2B and resolve duplicate portal rows before claiming.", "staff", True,
            f"gstr2b:{p0.get('invoice_no')} count={len(portal_by_key[k])}")
    # --- R3: invoice-number normalisation collisions (distinct raws -> same key) ---
    norm_groups = {}
    for b in books:
        norm_groups.setdefault((key0 := ((b.get("supplier_gstin") or "").strip().upper(),
                                         normalize_invoice_no(b.get("invoice_no")), norm_doc_type(b))), set()).add((b.get("invoice_no") or "").strip())
    collision_keys = set()
    for k in sorted(norm_groups):
        raws = norm_groups[k]
        if len(raws) > 1:
            collision_keys.add(k)
            # deterministic sample independent of upload order (R8 WS4)
            sample = min((b for b in books if match_key(b) == k),
                         key=lambda r: ((r.get("invoice_no") or "").strip(), D(r.get("taxable") or 0), tax_of(r)))
            exc("INVOICE_NORM_COLLISION", "medium", sample,
                f"Distinct invoice numbers {sorted(raws)} normalise to the same key ({k[1]}); matching may collide.",
                "CA to confirm these are the same document family before matching.", "staff", False,
                f"books:{sorted(raws)} normalized={k[1]}")
    # deterministic, input-order-independent processing (raw invoice breaks ties)
    books = sorted(books, key=lambda r: (match_key(r), (r.get("invoice_no") or "").strip(),
                                         D(r.get("taxable") or 0), tax_of(r), D(r.get("total") or 0)))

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
                            "blockers": [],
                            "eligibility": {"channel": doc, "blockers": [],
                                            "potential_amount": "0.00", "evidence_verified_amount": "0.00",
                                            "claim_ready_amount": "0.00", "rule_version": RULE_SET_VERSION},
                            "evidence": f"superseded by amendment referencing {b.get('invoice_no')}"})
            continue
        exc_start = len(exceptions)
        row_potential = Decimal("0")
        row_verified = Decimal("0")
        row_blockers = []
        def blk(code):
            if code not in row_blockers:
                row_blockers.append(code)
        if key in collision_keys:
            blk("INVOICE_NORM_COLLISION")

        seen[key] = seen.get(key, 0) + 1
        verrors = validate_row(b, buyer_state, recipient_gstin)
        p_list = portal_by_key.get(key, [])
        p = p_list[0] if p_list else None
        if key in dup_portal_keys:
            p = None  # ambiguous: never silently match against the first portal record
        status = "MATCHED" if doc == DOC_INV else ("MATCHED_CN" if doc == DOC_CN else "MATCHED_DN")

        if truthy(b.get("is_amendment")) or (b.get("amends_invoice_no") or "").strip():
            amends = (b.get("amends_invoice_no") or "").strip()
            if not amends or not (b.get("original_invoice_date") or "").strip():
                exc("INCOMPLETE_ORIGINAL_REFERENCE", "high", b,
                    f"Amendment {b.get('invoice_no')} lacks a complete original reference (original number and date are both required).",
                    "Supply original invoice number and date; amendments cannot be evaluated on partial references.",
                    "staff", True, f"books:{b.get('invoice_no')} amends={amends or 'MISSING'} original_date=MISSING")
                blk("INCOMPLETE_ORIGINAL_REFERENCE")
                if status.startswith("MATCHED"):
                    status = "INCOMPLETE_ORIGINAL_REFERENCE"
            elif amends and ((b.get("supplier_gstin") or "").strip().upper(),
                           normalize_invoice_no(amends)) not in books_inv_keys:
                exc("AMENDMENT_WITHOUT_ORIGINAL", "high", b,
                    f"Amendment for {b.get('invoice_no')} references original {amends} which is not in the purchase register.",
                    "Obtain the original invoice; an amendment cannot be evaluated alone.", "staff", True,
                    f"books:{b.get('invoice_no')} amends={amends} original:absent")
                blk("AMENDMENT_WITHOUT_ORIGINAL"); status = "AMENDMENT_WITHOUT_ORIGINAL"

        if doc in (DOC_CN, DOC_DN):
            orig = (b.get("original_invoice_no") or "").strip()
            if not orig or not (b.get("original_invoice_date") or "").strip():
                exc("INCOMPLETE_ORIGINAL_REFERENCE", "high", b,
                    f"{'Credit' if doc == DOC_CN else 'Debit'} note {b.get('invoice_no')} lacks a complete original reference (original number and date required).",
                    "Supply original invoice number and date for the note.", "staff", True,
                    f"books:{b.get('invoice_no')} original={orig or 'MISSING'} original_date=MISSING")
                blk("INCOMPLETE_ORIGINAL_REFERENCE")
                if status.startswith("MATCHED"):
                    status = "INCOMPLETE_ORIGINAL_REFERENCE"
            elif orig and ((b.get("supplier_gstin") or "").strip().upper(),
                         normalize_invoice_no(orig)) not in books_inv_keys:
                exc("NOTE_WITHOUT_ORIGINAL", "high", b,
                    f"{'Credit' if doc == DOC_CN else 'Debit'} note {b.get('invoice_no')} references original {orig} not in books.",
                    "Link the note to its original invoice or remove it from this period.", "staff", True,
                    f"books:{b.get('invoice_no')} original={orig} :absent")
                blk("NOTE_WITHOUT_ORIGINAL")
                if status.startswith("MATCHED"):
                    status = "NOTE_WITHOUT_ORIGINAL"

        if seen[key] > 1:
            blk("DUPLICATE_INVOICE"); status = "DUPLICATE_INVOICE"
            exc(status, "high", b,
                f"{doc} {b.get('invoice_no')} from {b.get('supplier_name')} appears more than once in the purchase register.",
                "Confirm with supplier / remove duplicate entry before claiming ITC twice.", "client", True,
                f"books:{b.get('invoice_no')} occurrence={seen[key]}")
            buckets["duplicate"] += abs(s_tax)
        elif key in prior_claimed_keys:
            blk("DUPLICATE_CROSS_PERIOD"); status = "DUPLICATE_CROSS_PERIOD"
            exc(status, "high", b,
                f"{doc} {b.get('invoice_no')} was already claimed in an earlier period for this client (claimed-ITC duplicate).",
                "Verify period; remove from the wrong period before claiming ITC again.", "staff", True,
                f"books:{b.get('invoice_no')} in prior_claimed_keys")
            buckets["duplicate"] += abs(s_tax)
        elif key in prior_book_keys:
            blk("CROSS_PERIOD_BOOK_REPEAT")
            exc("CROSS_PERIOD_BOOK_REPEAT", "medium", b,
                f"{doc} {b.get('invoice_no')} also appears in earlier-period books (not previously claimed); excluded from eligible ITC this period pending CA review.",
                "CA to confirm correct period; do not claim in both periods.", "staff", True,
                f"books:{b.get('invoice_no')} in prior_book_keys")
            if status.startswith("MATCHED"):
                status = "CROSS_PERIOD_REPEAT"
            buckets["duplicate"] += abs(s_tax)

        # Section 16(4)/(5)/(6) time limit (R10 corrective §2) - evaluated per
        # invoice against the explicit return-filing/evaluation date:
        #  16(4): filing on/before 30 Nov following the invoice FY, or the
        #         relevant annual return furnishing date, whichever is earlier.
        #  16(5): FY2017-18..2020-21 invoices/debit notes in a s.39 return filed
        #         up to 2021-11-30 (statutory; no evidence document required).
        #  16(6): availment not restricted under 16(4) on the cancellation ORDER
        #         date, and filing within (i) the 16(4) deadline or (ii) 30 days
        #         after the revocation ORDER date for the cancellation-to-
        #         revocation period return — whichever is later; evidenced +
        #         CA-reviewed S16_EXCEPTION key required (product control).
        _s16_exc_applied = False
        _s16_prov = {"filing_date_basis": _filing_basis,
                     "filing_date": _claim_date.isoformat() if _claim_date else None}
        if doc == DOC_CN:
            # Section 16(4) restricts invoices/debit notes; a credit note's
            # reduction is not time-gated (only its missing/unparseable date is).
            _s16_prov["cn_exempt_from_s16_time_gate"] = True
        _ideadline, _fy = s16_deadline(b.get("date"), annual_return_dates)
        if _ideadline is not None:
            _s16_prov["s16_4_deadline"] = _ideadline.isoformat()
            _s16_prov["invoice_fy_start"] = _fy
        if _ideadline is None:
            blk("ITC_TIME_LIMIT_REVIEW")
            exc("ITC_TIME_LIMIT_REVIEW", "high", b,
                "Invoice date is missing/unparseable; Section 16(4) time-limit eligibility cannot be established.",
                "CA to record a valid invoice date; time-expired ITC requires Section 16(5)/(6) evaluation.", "ca", True,
                f"books:{b.get('invoice_no')} date={b.get('date','MISSING')} rule={RULE_SET_VERSION} s16(4)")
        elif _claim_date is None and doc != DOC_CN:
            blk("ITC_TIME_LIMIT_REVIEW")
            exc("ITC_TIME_LIMIT_REVIEW", "high", b,
                "No return filing/evaluation date is available; Section 16(4) eligibility fails closed rather than assuming the tax-period end is the filing date.",
                "CA to supply the actual/intended GSTR-3B filing date for this claim.", "ca", True,
                f"books:{b.get('invoice_no')} deadline={_ideadline.isoformat()} fy={_fy} filing_date=UNAVAILABLE rule={RULE_SET_VERSION} s16(4)")
        elif _claim_date is not None and _claim_date > _ideadline and doc != DOC_CN:
            _ok16 = False
            _mode16 = None
            if _fy in S16_5_FYS and _claim_date <= S16_5_CLAIM_BY:
                _ok16 = True
                _mode16 = "s16_5_statutory_window"
            else:
                _ord = _parse_invoice_date(cancellation_order_date)
                _eff = _parse_invoice_date(cancellation_effective_date) or _ord
                _rev = _parse_invoice_date(revocation_order_date)
                _invd = _parse_invoice_date(b.get("date"))
                _not_restricted = bool(_ord and _ord <= _ideadline)
                _w_ii_end = _add_days(_rev, 30) if _rev else None
                # Exact statutory period test (no fixed-day proxy): the invoice
                # must pertain to the period from the effective cancellation date
                # through the revocation ORDER date (s.16(6)(ii)), the claim
                # return period must overlap that span, and the return must be
                # filed within 30 days after the revocation order date.
                _invoice_in_period = bool(_eff and _rev and _invd and _eff <= _invd <= _rev)
                # Fail closed (corrective §4): a missing/malformed claim period can
                # NEVER satisfy the period-overlap test by default.
                _period_overlaps = False
                if _claim_period_start is not None and _claim_period_end is not None and _eff and _rev:
                    _period_overlaps = _claim_period_start <= _rev and _claim_period_end >= _eff
                _in_w_ii = bool(_rev and _invoice_in_period and _period_overlaps
                                and _rev <= _claim_date <= _w_ii_end)
                _s16_prov.update({
                    "cancellation_order_date": _ord.isoformat() if _ord else None,
                    "cancellation_effective_date": _eff.isoformat() if _eff else None,
                    "revocation_order_date": _rev.isoformat() if _rev else None,
                    "not_restricted_on_cancellation_order_date": _not_restricted,
                    "invoice_in_cancellation_period": _invoice_in_period,
                    "claim_period_overlaps_cancellation_period": _period_overlaps,
                    "revocation_window_end": _w_ii_end.isoformat() if _w_ii_end else None,
                    "s16_exception_evidenced_and_ca_reviewed": key in (s16_exception_keys or set()),
                })
                if _not_restricted and _in_w_ii and key in (s16_exception_keys or set()):
                    _ok16 = True
                    _mode16 = "s16_6_revocation_window"
            if _ok16:
                _s16_exc_applied = True
                _s16_prov["exception_applied"] = _mode16
            else:
                blk("ITC_TIME_LIMIT_REVIEW")
                exc("ITC_TIME_LIMIT_REVIEW", "high", b,
                    f"Invoice dated {b.get('date')} (FY {_fy}-{str(_fy+1)[2:]}) is beyond the Section 16(4) deadline {_ideadline.isoformat()} for the return filing/evaluation date {_claim_date.isoformat()} (basis={_filing_basis}); neither the Section 16(5) window (FY2017-18..2020-21, filed up to 2021-11-30) nor an evidenced Section 16(6) cancellation/revocation window applies.",
                    "CA to evaluate Section 16(5)/(6) relief on the statutory dates with evidence; do not claim silently.", "ca", True,
                    f"books:{b.get('invoice_no')} deadline={_ideadline.isoformat()} fy={_fy} filing_date={_claim_date.isoformat()} basis={_filing_basis} rule={RULE_SET_VERSION} s16(4)/(5)/(6)")

        for code, reason in verrors:
            blk(code)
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
        if truthy(b.get("blocked_credit_flag")) and (truthy(b.get("import_flag")) or truthy(b.get("isd_flag"))):
            _classified = all((b.get(f) or "").strip() for f in ("blocked_category", "blocked_source", "blocked_rule_version", "blocked_reviewer"))
            blk("BLOCKED_CREDIT_175" if _classified else "BLOCKED_CREDIT_UNCLASSIFIED")
            exc("BLOCKED_CREDIT_175" if _classified else "BLOCKED_CREDIT_UNCLASSIFIED", "high", b,
                f"Invoice {b.get('invoice_no')} carries a blocked-credit flag (classified={_classified}); excluded from claim-ready regardless of channel evidence.",
                "CA to confirm blocked-credit treatment with evidence.", "ca", True,
                f"books:{b.get('invoice_no')} blocked_credit_flag=Y channel={'import' if truthy(b.get('import_flag')) else 'isd'}")
            buckets["blocked_credits"] += abs(s_tax)
        if truthy(b.get("import_flag")):
            if status in ("MATCHED", "MATCHED_CN", "MATCHED_DN"):
                status = "IMPORT_ITC"
            buckets["import_itc"] += s_tax
            _imp_verified = Decimal("0")
            if not (b.get("boe_no") or "").strip() or not (b.get("import_igst_ref") or "").strip():
                exc("IMPORT_EVIDENCE_MISSING", "high", b,
                    f"Import {b.get('invoice_no')}: bill-of-entry number and IGST payment reference are required evidence.",
                    "Attach BoE + IGST payment evidence before any import-ITC claim.", "ca", True,
                    f"books:{b.get('invoice_no')} boe={b.get('boe_no','MISSING')} igst_ref=MISSING")
                blk("IMPORT_EVIDENCE_MISSING")
                if status == "IMPORT_ITC":
                    status = "IMPORT_EVIDENCE_MISSING"
            elif key not in import_boe_keys or key not in import_igst_keys:
                # R9 WS2: BOTH the BoE and the IGST payment document are required,
                # purpose-bound and verified. Neither alone is sufficient.
                _missing = ("BoE" if key not in import_boe_keys else "") + (" + IGST payment" if key not in import_igst_keys else "")
                exc("IMPORT_EVIDENCE_UNVERIFIED", "high", b,
                    f"Import {b.get('invoice_no')}: verified purpose-specific evidence missing ({_missing.strip()}); typed references are reported amounts, not proof. Amount stays in ITC at risk.",
                    "Upload BoE and IGST payment documents bound to this invoice and get them verified before claim.", "ca", True,
                    f"books:{b.get('invoice_no')} boe={b.get('boe_no')} boe_verified={key in import_boe_keys} igst_verified={key in import_igst_keys}")
                blk("IMPORT_EVIDENCE_UNVERIFIED")
                if status == "IMPORT_ITC":
                    status = "IMPORT_UNVERIFIED"
            else:
                _imp_verified = s_tax  # evidence-verified layer (claim-ready still gated on common blockers)
            buckets["import_verified"] += _imp_verified
            exc("IMPORT_ITC_CHANNEL", "info", b,
                f"Import invoice {b.get('invoice_no')}: IGST via bill of entry (tax Rs {s_tax}), claimed outside GSTR-2B matching.",
                "CA to verify BoE IGST payment evidence before claim.", "ca", False,
                f"books:{b.get('invoice_no')} import")
            _imp_receipt_prov, _imp_rfrac = None, Decimal("1")
            if doc == DOC_INV and _receipt_tracked:
                _ra = receipt_assessment(b)
                _imp_receipt_prov = {"tracked": True, "status": _ra["status"], "fraction": str(_ra["fraction"])}
                if _ra["status"] == "partial":
                    blk("RECEIPT_PARTIAL"); _imp_rfrac = _ra["fraction"]
                    exc("RECEIPT_PARTIAL", "high", b,
                        f"Goods/services for {b.get('invoice_no')} received only in part (Rs {q(abs(D(b.get('receipt_value') or 0)))} of taxable Rs {q(abs(D(b.get('taxable') or 0)))}); claim-ready limited to the received fraction (Section 16(2)(b), lots proviso).",
                        "Record complete receipt incl. final lot to claim the balance.", "staff", True,
                        f"books:{b.get('invoice_no')} receipt=partial fraction={_ra['fraction']} s16(2)(b)")
                elif _ra["status"] != "received":
                    _code = "RECEIPT_PARTIAL_UNQUANTIFIED" if _ra["status"] == "partial_unquantified" else "RECEIPT_NOT_EVIDENCED"
                    blk(_code)
                    exc(_code, "high", b,
                        f"Receipt of goods/services for {b.get('invoice_no')} is not evidenced (receipt_status={_ra['status']}); Section 16(2)(b) blocks claim-readiness.",
                        "Record goods/services receipt evidence before claiming.", "staff", True,
                        f"books:{b.get('invoice_no')} receipt={_ra['status']} s16(2)(b)")
            _dec, _ready = _eligibility_decision(row_blockers, key, "import", s_tax, _imp_verified, (b.get("invoice_no") or "").strip())
            if doc == DOC_INV and _dec["blockers"] and set(_dec["blockers"]) <= {"RECEIPT_PARTIAL"}:
                _ready = q(_imp_verified * _imp_rfrac)
                _dec["claim_ready_amount"] = str(q(_ready)); _dec["proportional_gate"] = True
            if _imp_receipt_prov is not None:
                _dec["receipt"] = _imp_receipt_prov
            if doc == DOC_CN:
                _ready = _imp_verified
                _dec["claim_ready_amount"] = str(q(_ready))
                _dec["cn_reduction_always_applies"] = True
            _dec["s16"] = _s16_prov
            if _s16_exc_applied: _dec["s16_exception_applied"] = True
            layer_totals["potential"] += s_tax; layer_totals["evidence_verified"] += _imp_verified; layer_totals["claim_ready"] += _ready
            results.append({"source": "books", "status": status, "invoice_no": b.get("invoice_no", ""),
                            "supplier_gstin": b.get("supplier_gstin", ""), "supplier_name": b.get("supplier_name", ""),
                            "doc_type": doc, "taxable": str(q(s_taxable)), "tax": str(s_tax), "total": str(total_b),
                            "blockers": _dec["blockers"], "eligibility": _dec,
                            "evidence": f"books:{b.get('invoice_no')}"})
            continue
        if truthy(b.get("isd_flag")):
            if status.startswith("MATCHED"):
                status = "ISD_ITC"
            _isd_verified = Decimal("0")
            if not (b.get("isd_document_ref") or "").strip():
                exc("ISD_EVIDENCE_MISSING", "high", b,
                    f"ISD invoice {b.get('invoice_no')}: ISD document reference is required evidence.",
                    "Attach ISD distribution document before claim.", "ca", True,
                    f"books:{b.get('invoice_no')} isd_ref=MISSING")
                blk("ISD_EVIDENCE_MISSING")
                if status == "ISD_ITC":
                    status = "ISD_EVIDENCE_MISSING"
            elif key not in isd_verified_keys:
                exc("ISD_EVIDENCE_UNVERIFIED", "high", b,
                    f"ISD invoice {b.get('invoice_no')}: reference reported but no verified ISD distribution document is bound; amount stays in ITC at risk.",
                    "Upload the ISD distribution document for verification before claim.", "ca", True,
                    f"books:{b.get('invoice_no')} isd_ref={b.get('isd_document_ref')} verified_evidence:absent")
                blk("ISD_EVIDENCE_UNVERIFIED")
                if status == "ISD_ITC":
                    status = "ISD_UNVERIFIED"
            else:
                _isd_verified = s_tax
            buckets["isd_verified"] += _isd_verified
            buckets["isd_itc"] += s_tax
            _isd_receipt_prov, _isd_rfrac = None, Decimal("1")
            if doc == DOC_INV and _receipt_tracked:
                _ra = receipt_assessment(b)
                _isd_receipt_prov = {"tracked": True, "status": _ra["status"], "fraction": str(_ra["fraction"])}
                if _ra["status"] == "partial":
                    blk("RECEIPT_PARTIAL"); _isd_rfrac = _ra["fraction"]
                    exc("RECEIPT_PARTIAL", "high", b,
                        f"Goods/services for {b.get('invoice_no')} received only in part (Rs {q(abs(D(b.get('receipt_value') or 0)))} of taxable Rs {q(abs(D(b.get('taxable') or 0)))}); claim-ready limited to the received fraction (Section 16(2)(b), lots proviso).",
                        "Record complete receipt incl. final lot to claim the balance.", "staff", True,
                        f"books:{b.get('invoice_no')} receipt=partial fraction={_ra['fraction']} s16(2)(b)")
                elif _ra["status"] != "received":
                    _code = "RECEIPT_PARTIAL_UNQUANTIFIED" if _ra["status"] == "partial_unquantified" else "RECEIPT_NOT_EVIDENCED"
                    blk(_code)
                    exc(_code, "high", b,
                        f"Receipt of goods/services for {b.get('invoice_no')} is not evidenced (receipt_status={_ra['status']}); Section 16(2)(b) blocks claim-readiness.",
                        "Record goods/services receipt evidence before claiming.", "staff", True,
                        f"books:{b.get('invoice_no')} receipt={_ra['status']} s16(2)(b)")
            _dec, _ready = _eligibility_decision(row_blockers, key, "isd", s_tax, _isd_verified, (b.get("invoice_no") or "").strip())
            if doc == DOC_INV and _dec["blockers"] and set(_dec["blockers"]) <= {"RECEIPT_PARTIAL"}:
                _ready = q(_isd_verified * _isd_rfrac)
                _dec["claim_ready_amount"] = str(q(_ready)); _dec["proportional_gate"] = True
            if _isd_receipt_prov is not None:
                _dec["receipt"] = _isd_receipt_prov
            if doc == DOC_CN:
                _ready = _isd_verified
                _dec["claim_ready_amount"] = str(q(_ready))
                _dec["cn_reduction_always_applies"] = True
            _dec["s16"] = _s16_prov
            if _s16_exc_applied: _dec["s16_exception_applied"] = True
            layer_totals["potential"] += s_tax; layer_totals["evidence_verified"] += _isd_verified; layer_totals["claim_ready"] += _ready
            results.append({"source": "books", "status": status, "invoice_no": b.get("invoice_no", ""),
                            "supplier_gstin": b.get("supplier_gstin", ""), "supplier_name": b.get("supplier_name", ""),
                            "doc_type": doc, "taxable": str(q(s_taxable)), "tax": str(s_tax), "total": str(total_b),
                            "blockers": _dec["blockers"], "eligibility": _dec,
                            "evidence": f"books:{b.get('invoice_no')} isd"})
            continue

        if key in dup_portal_keys:
            blk("DUPLICATE_PORTAL_RECORD"); status = "DUPLICATE_PORTAL_RECORD"
            buckets["duplicate"] += abs(s_tax)
        elif p is None:
            blk("MISSING_IN_2B")
            if status.startswith("MATCHED"):
                status = "MISSING_IN_2B"
            exc("MISSING_IN_2B", "high", b,
                f"In purchase register (tax Rs {s_tax}) but not in GSTR-2B for this period. ITC of Rs {s_tax} is at risk.",
                "Follow up supplier; hold ITC claim until it appears in 2B or document reason.", "client", True,
                f"books:{b.get('invoice_no')} vs gstr2b:absent")
        else:
            if key in invalid_portal_keys:
                blk("PORTAL_INVALID"); status = "PORTAL_INVALID"
                buckets["invalid"] += abs(s_tax)
            p_taxable, p_tax = signed_amounts(p)
            total_p = q(abs(D(p.get("total"))) if p.get("total") not in (None, "")
                        else abs(D(p.get("taxable"))) + abs(tax_of(p)))
            taxable_same = abs(abs(D(b.get("taxable"))) - abs(D(p.get("taxable")))) <= tol
            if (abs(total_b - total_p) <= tol and abs(abs(s_tax) - abs(p_tax)) <= tol
                    and key not in invalid_portal_keys and key not in dup_portal_keys):
                row_potential = s_tax  # matched gross = potential layer (gates may still block)
            if abs(total_b - total_p) > tol and status.startswith("MATCHED") and not (taxable_same and abs(abs(s_tax) - abs(p_tax)) > tol):
                blk("AMOUNT_MISMATCH"); status = "AMOUNT_MISMATCH"
                exc(status, "high", b,
                    f"Matched but amount differs: books Rs {total_b} vs GSTR-2B Rs {total_p}.",
                    "Ask supplier for corrected invoice / credit note; claim ITC only on 2B-reported tax.", "client", True,
                    f"books:{b.get('invoice_no')}={total_b} gstr2b={total_p}")
            elif abs(abs(s_tax) - abs(p_tax)) > tol and status.startswith("MATCHED"):
                blk("TAX_MISMATCH"); status = "TAX_MISMATCH"
                exc(status, "high", b,
                    f"Matched but tax differs: books Rs {s_tax} vs GSTR-2B Rs {p_tax}.",
                    "Claim ITC as per GSTR-2B; ask supplier to rectify if books are correct.", "client", True,
                    f"books:{b.get('invoice_no')} tax books={s_tax} 2b={p_tax}")

            # portal gates: 2B category + IMS. Uncertain => conditional/ineligible, never eligible.
            cat, ims = itc_category(p), ims_state(p)
            gate_applied = False
            if truthy(b.get("blocked_credit_flag")):
                status = "BLOCKED_CREDIT_175"; gate_applied = True
                buckets["blocked_credits"] += abs(s_tax)
                _classified = all((b.get(f) or "").strip() for f in ("blocked_category", "blocked_source", "blocked_rule_version", "blocked_reviewer"))
                if _classified:
                    exc("BLOCKED_CREDIT_175", "high", b,
                        f"Invoice {b.get('invoice_no')} classified as blocked credit [{b.get('blocked_category')}] by {b.get('blocked_reviewer')} per {b.get('blocked_rule_version')} (source: {b.get('blocked_source')}); excluded from eligible ITC.",
                        "CA to confirm blocked-credit treatment with evidence.", "ca", True,
                        f"books:{b.get('invoice_no')} category={b.get('blocked_category')} rule={b.get('blocked_rule_version')}")
                else:
                    exc("BLOCKED_CREDIT_UNCLASSIFIED", "high", b,
                        f"Invoice {b.get('invoice_no')} carries a user-supplied blocked-credit flag without a complete legal classification (category/source/rule-version/reviewer). The application has NOT independently determined a Section 17(5) restriction; excluded conservatively pending CA classification.",
                        "CA to record the applicable legal category, source evidence and rule version.", "ca", True,
                        f"books:{b.get('invoice_no')} blocked_credit_flag=Y classification:incomplete")
            elif (abs(total_b - total_p) <= tol and abs(abs(s_tax) - abs(p_tax)) <= tol
                  and any(abs(abs(D(b.get(h))) - abs(D(p.get(h)))) > tol for h in ("cgst", "sgst", "igst", "cess"))):
                # equal aggregates, different head treatment (R3 s.7: never net heads away)
                blk("PER_HEAD_MISMATCH")
                exc("PER_HEAD_MISMATCH", "medium", b,
                    f"Totals agree but tax-head distribution differs: books CGST/SGST/IGST/cess "
                    f"{[str(abs(D(b.get(h)))) for h in ('cgst','sgst','igst','cess')]} vs GSTR-2B "
                    f"{[str(abs(D(p.get(h)))) for h in ('cgst','sgst','igst','cess')]}.",
                    "CA to reclassify heads; do not net off head differences.", "ca", False,
                    f"books:{b.get('invoice_no')} heads differ portal:{p.get('invoice_no')}")
                if status.startswith("MATCHED"):
                    status = "PER_HEAD_MISMATCH"; gate_applied = True
                    buckets["per_head_mismatch"] += abs(s_tax)
            if gate_applied:
                pass
            elif cat == "unavailable":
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
                buckets["category_unknown"] += abs(p_tax)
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

            if gate_applied:
                blk(status)  # category/IMS/blocked gate status is itself the blocker code
            if truthy(b.get("rcm_flag")) and not gate_applied:
                # R6: RCM requires ALL of: clean match, no material mismatch, paid flag,
                # typed reference AND a server-verified payment evidence document bound
                # to this invoice. A flag/reference string alone is never proof.
                _rcm_clean = status.startswith("MATCHED") and key not in invalid_portal_keys and key not in dup_portal_keys
                if _rcm_clean and truthy(b.get("rcm_tax_paid")) and (b.get("rcm_payment_ref") or "").strip() and key in rcm_verified_keys:
                    buckets["eligible"] += s_tax; row_verified = s_tax
                else:
                    blk("RCM_ITC_CONDITIONAL")
                    _was_matched = status.startswith("MATCHED")
                    if _was_matched:
                        status = "RCM_CONDITIONAL"
                    gate_applied = True
                    buckets["rcm_conditional"] += abs(s_tax)
                    exc("RCM_ITC_CONDITIONAL", "high", b,
                        f"Reverse-charge invoice {b.get('invoice_no')} does not meet all RCM conditions (matched status={status}, payment_ref={'present' if (b.get('rcm_payment_ref') or '').strip() else 'ABSENT'}); ITC conditional, not eligible.",
                        "Match the invoice, clear mismatches, and evidence RCM tax payment before claiming.", "client", True,
                        f"books:{b.get('invoice_no')} rcm_tax_paid={b.get('rcm_tax_paid','')} status={status}")
            elif not gate_applied and status.startswith("MATCHED"):
                buckets["eligible"] += s_tax; row_verified = s_tax

        _receipt_prov = None
        _rule37_prov = None
        _prop_frac = Decimal("1")
        if doc == DOC_INV:
            _ra = receipt_assessment(b)
            if _receipt_tracked:
                _receipt_prov = {"tracked": True, "status": _ra["status"], "fraction": str(_ra["fraction"])}
                if _ra["status"] == "partial":
                    blk("RECEIPT_PARTIAL")
                    exc("RECEIPT_PARTIAL", "high", b,
                        f"Goods/services for {b.get('invoice_no')} received only in part (Rs {q(abs(D(b.get('receipt_value') or 0)))} of taxable Rs {q(abs(D(b.get('taxable') or 0)))}); claim-ready limited to the received fraction until the last lot is received (Section 16(2)(b) and lots proviso).",
                        "Record complete receipt (GRN/service acceptance incl. final lot) to claim the balance.", "staff", True,
                        f"books:{b.get('invoice_no')} receipt=partial fraction={_ra['fraction']} s16(2)(b)")
                    _prop_frac *= _ra["fraction"]
                elif _ra["status"] != "received":
                    _code = "RECEIPT_PARTIAL_UNQUANTIFIED" if _ra["status"] == "partial_unquantified" else "RECEIPT_NOT_EVIDENCED"
                    blk(_code)
                    exc(_code, "high", b,
                        f"Receipt of goods/services for {b.get('invoice_no')} is not evidenced (receipt_status={_ra['status']}); Section 16(2)(b) blocks claim-readiness until receipt is recorded.",
                        "Record goods/services receipt evidence (GRN/service acceptance; deemed receipt per Explanation incl. Circular 241/35/2024-GST EXW handover where applicable).", "staff", True,
                        f"books:{b.get('invoice_no')} receipt={_ra['status']} s16(2)(b)")
            else:
                _receipt_prov = {"tracked": False, "status": "NOT_TRACKED"}
                _receipt_untracked_count += 1
            if not truthy(b.get("rcm_flag")):
                _r37 = rule37_assessment(b, _claim_date, total_b)
                _rule37_prov = {kk: (str(vv) if isinstance(vv, Decimal) else vv) for kk, vv in _r37.items()}
                _rule37_prov["tracked"] = _payment_tracked
                if _payment_tracked and _r37["status"] == "reversal_due" and row_verified:
                    blk("RULE37_REVERSAL")
                    _rev_amt = q(abs(row_verified) * (Decimal("1") - _r37["paid_fraction"]))
                    _rule37_reversal_total += _rev_amt
                    exc("RULE37_REVERSAL", "high", b,
                        f"ITC availed on {b.get('invoice_no')} (invoice {_r37.get('invoice_date')}, 180-day deadline {_r37.get('deadline_180d')}): Rs {_r37.get('unpaid_amount')} of value+tax remains unpaid at evaluation {_claim_date.isoformat() if _claim_date else 'UNAVAILABLE'}; proportionate ITC of Rs {_rev_amt} must be paid/reversed in GSTR-3B under Rule 37 (re-avail on subsequent payment).",
                        "Pay the supplier value+tax or reverse the proportionate ITC; record payment evidence to re-avail.", "staff", True,
                        f"books:{b.get('invoice_no')} rule37 unpaid={_r37.get('unpaid_amount')} reversal={_rev_amt} deadline180={_r37.get('deadline_180d')}")
                    _prop_frac *= _r37["paid_fraction"]
                elif _payment_tracked and _r37["status"] == "invalid_amount" and row_verified:
                    blk("RULE37_PAYMENT_DATA_INVALID")
                    exc("RULE37_PAYMENT_DATA_INVALID", "high", b,
                        f"Payment tracking data for {b.get('invoice_no')} is unparseable (paid_amount={b.get('paid_amount')!r}); the Rule 37 position cannot be evaluated (fail closed).",
                        "Correct the paid_amount recorded for this invoice.", "staff", True,
                        f"books:{b.get('invoice_no')} rule37_paid_amount_invalid")

        if doc == DOC_CN and status != "AMENDED_SUPERSEDED":
            # A credit note's reduction ALWAYS applies to potential/verified/
            # claim-ready layers; its blockers still raise exceptions and block
            # approval, but never zero the reduction (F-1).
            row_potential = s_tax
            row_verified = s_tax
        _dec, _ready = _eligibility_decision(row_blockers, key, "rcm" if truthy(b.get("rcm_flag")) else "normal",
                                             row_potential, row_verified, (b.get("invoice_no") or "").strip())
        if doc == DOC_CN and status != "AMENDED_SUPERSEDED":
            _ready = row_verified
            _dec["claim_ready_amount"] = str(q(_ready))
            _dec["cn_reduction_always_applies"] = True
        if doc == DOC_INV and _dec["blockers"] and set(_dec["blockers"]) <= {"RECEIPT_PARTIAL", "RULE37_REVERSAL"}:
            # Gate 6 proportional gates: ONLY these blockers present (post
            # resolution filtering) -> claim-ready limited to the received /
            # paid fraction. Any other blocker keeps ready at 0 (binary gate).
            _ready = q(row_verified * _prop_frac)
            _dec["claim_ready_amount"] = str(q(_ready))
            _dec["proportional_gate"] = True
        if _receipt_prov is not None:
            _dec["receipt"] = _receipt_prov
        if _rule37_prov is not None:
            _dec["rule37"] = _rule37_prov
        _dec["s16"] = _s16_prov
        if _s16_exc_applied: _dec["s16_exception_applied"] = True
        layer_totals["potential"] += row_potential
        layer_totals["evidence_verified"] += row_verified
        layer_totals["claim_ready"] += _ready
        results.append({"source": "books", "status": status, "invoice_no": b.get("invoice_no", ""),
                        "supplier_gstin": b.get("supplier_gstin", ""), "supplier_name": b.get("supplier_name", ""),
                        "doc_type": doc, "taxable": str(q(s_taxable)), "tax": str(s_tax), "total": str(total_b),
                        "blockers": _dec["blockers"], "eligibility": _dec,
                        "evidence": (f"books:{b.get('invoice_no')} vs gstr2b:{p.get('invoice_no') if p else 'absent'}"
                                     + (f" ims={ims_state(p)} itc_category={itc_category(p)}" if p else ""))})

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
    claim_ready = layer_totals["claim_ready"]  # unified gate output (normal/rcm/import/isd)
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
        # layer 4: unified eligibility gate (layer 5, ca_approved_itc, is set by server on approval)
        "itc_eligible_recommended": str(q(claim_ready)),
        "reported_amount": str(q(book_reported)),
        "potential_amount": str(q(layer_totals["potential"])),
        "evidence_verified_amount": str(q(layer_totals["evidence_verified"])),
        "claim_ready_amount": str(q(claim_ready)),
        "potential_eligibility": {k: str(q(v)) for k, v in buckets.items()},
        "itc_at_risk": str(q(book_reported - claim_ready)),
        "ca_approved_itc": None,
        "rule37_reversal_amount": str(q(_rule37_reversal_total)),
        "rule37_tracked": _payment_tracked, "receipt_tracked": _receipt_tracked,
        "receipt_not_tracked_count": _receipt_untracked_count,
        "rule_set_version": RULE_SET_VERSION, "rule_set_effective": RULE_SET_EFFECTIVE,
        "eligibility_basis": "preliminary_rule_based_potential_NOT_legal_entitlement",
        "provenance": "per-invoice evidence strings on every result; IMS/category provenance recorded per matched row",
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
