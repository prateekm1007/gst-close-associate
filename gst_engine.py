"""Deterministic GST accounting engine.

Blueprint principle: deterministic code for arithmetic, matching and tax
validation. AI (here: templated, evidence-linked drafts) only explains
exceptions and drafts client communication. No tax judgement is silently
converted into a filing - blocking exceptions gate CA approval in server.py.
"""
import re
from decimal import Decimal, ROUND_HALF_UP

TOLERANCE = Decimal("1.00")  # Rs 1 rounding tolerance, configurable per firm later

GSTIN_RE = re.compile(r"^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$")


def D(v):
    if v is None or v == "":
        return Decimal("0")
    return Decimal(str(v).replace(",", "").strip())


def q(v):
    return Decimal(v).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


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
    """Returns (valid, reason). Real 15-char GSTIN format + checksum."""
    g = (gstin or "").strip().upper()
    if not GSTIN_RE.match(g):
        return False, "GSTIN does not match 15-character format (state+PAN+entity+check digit)"
    if not (1 <= int(g[:2]) <= 38):
        return False, "GSTIN state code out of range"
    if gstin_checksum_digit(g[:14]) != g[14]:
        return False, "GSTIN checksum digit mismatch"
    return True, ""


def normalize_invoice_no(no):
    return re.sub(r"[^A-Z0-9]", "", (no or "").upper())


def head_mismatch(row, buyer_state):
    """Intra-state supply must carry CGST+SGST; inter-state must carry IGST."""
    supplier_state = (row.get("supplier_gstin") or "")[:2]
    if not supplier_state.isdigit():
        return None
    cgst, sgst, igst = D(row.get("cgst")), D(row.get("sgst")), D(row.get("igst"))
    if buyer_state and supplier_state == buyer_state:
        if igst > 0 and cgst == 0 and sgst == 0:
            return "Intra-state supply booked with IGST instead of CGST+SGST"
    elif igst == 0 and (cgst > 0 or sgst > 0):
        return "Inter-state supply booked with CGST+SGST instead of IGST"
    return None


def validate_row(row, buyer_state):
    errors = []
    ok, reason = validate_gstin(row.get("supplier_gstin", ""))
    if not ok:
        errors.append(("INVALID_GSTIN", reason))
    expected_total = D(row.get("taxable")) + D(row.get("cgst")) + D(row.get("sgst")) + D(row.get("igst"))
    invoice_total = D(row.get("total")) if row.get("total") not in (None, "") else expected_total
    if row.get("total") not in (None, "") and abs(q(expected_total) - q(invoice_total)) > TOLERANCE:
        errors.append(("ARITHMETIC_MISMATCH",
                       f"Taxable+tax (Rs {q(expected_total)}) != invoice total (Rs {q(invoice_total)})"))
    hm = head_mismatch(row, buyer_state)
    if hm:
        errors.append(("TAX_HEAD_MISMATCH", hm))
    r = row.get("gst_rate")
    if r not in (None, ""):
        implied = (D(row.get("cgst")) + D(row.get("sgst")) + D(row.get("igst")))
        if D(row.get("taxable")) > 0:
            exp_tax = q(D(row.get("taxable")) * D(r) / Decimal("100"))
            if abs(q(implied) - exp_tax) > TOLERANCE:
                errors.append(("RATE_MISMATCH", f"Tax Rs {q(implied)} != {r}% of taxable (Rs {exp_tax})"))
    return errors


MATCH_KEY_FIELDS = ("supplier_gstin", "invoice_no")


def match_key(row):
    return ((row.get("supplier_gstin") or "").strip().upper(),
            normalize_invoice_no(row.get("invoice_no")))


def reconcile(books, portal, buyer_state=""):
    """books/portal: lists of dicts. portal = GSTR-2B rows.
    Returns (results, exceptions, summary). Pure & deterministic."""
    portal_by_key = {}
    for p in portal:
        portal_by_key.setdefault(match_key(p), []).append(p)

    seen = {}
    results, exceptions = [], []

    def exc(kind, severity, row, explanation, action, owner, blocks, evidence):
        exceptions.append({
            "type": kind, "severity": severity, "invoice_no": row.get("invoice_no", ""),
            "supplier_gstin": row.get("supplier_gstin", ""), "supplier_name": row.get("supplier_name", ""),
            "explanation": explanation, "recommended_action": action, "owner": owner,
            "blocks_filing": blocks, "evidence": evidence,
            "amount": str(q(D(row.get("total")) or (D(row.get("taxable")) + D(row.get("cgst")) + D(row.get("sgst")) + D(row.get("igst"))))),
        })

    for b in books:
        key = match_key(b)
        seen[key] = seen.get(key, 0) + 1
        tax_b = q(D(b.get("cgst")) + D(b.get("sgst")) + D(b.get("igst")))
        total_b = q(D(b.get("total")) if b.get("total") not in (None, "") else D(b.get("taxable")) + tax_b)
        verrors = validate_row(b, buyer_state)
        candidates = portal_by_key.get(key, [])
        p = candidates[0] if candidates else None

        status = "MATCHED"
        if seen[key] > 1:
            status = "DUPLICATE_INVOICE"
            exc(status, "high", b,
                f"Invoice {b.get('invoice_no')} from {b.get('supplier_name')} appears more than once in the purchase register.",
                "Confirm with supplier / remove duplicate entry before claiming ITC twice.", "client", True,
                f"books:{b.get('invoice_no')}")
        for code, reason in verrors:
            if code == "INVALID_GSTIN":
                status = code
                exc(code, "high", b, f"{reason}. Supplier: {b.get('supplier_name')} ({b.get('supplier_gstin')}).",
                    "Ask supplier for correct GSTIN; do not claim ITC on this invoice until validated.", "client", True,
                    f"books:{b.get('invoice_no')}")
            elif code == "TAX_HEAD_MISMATCH":
                exc(code, "medium", b, reason + f" ({b.get('invoice_no')}).",
                    "CA to reclassify tax head in workpaper; totals unchanged.", "ca", False,
                    f"books:{b.get('invoice_no')}")
                if status == "MATCHED":
                    status = code
            else:
                exc(code, "medium", b, reason, "Correct the books entry or obtain revised invoice.", "staff", True,
                    f"books:{b.get('invoice_no')}")
                if status == "MATCHED":
                    status = code

        if p is None:
            if status == "MATCHED":
                status = "MISSING_IN_2B"
            exc("MISSING_IN_2B", "high", b,
                f"In purchase register (tax Rs {tax_b}) but not reflected in GSTR-2B for this period. ITC of Rs {tax_b} is at risk.",
                "Follow up supplier to file/upload invoice; hold ITC claim until it appears in 2B or document reason.", "client", True,
                f"books:{b.get('invoice_no')} vs gstr2b:absent")
        else:
            tax_p = q(D(p.get("cgst")) + D(p.get("sgst")) + D(p.get("igst")))
            total_p = q(D(p.get("total")) if p.get("total") not in (None, "") else D(p.get("taxable")) + tax_p)
            taxable_same = abs(D(b.get("taxable")) - D(p.get("taxable"))) <= TOLERANCE
            if abs(total_b - total_p) > TOLERANCE and status == "MATCHED" and not (taxable_same and abs(tax_b - tax_p) > TOLERANCE):
                status = "AMOUNT_MISMATCH"
                exc(status, "high", b,
                    f"Invoice matched but amount differs: books Rs {total_b} vs GSTR-2B Rs {total_p} (difference Rs {q(abs(total_b-total_p))}).",
                    "Ask supplier for corrected invoice / credit note; claim ITC only on 2B-reported tax.", "client", True,
                    f"books:{b.get('invoice_no')}={total_b} gstr2b={total_p}")
            elif abs(tax_b - tax_p) > TOLERANCE and status == "MATCHED":
                status = "TAX_MISMATCH"
                exc(status, "high", b,
                    f"Invoice matched but tax differs: books Rs {tax_b} vs GSTR-2B Rs {tax_p}.",
                    "Claim ITC as per GSTR-2B; ask supplier to rectify return if books are correct.", "client", True,
                    f"books:{b.get('invoice_no')} tax books={tax_b} 2b={tax_p}")
        results.append({"source": "books", "status": status, "invoice_no": b.get("invoice_no", ""),
                        "supplier_gstin": b.get("supplier_gstin", ""), "supplier_name": b.get("supplier_name", ""),
                        "taxable": str(q(D(b.get("taxable")))), "tax": str(tax_b), "total": str(total_b)})

    books_keys = {match_key(b) for b in books}
    for p in portal:
        if match_key(p) not in books_keys:
            tax_p = q(D(p.get("cgst")) + D(p.get("sgst")) + D(p.get("igst")))
            status = "MISSING_IN_BOOKS"
            exc(status, "medium", p,
                f"Reflected in GSTR-2B (tax Rs {tax_p}) but missing from purchase register.",
                "Record the purchase in books from GSTR-2B data or confirm it belongs to another period.", "staff", False,
                f"gstr2b:{p.get('invoice_no')} vs books:absent")
            results.append({"source": "gstr2b", "status": status, "invoice_no": p.get("invoice_no", ""),
                            "supplier_gstin": p.get("supplier_gstin", ""), "supplier_name": p.get("supplier_name", ""),
                            "taxable": str(q(D(p.get("taxable")))), "tax": str(tax_p),
                            "total": str(q(D(p.get("total")) if p.get("total") not in (None, "") else D(p.get("taxable")) + tax_p))})

    itc_books = sum(D(r["tax"]) for r in results if r["source"] == "books")
    itc_2b = sum(q(D(p.get("cgst")) + D(p.get("sgst")) + D(p.get("igst"))) for p in portal)
    eligible = sum(D(r["tax"]) for r in results if r["source"] == "books" and r["status"] == "MATCHED")
    summary = {
        "books_count": len(books), "portal_count": len(portal), "matched": sum(1 for r in results if r["status"] == "MATCHED"),
        "exceptions": len(exceptions), "blocking": sum(1 for e in exceptions if e["blocks_filing"]),
        "itc_as_per_books": str(q(itc_books)), "itc_as_per_gstr2b": str(q(itc_2b)),
        "itc_eligible_recommended": str(q(eligible)),
        "itc_at_risk": str(q(itc_books - eligible)),
    }
    summary["match_rate"] = round(100.0 * summary["matched"] / summary["books_count"], 1) if books else 100.0
    return results, exceptions, summary


# ---------- document extraction (text invoices) ----------
def extract_invoice_text(text):
    """Best-effort extraction from a pasted / OCR'd invoice text.
    Returns fields + per-field confidence so low-confidence values are flagged,
    never silently filed."""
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
    m = re.search(r"(?m)^\s*(?:supplier|seller|from)\s*[:\-]\s*(.+)$", text, re.I)
    fields["supplier_name"] = m.group(1).strip()[:80] if m else ""
    conf["supplier_name"] = 0.7 if m else 0.0
    return fields, conf
