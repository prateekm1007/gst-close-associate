"""Versioned GST import adapters (R5 WS4).

Separation of concerns: adapters PARSE authorised source formats into the
canonical internal row representation; gst_engine reconciles. Ingestion is
all-or-nothing - a parse failure quarantines (raises QuarantineError) before
any invoice row is written. Every parse stamps parser version, source format
and declared-period metadata for provenance.
"""
import csv, io, json, re

PARSER_VERSION = "gst-import-2026.1"

CANONICAL_FIELDS = ["invoice_no", "date", "supplier_gstin", "supplier_name", "taxable", "cgst", "sgst", "igst",
                    "total", "gst_rate", "cess", "doc_type", "ims_status", "itc_category", "place_of_supply",
                    "recipient_gstin", "rcm_flag", "rcm_tax_paid", "import_flag", "isd_flag", "is_amendment",
                    "amends_invoice_no", "original_invoice_no", "source_level", "ims_applicable",
                    "itc_category_applicable", "boe_no", "import_igst_ref", "isd_document_ref",
                    "blocked_credit_flag", "rcm_payment_ref", "original_invoice_date", "blocked_category",
                    "blocked_source", "blocked_rule_version", "blocked_reviewer",
                    "receipt_status", "receipt_value", "paid_amount", "paid_date", "payment_deemed_paid"]

KEY_ALIASES = {}
for _canon, _aliases in {
    "invoice_no": ("invoiceno", "invno", "invoicenumber", "docno", "documentnumber", "billno"),
    "date": ("invoicedate", "invdate", "date"),
    "supplier_gstin": ("suppliergstin", "gstin", "sellergstin", "suppliergstinno", "ctin"),
    "supplier_name": ("suppliername", "sellername", "tradername", "counterpartyname", "ctinnm"),
    "taxable": ("taxablevalue", "taxable", "assessablevalue", "taxableamt"),
    "cgst": ("cgstamt", "cgstamount", "cgst"),
    "sgst": ("sgstamt", "sgstamount", "sgst"),
    "igst": ("igstamt", "igstamount", "igst"),
    "cess": ("cessamt", "cessamount", "cess"),
    "total": ("totalinvoicevalue", "invoicevalue", "total", "value"),
    "gst_rate": ("taxrate", "gstrate", "rate"),
    "doc_type": ("doctype", "documenttype", "notetype"),
    "ims_status": ("imsstatus", "imsaction"),
    "itc_category": ("itccategory", "category"),
    "place_of_supply": ("placeofsupply", "pos"),
    "recipient_gstin": ("recipientgstin",),
    "source_level": ("sourcelevel", "level"),
    "receipt_status": ("receiptstatus", "grnstatus", "receiptstate"),
    "receipt_value": ("receiptvalue", "receivedvalue", "receivedamount", "receiptamount"),
    "paid_amount": ("paidamount", "amountpaid", "paymentamount", "paidvalue"),
    "paid_date": ("paiddate", "paymentdate"),
    "payment_deemed_paid": ("deemedpaid", "paymentdeemedpaid", "deemedpaidflag"),
}.items():
    for _a in _aliases:
        KEY_ALIASES[_a] = _canon


class QuarantineError(ValueError):
    """Unparseable/ambiguous source format. Caller quarantines; nothing ingested."""


# One schema-drift policy for every format (R8 WS4): financially material
# concepts that must never be silently discarded when unmapped.
MATERIAL_TOKENS = ("tax", "amount", "value", "gstin", "itc", "credit", "blocked",
                   "assessable", "igst", "cgst", "sgst", "cess",
                   "revers", "liabil", "eligib", "payment", "classif", "challan",
                   "boe", "isd", "rcm", "tds", "withhold", "exempt", "composition")


HARMLESS_NORMS = {"notes", "note", "remarks", "remark", "comment", "comments",
                  "internalnote", "internalnotes", "fileref", "filename", "sourcefile",
                  "createdby", "updatedby", "rowid", "srno", "slno", "sno"}


def classify_unknowns(names):
    """R10 WS4: explicit allowlist policy (replaces keyword-only detection).
    Returns (quarantine, harmless): a field is harmless ONLY if its normalised
    name is on the explicit allowlist. Every other unknown field quarantines -
    financially relevant fields can never silently disappear by token evasion."""
    quarantine, harmless = [], []
    for u in names or []:
        norm = re.sub(r"[^a-z0-9]", "", str(u).lower())
        (harmless if norm in HARMLESS_NORMS else quarantine).append(u)
    return sorted(quarantine), sorted(harmless)


def material_unknowns(names):
    # back-compat alias: now returns the quarantine list under the allowlist policy
    return classify_unknowns(names)[0]


_CANON_BY_NORM = {re.sub(r"[^a-z0-9]", "", f): f for f in CANONICAL_FIELDS}


def canon_for(norm):
    return KEY_ALIASES.get(norm) or _CANON_BY_NORM.get(norm)


def normalize_row_keys(r):
    out = {}
    for k, v in (r or {}).items():
        norm = re.sub(r"[^a-z0-9]", "", str(k).lower())
        canon = canon_for(norm)
        if canon:
            out[canon] = str(v).strip() if v is not None else ""
    return out


def sniff_format(filename, head_bytes):
    name = (filename or "").lower()
    if name.endswith(".xlsx"):
        return "excel"
    if name.endswith(".json"):
        return "json"
    if name.endswith(".csv"):
        return "csv"
    head = (head_bytes or b"").lstrip()[:1]
    if head in (b"{", b"["):
        return "json"
    if (head_bytes or b"").startswith(b"PK"):
        return "excel"
    return "unknown"


class CsvAdapter:
    name = "csv"
    version = PARSER_VERSION

    def parse(self, text):
        rdr = csv.DictReader(io.StringIO(text))
        if not rdr.fieldnames:
            raise QuarantineError("CSV must include a header row")
        # canonicalise headers (aliases like "Invoice No"/"Invoice Number" -> invoice_no);
        # ambiguous duplicate canonical headers are quarantined, never silently merged.
        canon_headers, seen = [], {}
        unknown_fields = []
        for h in rdr.fieldnames:
            norm = re.sub(r"[^a-z0-9]", "", str(h or "").lower())
            canon = canon_for(norm)
            if canon is None:
                unknown_fields.append(str(h))
                canon_headers.append(None)
                continue
            if canon in seen:
                raise QuarantineError(f"ambiguous duplicate header mapping to {canon}: {seen[canon]!r} and {h!r}")
            seen[canon] = h
            canon_headers.append(canon)
        if "invoice_no" not in seen:
            raise QuarantineError("CSV must include an invoice number column (e.g. 'Invoice No')")
        material = material_unknowns(unknown_fields)
        if material:
            raise QuarantineError(f"unmapped potentially material columns would be discarded: {material}")
        rows = []
        for r in rdr:
            if None in r and any((v or "").strip() for v in (r.get(None) or [])):
                raise QuarantineError("CSV row has extra cells beyond the header - ambiguous, refusing to discard them")
            out = {}
            for raw_h, canon in zip(rdr.fieldnames, canon_headers):
                if canon:
                    out[canon] = (r.get(raw_h) or "").strip()
            if out.get("invoice_no"):
                rows.append(out)
        return rows, {"format": "csv", "parser_version": self.version, "unknown_fields": sorted(unknown_fields)}


class JsonPortalAdapter:
    """Authorised GST portal JSON (GSTR-2B/2BQ/IMS-style nested sections such as
    b2b/cdnr/imps/docdata) plus flat row lists. Sections are flattened; the
    generation/period metadata is preserved as provenance."""
    name = "json-portal"
    version = PARSER_VERSION

    def parse(self, text):
        try:
            data = json.loads(text)
        except Exception as e:
            raise QuarantineError(f"invalid JSON: {e}")
        rows, meta = [], {"format": "json", "parser_version": self.version}
        if isinstance(data, dict):
            for k in ("generationDate", "generatedAt", "downloadDate", "period", "retPeriod", "fp"):
                if data.get(k):
                    meta[k] = str(data[k])
            if meta.get("retPeriod") or meta.get("period") or meta.get("fp"):
                meta["declared_period"] = meta.get("retPeriod") or meta.get("period") or meta.get("fp")

        unknown_raw = set()

        def _contains_invoice_like(node, budget=None):
            """Tri-state: True=invoice-like found, False=confidently none, None=could not
            determine within budget (caller must quarantine, never silently skip)."""
            if budget is None:
                budget = [300]
            if isinstance(node, dict):
                if normalize_row_keys(node).get("invoice_no"):
                    return True
                result = False
                for v in node.values():
                    budget[0] -= 1
                    if budget[0] <= 0:
                        return None
                    r = _contains_invoice_like(v, budget)
                    if r is True:
                        return True
                    if r is None:
                        result = None
                return result
            if isinstance(node, list):
                result = False
                for x in node:
                    budget[0] -= 1
                    if budget[0] <= 0:
                        return None
                    r = _contains_invoice_like(x, budget)
                    if r is True:
                        return True
                    if r is None:
                        result = None
                return result
            return False

        def walk(node, depth=0):
            # R8 WS4: recurse through wrapper lists/dicts; only stop at lists positively
            # identified as invoice rows. Over-depth or budget-exhausted ambiguous
            # content quarantines - never silently skipped (partial-import prevention).
            if depth > 5:
                if _contains_invoice_like(node) is not False:
                    raise QuarantineError("nested document exceeds depth/traversal limits with potentially invoice-like content")
                return
            if isinstance(node, list):
                dicts = [x for x in node if isinstance(x, dict)]
                has_rows = any(normalize_row_keys(d).get("invoice_no") for d in dicts)
                for item in node:
                    if isinstance(item, dict) and normalize_row_keys(item).get("invoice_no"):
                        canon = normalize_row_keys(item)
                        for rk in item.keys():
                            norm = re.sub(r"[^a-z0-9]", "", str(rk).lower())
                            if not canon_for(norm):
                                unknown_raw.add(str(rk))
                        rows.append(canon)
                    elif has_rows and isinstance(item, dict):
                        # wrapper dict inside a rows list: recurse for nested invoices
                        walk(item, depth + 1)
                    else:
                        walk(item, depth + 1)
                return
            if isinstance(node, dict):
                # wrapper-level scalar fields are provenance too: material unknowns
                # on wrappers must not be silently lost (R8 WS4)
                for kk, vv in node.items():
                    if not isinstance(vv, (dict, list)):
                        norm = re.sub(r"[^a-z0-9]", "", str(kk).lower())
                        if not canon_for(norm) and str(kk) not in ("retPeriod", "period", "fp", "generationDate", "generatedAt", "downloadDate"):
                            unknown_raw.add(str(kk))
                    walk(vv, depth + 1)
        walk(data)
        rows = [r for r in rows if r.get("invoice_no")]
        if not rows:
            raise QuarantineError("no invoice rows found in JSON document (unknown/ambiguous format)")
        # R6 WS4: duplicate invoice sections with CONFLICTING content are ambiguous -> quarantine;
        # identical duplicates are deduped (counted in provenance). Unknown material fields are
        # never silently discarded: they are recorded in meta, and tax/amount-like unknowns quarantine.
        deduped, seen_keys, dup_count = [], {}, 0
        for r in rows:
            k = (r.get("supplier_gstin", ""), r.get("invoice_no", ""), r.get("doc_type", "INV"))
            sig = json.dumps(r, sort_keys=True)
            if k in seen_keys:
                if seen_keys[k] != sig:
                    raise QuarantineError(f"conflicting duplicate invoice sections for {k}")
                dup_count += 1
                continue
            seen_keys[k] = sig
            deduped.append(r)
        meta["duplicates_deduped"] = dup_count
        meta["raw_top_level_keys"] = sorted(data.keys()) if isinstance(data, dict) else ["<array>"]
        meta["unknown_fields"] = sorted(unknown_raw)
        material = material_unknowns(sorted(unknown_raw))
        if material:
            raise QuarantineError(f"unmapped potentially material fields would be discarded: {sorted(material)}")
        return deduped, meta


class ExcelAdapter:
    name = "excel"
    version = PARSER_VERSION
    MAX_ENTRIES = 200
    MAX_ENTRY_BYTES = 10_000_000
    MAX_TOTAL_BYTES = 20_000_000
    MAX_RATIO = 100
    MAX_ROWS = 5000
    MAX_COLS = 64
    MAX_SHARED = 100000

    def parse(self, raw):
        import zipfile
        import xml.etree.ElementTree as ET
        try:
            zf = zipfile.ZipFile(io.BytesIO(raw))
        except Exception:
            raise QuarantineError("file is not a valid .xlsx (zip) workbook")
        infos = zf.infolist()
        if len(infos) > self.MAX_ENTRIES:
            zf.close(); raise QuarantineError("workbook has too many zip entries")
        total = 0
        for info in infos:
            if info.file_size > self.MAX_ENTRY_BYTES:
                zf.close(); raise QuarantineError("zip entry exceeds uncompressed size limit")
            total += info.file_size
            if info.compress_size > 0 and info.file_size > 1_000_000 and info.file_size / max(info.compress_size, 1) > self.MAX_RATIO:
                zf.close(); raise QuarantineError("zip entry expansion ratio too high (possible zip bomb)")
        if total > self.MAX_TOTAL_BYTES:
            zf.close(); raise QuarantineError("workbook uncompressed size exceeds limit")
        ns = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
        shared = []
        if "xl/sharedStrings.xml" in zf.namelist():
            try:
                root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            except Exception:
                zf.close(); raise QuarantineError("malformed shared strings table")
            for si in root.iter(f"{ns}si"):
                shared.append("".join(t.text or "" for t in si.iter(f"{ns}t")))
            if len(shared) > self.MAX_SHARED:
                zf.close(); raise QuarantineError("shared string table too large")
        sheet_name = next((n for n in zf.namelist() if n.startswith("xl/worksheets/sheet")), None)
        if not sheet_name:
            zf.close()
            raise QuarantineError("no worksheet found in workbook")
        try:
            sheet_xml = zf.read(sheet_name)
        finally:
            zf.close()  # R7: never leak the ZIP handle on success or failure paths below
        try:
            root = ET.fromstring(sheet_xml)
        except Exception:
            raise QuarantineError("malformed worksheet XML")
        # R6 WS2: map cells by their worksheet COORDINATES (r="C5"), never by XML
        # list position - sparse rows must not shift values into wrong columns.
        def col_to_idx(letters):
            n = 0
            for ch in letters:
                n = n * 26 + (ord(ch) - 64)
            return n - 1

        cells_by_coord = {}
        max_row = 0
        for row_el in root.iter(f"{ns}row"):
            for c_el in row_el.iter(f"{ns}c"):
                ref = c_el.get("r") or ""
                m = re.fullmatch(r"([A-Z]+)([0-9]+)", ref)
                if not m:
                    raise QuarantineError(f"malformed cell coordinate: {ref!r}")
                col_idx = col_to_idx(m.group(1))
                row_num = int(m.group(2))
                if col_idx >= self.MAX_COLS:
                    raise QuarantineError("worksheet exceeds column limit (64)")
                if row_num > self.MAX_ROWS:
                    raise QuarantineError("worksheet exceeds row limit (5000)")
                if (row_num, col_idx) in cells_by_coord:
                    raise QuarantineError(f"duplicate cell reference {ref}")
                t = c_el.get("t")
                v_el = c_el.find(f"{ns}v")
                is_el = c_el.find(f"{ns}is")
                f_el = c_el.find(f"{ns}f")
                if t == "s":
                    if v_el is None:
                        raise QuarantineError(f"shared-string cell {ref} has no value")
                    try:
                        idx = int(v_el.text)
                    except Exception:
                        raise QuarantineError(f"malformed shared-string index at {ref}")
                    if not (0 <= idx < len(shared)):
                        raise QuarantineError(f"shared-string index out of range at {ref}")
                    value = shared[idx]
                elif is_el is not None:
                    value = "".join(x.text or "" for x in is_el.iter(f"{ns}t"))
                elif v_el is not None:
                    value = v_el.text or ""  # cached value (also for formula cells)
                elif f_el is not None:
                    raise QuarantineError(f"formula cell {ref} has no cached value - ambiguous")
                else:
                    value = ""
                cells_by_coord[(row_num, col_idx)] = value
                max_row = max(max_row, row_num)
        if not cells_by_coord:
            raise QuarantineError("worksheet is empty")
        # header row = first row (lowest row number) whose mapped headers include invoice_no
        rows_present = sorted({rn for rn, _ in cells_by_coord})
        def canon_of(header):
            norm = re.sub(r"[^a-z0-9]", "", str(header).lower())
            return canon_for(norm)
        header_row = None
        col_canon = {}
        for rn in rows_present:
            cmap = {ci: canon_of(v) for (rnum, ci), v in cells_by_coord.items() if rnum == rn}
            if "invoice_no" in cmap.values():
                header_row, col_canon = rn, cmap
                break
        if header_row is None:
            raise QuarantineError("Excel header row must include an invoice number column")
        # duplicate canonical headers are ambiguous
        seen_canon = [c for c in col_canon.values() if c]
        if len(seen_canon) != len(set(seen_canon)):
            raise QuarantineError("duplicate canonical headers after alias mapping")
        # R7 WS4 one schema-drift policy: unknown XLSX columns are preserved in
        # provenance; unmapped financially-material columns quarantine (never dropped).
        unknown_headers = sorted({str(cells_by_coord.get((header_row, ci), "")).strip()
                                  for ci, c in col_canon.items() if c is None
                                  and str(cells_by_coord.get((header_row, ci), "")).strip()})
        _material = material_unknowns(unknown_headers)
        if _material:
            raise QuarantineError(f"unmapped potentially material XLSX columns would be discarded: {_material}")
        rows = []
        for rn in rows_present:
            if rn <= header_row:
                continue
            r = {}
            for (rnum, ci), v in cells_by_coord.items():
                if rnum == rn and col_canon.get(ci):
                    r[col_canon[ci]] = str(v).strip()
            if r.get("invoice_no"):
                rows.append(r)
        return rows, {"format": "excel", "parser_version": self.version, "unknown_fields": unknown_headers}


ADAPTERS = {"csv": CsvAdapter(), "json": JsonPortalAdapter(), "excel": ExcelAdapter()}


def parse_source(fmt, content):
    """Parse fully before any ingestion (all-or-nothing). fmt in csv|json|excel."""
    adapter = ADAPTERS.get(fmt)
    if adapter is None:
        raise QuarantineError(f"unsupported source format: {fmt}")
    return adapter.parse(content)
