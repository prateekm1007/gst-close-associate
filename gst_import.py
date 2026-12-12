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
                    "blocked_source", "blocked_rule_version", "blocked_reviewer"]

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
}.items():
    for _a in _aliases:
        KEY_ALIASES[_a] = _canon


class QuarantineError(ValueError):
    """Unparseable/ambiguous source format. Caller quarantines; nothing ingested."""


def normalize_row_keys(r):
    out = {}
    for k, v in (r or {}).items():
        norm = re.sub(r"[^a-z0-9]", "", str(k).lower())
        canon = KEY_ALIASES.get(norm) or (norm if norm in CANONICAL_FIELDS else None)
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
        rows = []
        rdr = csv.DictReader(io.StringIO(text))
        if not rdr.fieldnames or "invoice_no" not in [f.strip().lower() for f in rdr.fieldnames if f]:
            raise QuarantineError("CSV must include an invoice_no header column")
        for r in rdr:
            if not r.get("invoice_no"):
                continue
            rows.append({(k or "").strip().lower(): (v or "").strip() for k, v in r.items()})
        return rows, {"format": "csv", "parser_version": self.version}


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

        def walk(node, depth=0):
            if depth > 5:
                return
            if isinstance(node, list):
                dicts = [x for x in node if isinstance(x, dict)]
                if dicts and any(normalize_row_keys(d).get("invoice_no") for d in dicts[:3]):
                    for d in dicts:
                        rows.append(normalize_row_keys(d))
                return
            if isinstance(node, dict):
                for v in node.values():
                    walk(v, depth + 1)
        walk(data)
        rows = [r for r in rows if r.get("invoice_no")]
        if not rows:
            raise QuarantineError("no invoice rows found in JSON document (unknown/ambiguous format)")
        return rows, meta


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
            raise QuarantineError("workbook has too many zip entries")
        total = 0
        for info in infos:
            if info.file_size > self.MAX_ENTRY_BYTES:
                raise QuarantineError("zip entry exceeds uncompressed size limit")
            total += info.file_size
            if info.compress_size > 0 and info.file_size > 1_000_000 and info.file_size / max(info.compress_size, 1) > self.MAX_RATIO:
                raise QuarantineError("zip entry expansion ratio too high (possible zip bomb)")
        if total > self.MAX_TOTAL_BYTES:
            raise QuarantineError("workbook uncompressed size exceeds limit")
        ns = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
        shared = []
        if "xl/sharedStrings.xml" in zf.namelist():
            try:
                root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            except Exception:
                raise QuarantineError("malformed shared strings table")
            for si in root.iter(f"{ns}si"):
                shared.append("".join(t.text or "" for t in si.iter(f"{ns}t")))
            if len(shared) > self.MAX_SHARED:
                raise QuarantineError("shared string table too large")
        sheet_name = next((n for n in zf.namelist() if n.startswith("xl/worksheets/sheet")), None)
        if not sheet_name:
            raise QuarantineError("no worksheet found in workbook")
        try:
            root = ET.fromstring(zf.read(sheet_name))
        except Exception:
            raise QuarantineError("malformed worksheet XML")
        grid = []
        for row_el in root.iter(f"{ns}row"):
            cells = []
            for c_el in row_el.iter(f"{ns}c"):
                t = c_el.get("t")
                v_el = c_el.find(f"{ns}v")
                is_el = c_el.find(f"{ns}is")
                if t == "s" and v_el is not None:
                    try:
                        idx = int(v_el.text)
                    except Exception:
                        raise QuarantineError("malformed shared-string cell reference")
                    cells.append(shared[idx] if 0 <= idx < len(shared) else "")
                elif is_el is not None:
                    cells.append("".join(x.text or "" for x in is_el.iter(f"{ns}t")))
                elif v_el is not None:
                    cells.append(v_el.text or "")
                else:
                    cells.append("")
            grid.append(cells)
        if not grid:
            raise QuarantineError("worksheet is empty")
        if len(grid) > self.MAX_ROWS:
            raise QuarantineError("worksheet exceeds row limit (5000)")
        if any(len(r) > self.MAX_COLS for r in grid):
            raise QuarantineError("worksheet exceeds column limit (64)")
        canon_headers = []
        for h in grid[0]:
            norm = re.sub(r"[^a-z0-9]", "", str(h).lower())
            canon_headers.append(KEY_ALIASES.get(norm) or (norm if norm in CANONICAL_FIELDS else None))
        if "invoice_no" not in canon_headers:
            raise QuarantineError("Excel header row must include an invoice number column")
        rows = []
        for cells in grid[1:]:
            r = {}
            for i, canon in enumerate(canon_headers):
                if canon and i < len(cells):
                    r[canon] = str(cells[i]).strip()
            if r.get("invoice_no"):
                rows.append(r)
        return rows, {"format": "excel", "parser_version": self.version}


ADAPTERS = {"csv": CsvAdapter(), "json": JsonPortalAdapter(), "excel": ExcelAdapter()}


def parse_source(fmt, content):
    """Parse fully before any ingestion (all-or-nothing). fmt in csv|json|excel."""
    adapter = ADAPTERS.get(fmt)
    if adapter is None:
        raise QuarantineError(f"unsupported source format: {fmt}")
    return adapter.parse(content)
