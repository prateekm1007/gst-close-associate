"""Bounded AI capability layer (R3 Rule 17).

Architecture: a model-provider abstraction with a fixed tool allowlist.
DETERMINISTIC responsibilities stay in gst_engine/server: arithmetic, matching,
eligibility gates, state transitions, evidence integrity, CA approval, filing.
The AI worker may only: explain exceptions, extract structured data from text,
draft client requests, and propose next actions. It has NO tool to resolve,
approve, or file - those remain deterministic/human gates by construction.

Every output is schema-validated (explanation + citations + confidence).
Confidence below threshold, missing citations, or provider errors fall back to
templated deterministic text and are flagged needs_human_review. Every
decision is recorded by the caller in ai_decisions for audit.
"""
import json, os, re, urllib.request

CONFIDENCE_THRESHOLD = 0.7

# Official-source registry (R4 s.9.2): citations must resolve to entries here
# (or to engine evidence refs) - free-text authority claims are not accepted
# from model providers without a registered source.
SOURCE_REGISTRY = [
    {"id": "gst-act-s16", "title": "CGST Act Section 16 - eligibility and conditions for taking input tax credit",
     "publisher": "Government of India (bare Act)", "effective": "2017-07-01"},
    {"id": "gst-act-s17-5", "title": "CGST Act Section 17(5) - blocked credits",
     "publisher": "Government of India (bare Act)", "effective": "2017-07-01"},
    {"id": "igst-act-s7", "title": "IGST Act Section 7 - place of supply",
     "publisher": "Government of India (bare Act)", "effective": "2017-07-01"},
    {"id": "ims-framework", "title": "Invoice Management System (IMS) - recipient acceptance precedes GSTR-2B ITC availability",
     "publisher": "GST Portal / CBIC advisories", "effective": "2024-10-01"},
    {"id": "qrmp-scheme", "title": "QRMP scheme - quarterly GSTR-1 (13th), state-wise quarterly GSTR-3B (22nd/24th), PMT-06 (25th), IFF (13th), GSTR-2BQ on 14th",
     "publisher": "CBIC notifications (verify current notification at deployment)", "effective": "2021-01-01"},
    {"id": "cgst-rules-rule37", "title": "CGST Rules Rule 37 - reversal of ITC for non-payment to supplier within 180 days, proportionate to unpaid amount (NN 19/2022-CT dt 28.09.2022; proportionate restoration NN 26/2022-CT dt 26.12.2022 w.e.f. 01.10.2022)",
     "publisher": "CBIC", "effective": "2022-10-01"},
    {"id": "cgst-act-s16-2-b", "title": "CGST Act Section 16(2)(b) - receipt of goods or services condition incl. Explanation (deemed receipt on direction/title transfer) and lots/instalments proviso",
     "publisher": "Government of India (bare Act)", "effective": "2017-07-01"},
    {"id": "cbic-circular-241-35-2024-gst", "title": "CBIC Circular 241/35/2024-GST dated 31.12.2024 - Section 16(2)(b) deemed receipt at EXW handover to transporter",
     "publisher": "CBIC", "effective": "2024-12-31"},
    {"id": "cgst-rules-rule61-qrmp", "title": "CGST Rules Rule 61(6) - QRMP quarterly GSTR-3B due dates by state category (22nd Category A incl. UTs 26/31/34/35; 24th Category B), substituted w.e.f. 01.01.2021 (NN 82/2020-CT)",
     "publisher": "CBIC", "effective": "2021-01-01"},
]


def retrieve_rules(query_terms):
    q = " ".join(query_terms or []).lower()
    hits = [s for s in SOURCE_REGISTRY if any(t.lower() in (s["title"] + " " + s["id"]).lower() for t in q.split())]
    return hits or list(SOURCE_REGISTRY)


_REDACT_PATTERNS = [
    (re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b", re.IGNORECASE), "[GSTIN]"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"), "[EMAIL]"),
    # PAN: 5 letters, 4 digits, 1 letter (holder-type char); optional separators
    (re.compile(r"\b[A-Za-z]{5}[ -]?\d{4}[ -]?[A-Za-z]\b"), "[PAN]"),
    # IFSC: 4 bank letters, 0, 6 alphanumerics
    (re.compile(r"\b[A-Za-z]{4}0[A-Za-z0-9]{6}\b"), "[IFSC]"),
    # Contextual bank account numbers (corrective §10): 9-12 digit values ONLY
    # immediately after account keywords, so ordinary invoice numbers and
    # monetary amounts without that context are never redacted.
    (re.compile(r"(?i)\b((?:account|a/c|acct)(?:\s*(?:no|number|num))?\.?)\s*[:#-]?\s*\d[\d\s-]{6,16}\d"), r"\1 [BANK_ACCOUNT]"),
    # Aadhaar: spaced/hyphenated 4-4-4 groups (first digit 2-9), or bare 12-digit starting 2-9
    # not part of a longer number / decimal amount.
    (re.compile(r"\b[2-9]\d{3}[ -]\d{4}[ -]\d{4}\b"), "[AADHAAR]"),
    (re.compile(r"(?<![\d.])[2-9]\d{11}(?![\d.])"), "[AADHAAR]"),
    # Long bare digit runs (13-18) are bank-account-length identifiers in free text;
    # structured invoice/amount fields are protected by field-aware handling and
    # the decimal lookarounds keep money strings intact.
    (re.compile(r"(?<![\d.])\d{13,18}(?![\d.])"), "[BANK_ACCOUNT]"),
    # Indian mobile with optional +91 / 91 / 0 prefix and spaces/dashes, e.g.
    # +91 98765 43210, 09876543210, 98765-43210. Bare 10-digit forms must start
    # 6-9 so ordinary invoice numbers / order ids are not eaten.
    (re.compile(r"(?<!\d)(?:\+?91[\s-]?|0[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"), "[PHONE]"),
]

# Field-aware redaction (R10 §12): values under these keys are PII by meaning
# regardless of textual shape (bank account numbers have no reliable pattern).
_PII_FIELD_KEYS = {
    "pan", "aadhaar", "aadhar", "bank_account", "bankaccount", "account_no",
    "account_number", "ifsc", "phone", "mobile", "email", "email_address",
    "contact_phone", "contact_email", "password", "secret", "token",
    "gstin", "supplier_gstin", "recipient_gstin", "buyer_gstin",
    # Named parties (corrective F-12): customer/supplier/contact/party names
    "customer_name", "supplier_name", "contact_name", "contact_person",
    "party_name", "buyer_name", "seller_name", "consignee_name", "ship_to_name",
}
_PII_FIELD_SUBSTRINGS = ("bank_account", "account_no", "aadhaar", "aadhar",
                         "customer_name", "supplier_name", "contact_name", "party_name")


def _is_pii_key(k):
    ks = str(k).strip().lower().replace(" ", "_")
    return ks in _PII_FIELD_KEYS or any(s in ks for s in _PII_FIELD_SUBSTRINGS)


def redact_pii_detailed(obj, _stats=None):
    """Returns (redacted_obj, stats). Stats carries COUNTS ONLY - never originals."""
    if _stats is None:
        _stats = {"fields_redacted": 0, "text_pattern_hits": 0}
    if isinstance(obj, str):
        out = obj
        for pat, repl in _REDACT_PATTERNS:
            out, n = pat.subn(repl, out)
            _stats["text_pattern_hits"] += n
        return out, _stats
    if isinstance(obj, dict):
        result = {}
        for k, v in obj.items():
            if _is_pii_key(k) and isinstance(v, (str, int)) and str(v).strip():
                result[k] = "[REDACTED_FIELD]"
                _stats["fields_redacted"] += 1
            else:
                result[k], _stats = redact_pii_detailed(v, _stats)
        return result, _stats
    if isinstance(obj, list):
        out_list = []
        for x in obj:
            red, _stats = redact_pii_detailed(x, _stats)
            out_list.append(red)
        return out_list, _stats
    return obj, _stats


def redact_pii(obj):
    """Tenant-aware PII minimisation before any external provider call.
    Numeric monetary values and non-PII scalars pass through unchanged."""
    redacted, _stats = redact_pii_detailed(obj)
    return redacted

RULE_LIBRARY = {
    "MISSING_IN_2B": ("ITC is available only when the invoice is reported by the supplier in GSTR-1 and reflected in GSTR-2B (Section 16(2) conditions).",
                      ["gst-act-s16"]),
    "IMS_PENDING": ("Under the Invoice Management System the recipient must accept the invoice before ITC is available in GSTR-2B.",
                    ["ims-framework"]),
    "IMS_REJECTED": ("A recipient-rejected invoice in IMS does not support an ITC claim unless the action is revisited with evidence.",
                     ["ims-framework"]),
    "TAX_HEAD_MISMATCH": ("Tax head follows place of supply: intra-state supplies carry CGST+SGST, inter-state supplies carry IGST (Sections 7/10 IGST Act).",
                          ["igst-act-s7"]),
    "BLOCKED_CREDIT_175": ("Section 17(5) blocks ITC on specified supplies regardless of invoice matching.",
                           ["gst-act-s17-5"]),
    "DUPLICATE": ("The same invoice cannot support ITC twice; duplicates must be removed before claiming.",
                  ["gst-act-s16"]),
}


class LocalTemplateProvider:
    """Deterministic offline provider: evidence-grounded templates. Used when no
    external model is configured - honest confidence, always cites engine evidence."""
    name = "local-template"

    def complete(self, task, context):
        return None  # signals: use deterministic templates in AIWorker


class HttpProvider:
    """OpenAI-compatible chat-completions provider via env configuration."""
    name = "http-llm"

    def __init__(self, url=None, api_key=None, model=None):
        self.url = url or os.environ.get("GST_AI_API_URL", "")
        self.api_key = api_key or os.environ.get("GST_AI_API_KEY", "")
        self.model = model or os.environ.get("GST_AI_MODEL", "gpt-4o-mini")

    def complete(self, task, context):
        if not self.url:
            return None
        if self.url.startswith("http://") and os.environ.get("GST_AI_ALLOW_HTTP") != "1":
            raise ValueError("AI provider URL must use HTTPS (set GST_AI_ALLOW_HTTP=1 only for localhost development)")
        prompt = (f"Task: {task}\nContext (JSON): {json.dumps(context, default=str)[:6000]}\n"
                  "Respond with JSON only: {\"explanation\": str, \"citations\": [str], \"confidence\": float 0..1, \"next_action\": str}")
        req = urllib.request.Request(self.url, method="POST",
                                     data=json.dumps({"model": self.model,
                                                      "messages": [{"role": "user", "content": prompt}],
                                                      "temperature": 0}).encode(),
                                     headers={"Content-Type": "application/json",
                                              **({"Authorization": f"Bearer {self.api_key}"} if self.api_key else {})})
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read())
        content = data["choices"][0]["message"]["content"]
        return _extract_json(content)


def _extract_json(content):
    try:
        return json.loads(content)
    except Exception:
        m = re.search(r"\{.*\}", content or "", re.S)
        if not m:
            raise ValueError("model output is not JSON")
        return json.loads(m.group(0))


EXTRACTOR_REGISTRY = {"deterministic-extractor:gst_engine.extract_invoice_text"}


def _citation_resolves(citation):
    """R7 WS6: worker-level resolution is EXACT-MATCH only - registered legal
    source IDs (effective by today) or exact registered extractor identities.
    Internal evidence/exception refs are NOT resolved here (the worker has no
    DB access): they fail worker validation and are only ever accepted via the
    server-side DB resolver in server._validate_ai_citations for template/local
    outputs. Prefix-only acceptance is removed."""
    from datetime import date as _date
    c = str(citation).strip()
    for src in SOURCE_REGISTRY:
        if c == src["id"]:
            return src.get("effective", "0000-01-01") <= _date.today().isoformat()
    if c in EXTRACTOR_REGISTRY:
        return True
    return False


def _validate_output(out):
    if not isinstance(out, dict):
        return False, "output not an object"
    if not str(out.get("explanation") or "").strip():
        return False, "missing explanation"
    citations = out.get("citations")
    if not isinstance(citations, list) or not citations or not all(str(c).strip() for c in citations):
        return False, "missing citations"
    if not all(_citation_resolves(c) for c in citations):
        return False, "unresolved/fabricated citation"
    try:
        conf = float(out.get("confidence"))
    except Exception:
        return False, "missing/invalid confidence"
    if not (0.0 <= conf <= 1.0):
        return False, "confidence out of range"
    return True, ""


class AIWorker:
    """Fixed tool allowlist. There is deliberately no resolve/approve/file tool."""

    ALLOWED_TOOLS = ("explain_exception", "extract_document", "draft_client_request", "propose_next_action")

    def __init__(self, provider=None):
        self.provider = provider or (HttpProvider() if os.environ.get("GST_AI_API_URL") else LocalTemplateProvider())

    def execute_tool(self, tool, context):
        if tool not in self.ALLOWED_TOOLS:
            raise PermissionError(f"AI tool not allowed: {tool} (allowlist: {list(self.ALLOWED_TOOLS)})")
        handler = getattr(self, f"_tool_{tool}")
        return handler(context or {})

    # -- tools ----------------------------------------------------------
    def _tool_explain_exception(self, ctx):
        exc = ctx.get("exception") or {}
        etype = exc.get("type", "")
        rule_text, rule_cites = ("", [])
        for key, (text, cites) in RULE_LIBRARY.items():
            if etype.startswith(key) or key in etype:
                rule_text, rule_cites = text, cites
                break
        fallback = {
            "explanation": f"{exc.get('explanation','')} Rule basis: {rule_text}".strip(),
            "citations": list(rule_cites) + ([f"evidence:{exc.get('evidence','')}"] if exc.get("evidence") else []),
            "confidence": 0.85 if rule_text else 0.6,
            "next_action": exc.get("recommended_action", ""),
        }
        return self._run_model("explain_exception", ctx, fallback)

    def _tool_extract_document(self, ctx):
        # Delegate mechanical extraction to the deterministic extractor; the AI
        # layer only wraps it with confidence/human-review semantics.
        import gst_engine
        fields, conf = gst_engine.extract_invoice_text(ctx.get("text") or "")
        min_conf = min(conf.values()) if conf else 0.0
        return {"explanation": f"Extracted {sum(1 for v in fields.values() if v)} fields from document text.",
                "citations": ["deterministic-extractor:gst_engine.extract_invoice_text"],
                "confidence": round(min_conf, 2),
                "next_action": "human_review" if min_conf < CONFIDENCE_THRESHOLD else "proceed_to_reconciliation",
                "extracted": fields, "field_confidence": conf,
                "needs_human_review": min_conf < CONFIDENCE_THRESHOLD}

    def _tool_draft_client_request(self, ctx):
        excs = ctx.get("exceptions") or []
        lines = [f"Hello {ctx.get('client_name','')}, regarding {ctx.get('period','')} GST close:"]
        for e in excs[:10]:
            lines.append(f"- {e.get('invoice_no')}: {e.get('recommended_action','')}")
        return {"explanation": "\n".join(lines),
                "citations": [f"exception:{e.get('type','')}/{e.get('invoice_no','')}" for e in excs] or ["no-open-exceptions"],
                "confidence": 0.9, "next_action": "send_via_approved_channel"}

    def _tool_propose_next_action(self, ctx):
        exc = ctx.get("exception") or {}
        owner = exc.get("owner", "staff")
        action = {"client": "request_document_or_clarification", "staff": "verify_and_correct_record",
                  "ca": "ca_review_required"}.get(owner, "review")
        return {"explanation": f"Proposed next action ({owner}): {exc.get('recommended_action','')}",
                "citations": [f"evidence:{exc.get('evidence','')}"] if exc.get("evidence") else ["no-evidence-linked"],
                "confidence": 0.8, "next_action": action}

    # -- model plumbing ---------------------------------------------------
    @property
    def mode(self):
        return "template" if isinstance(self.provider, LocalTemplateProvider) else "model"

    def _run_model(self, task, context, fallback):
        provider_name = getattr(self.provider, "name", type(self.provider).__name__)
        context, _red_stats = redact_pii_detailed(context)  # PII minimisation before ANY provider (incl. fake/local audit trail); counts only, never originals
        try:
            out = self.provider.complete(task, context)
        except Exception as e:
            return {**fallback, "provider": provider_name, "accepted": False, "pii_redaction": _red_stats,
                    "rejection_reason": f"provider_error:{type(e).__name__}",
                    "needs_human_review": True}
        if out is None:
            return {**fallback, "provider": provider_name, "accepted": True, "rejection_reason": "",
                    "pii_redaction": _red_stats,
                    "needs_human_review": float(fallback.get("confidence", 0)) < CONFIDENCE_THRESHOLD}
        ok, why = _validate_output(out)
        if not ok:
            return {**fallback, "provider": provider_name, "accepted": False, "pii_redaction": _red_stats,
                    "rejection_reason": why, "needs_human_review": True}
        conf = float(out["confidence"])
        return {"explanation": str(out["explanation"]), "citations": [str(c) for c in out["citations"]],
                "confidence": conf, "next_action": str(out.get("next_action") or fallback.get("next_action", "")),
                "provider": provider_name, "accepted": True, "rejection_reason": "",
                "pii_redaction": _red_stats,
                "needs_human_review": conf < CONFIDENCE_THRESHOLD}
