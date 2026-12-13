"""GST Close Associate - vertical AI employee for Indian CA firms (R1 hardened).

Security model (Phase 4): password authentication (PBKDF2), server-side sessions
(httpOnly SameSite cookies, server-resolved firm identity), CSRF tokens on all
mutations, server-side RBAC (ca/staff) + client-level assignments for staff.
The pre-R1 X-User-Email header picker is REMOVED - a forged header grants nothing.

Run:  python server.py [--port 8000] [--seed] [--tls-cert c.pem --tls-key k.pem]
Demo users (seeded, change before any real deployment):
  ca@sharmaca.in / SharmaCA@123 (CA, Sharma & Co)
  staff@sharmaca.in / Staff@12345 (staff; assigned Acme + Verde only)
  ca@patelassociates.in / PatelCA@123 (CA, Patel Associates)
"""
import argparse, base64, contextvars, csv, hashlib, hmac, io, json, os, re, secrets, sqlite3, ssl, struct, sys, threading, time, urllib.error, urllib.request, uuid

_IDEM_CTX = contextvars.ContextVar("idem_key", default="")

# Provider-independent communications config (Rule 7). Empty URL/secret means
# "no provider configured": messages stay queued, honestly undelivered.
PROVIDER_URLS = {"whatsapp": os.environ.get("GST_WHATSAPP_WEBHOOK_URL", ""),
                 "email": os.environ.get("GST_EMAIL_WEBHOOK_URL", "")}
PROVIDER_SECRET = os.environ.get("GST_PROVIDER_SECRET", "")
WEBHOOK_SECRET = os.environ.get("GST_WEBHOOK_SECRET", "")
COMMS_MAX_ATTEMPTS = 3
ATTACHMENT_ALLOWLIST = {".pdf": "application/pdf", ".png": "image/png", ".jpg": "image/jpeg",
                        ".jpeg": "image/jpeg", ".csv": "text/csv", ".txt": "text/plain"}
ATTACHMENT_MAX_BYTES = 5_000_000
from datetime import date, datetime, timedelta, timezone


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


PRODUCTION_MODE = False


def _is_production_mode():
    """Single authoritative production-mode source (R10 corrective §5): the
    --production startup flag (recorded in PRODUCTION_MODE by main(), which
    also honours GST_ENV=production) OR the env var alone. Every production
    gate (startup, webhook fallback, provider HTTPS) reads this one helper."""
    return bool(PRODUCTION_MODE) or os.environ.get("GST_ENV") == "production"


def _webhook_encryption_key():
    raw = os.environ.get("GST_WEBHOOK_SECRET_ENCRYPTION_KEY", "")
    try:
        key = bytes.fromhex(raw) if raw else b""
        return key if len(key) == 32 else None
    except Exception:
        return None


def _encrypt_webhook_secret(secret):
    """AES-256-GCM at-rest form enc1:<nonce_hex>:<b64ct>, or None if no key."""
    key = _webhook_encryption_key()
    if not key:
        return None
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
        _nonce = os.urandom(12)
        _ct = _AESGCM(key).encrypt(_nonce, str(secret).encode(), b"whsec")
        return f"enc1:{_nonce.hex()}:{base64.b64encode(_ct).decode()}"
    except Exception:
        return None


def _migrate_webhook_secrets(c):
    """Encrypt legacy plaintext per-firm secrets at startup (P1 §3). Active
    plaintext rows are rewritten AES-256-GCM; revoked tombstones are preserved
    untouched. Returns migrated count; audits per firm without values."""
    _migrated = 0
    for _row in [dict(r) for r in c.execute(
            "SELECT * FROM firm_webhook_secrets WHERE revoked_at='' AND secret_text!='' AND secret_text NOT LIKE 'enc1:%'")]:
        _enc = _encrypt_webhook_secret(_row["secret_text"])
        if _enc is None:
            continue
        c.execute("UPDATE firm_webhook_secrets SET secret_text=? WHERE firm_id=?", (_enc, _row["firm_id"]))
        audit(c, _row["firm_id"], None, "system:migration", "webhook_secret_migrated",
              f"firm={_row['firm_id']} plaintext->aes-gcm (values not audited)")
        _migrated += 1
    if _migrated:
        c.commit()
    return _migrated


def _active_webhook_plaintext_count(c):
    """Count ACTIVE (non-tombstone) per-firm credentials still stored plaintext."""
    return c.execute(
        "SELECT COUNT(*) n FROM firm_webhook_secrets WHERE revoked_at='' AND secret_text!='' AND secret_text NOT LIKE 'enc1:%'").fetchone()["n"]


def _try_decrypt_webhook_secret(stored):
    """Decrypt an enc1: credential: returns plaintext str, or None for any
    malformed/corrupt/undecryptable value (None is distinct from a legitimately
    empty plaintext). Never logs or audits values."""
    s = str(stored or "")
    if not s.startswith("enc1:"):
        return None
    try:
        _nonce_hex, _ct_b64 = s[5:].split(":", 1)
        key = _webhook_encryption_key()
        if not key:
            return None
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
        return _AESGCM(key).decrypt(bytes.fromhex(_nonce_hex), base64.b64decode(_ct_b64), b"whsec").decode()
    except Exception:
        return None


def _webhook_encryption_ready(c):
    """Production startup verification (Gate 3): a configured 32-byte key AND
    zero active plaintext credentials AND every ACTIVE enc1: credential
    authenticates under that key. A wrong-but-right-sized key, a tampered or
    malformed ciphertext therefore refuse production startup. Revoked
    tombstones are never consulted (they stay revoked regardless)."""
    if not _webhook_encryption_key():
        return False
    if _active_webhook_plaintext_count(c):
        return False
    for _row in c.execute(
            "SELECT secret_text FROM firm_webhook_secrets WHERE revoked_at='' AND secret_text LIKE 'enc1:%'"):
        if _try_decrypt_webhook_secret(_row["secret_text"]) is None:
            return False
    return True


def _decrypt_webhook_secret(stored):
    """Resolve stored form: enc1: decrypts (fail-closed '' on error); legacy
    plaintext passes through only as a migration tolerance (rotations rewrite)."""
    s = str(stored or "")
    if not s.startswith("enc1:"):
        return s
    _pt = _try_decrypt_webhook_secret(s)
    return _pt if _pt is not None else ""


def _provider_scheme(url):
    """Parsed URL scheme, lower-cased (corrective §1: scheme checks must be
    case-insensitive — 'HTTP://...' is cleartext HTTP, not HTTPS)."""
    try:
        from urllib.parse import urlsplit
        return urlsplit(str(url or "")).scheme.lower()
    except Exception:
        return ""


def _provider_deliverable(url):
    """Provider URL usable for delivery in the current mode (corrective §1):
    parsed lower-cased scheme (https mandatory in production), a VALID host/
    authority (hostname present, port parseable, no userinfo confusion), and
    no malformed forms such as 'https:relative'."""
    sch = _provider_scheme(url)
    if sch not in ("http", "https"):
        return False
    try:
        from urllib.parse import urlsplit
        _p = urlsplit(str(url or ""))
        if not _p.hostname:
            return False
        _ = _p.port  # raises ValueError on invalid port
        if _p.username or _p.password:
            return False
    except Exception:
        return False
    if _is_production_mode():
        return sch == "https"
    return True


class _NoDowngradeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject ALL redirects for provider dispatch (corrective §1): credential-
    bearing payloads (decrypted reset tokens) must never be forwarded — a
    307/308 to another HTTPS host would otherwise resend the exact body
    cross-origin. Returning None makes urllib raise, failing closed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class WebhookClaimUnavailable(Exception):
    """Dedupe store unavailable (lock/IO) — caller must 503 for provider retry,
    never treat as a duplicate event (R10 corrective §9)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gst_engine
import gst_import
import ai_worker
import app_config
from gst_engine import D, q, validate_gstin, gstin_checksum_digit

AI_WORKER = ai_worker.AIWorker()  # bounded AI layer (R3 s.17); deterministic engine remains authoritative

ROOT = os.path.dirname(os.path.abspath(__file__))
DB_PATH = app_config.resolve_db_path()  # shared resolver (R7 WS8); tests may patch server.DB_PATH
PERIOD = "2026-11"
MAX_UPLOAD_BYTES = 2_000_000
SESSION_TTL_HOURS = 12
SESSION_IDLE_HOURS = 4
RESET_TOKEN_TTL_MINUTES = 30
LOGIN_MAX_FAILS_PER_WINDOW = 10
LOGIN_WINDOW_MINUTES = 15
RESET_TOKEN_EXPOSED_FOR_TESTS = False  # demo/test harness only; NEVER enable in production
RULE_SET_NOTE = "see deploy/ENCRYPTION.md for at-rest strategy"
COOKIE_SECURE = os.environ.get("GST_COOKIE_SECURE", "1") not in ("0", "false", "no")
MAX_BODY_BYTES = 8_000_000
DATA_DIR = app_config.resolve_data_dir()
DEMO_PERIOD = "2026-11"  # demo storyline only; production jobs use current_period()
ENROLL_ONLY_ALLOWED = ("/api/auth/me", "/api/auth/logout", "/api/auth/change-password",
                       "/api/auth/mfa/enroll", "/api/auth/mfa/confirm")
HARD_BLOCKERS = {"INVALID_GSTIN", "INVALID_RECIPIENT_GSTIN", "RECIPIENT_MISMATCH",
                 "DUPLICATE_INVOICE", "DUPLICATE_CROSS_PERIOD", "IMS_REJECTED"}
DEMO_PASSWORDS = {"ca@sharmaca.in": "SharmaCA@123", "ca2@sharmaca.in": "SharmaCA2@123",
                  "staff@sharmaca.in": "Staff@12345", "ca@patelassociates.in": "PatelCA@123"}

# legal workflow transitions
TRANSITIONS = {
    "documents_requested": {"documents_received", "awaiting_client", "exceptions_open", "awaiting_review"},
    "documents_received": {"reconciled", "exceptions_open", "awaiting_client", "awaiting_review"},
    "reconciled": {"exceptions_open", "awaiting_review", "approved"},
    "exceptions_open": {"awaiting_client", "awaiting_review", "reconciled", "approved"},
    "awaiting_client": {"documents_received", "reconciled", "exceptions_open", "awaiting_review", "awaiting_verification"},
    "awaiting_verification": {"exceptions_open", "awaiting_review", "reconciled", "approved"},
    "awaiting_review": {"approved", "exceptions_open"},
    "approved": {"filed", "awaiting_review", "exceptions_open"},
    "filed": {"closed"},
    "closed": set(),
}


class TransitionError(ValueError):
    pass


def apply_transition(c, firm_id, job_id, to_status, actor, action):
    """R2/D-19: the ONLY way job status changes. Central validator: checks the
    (from,to) edge, updates, and audits every transition. Same-state is an
    idempotent no-op (returns False). Illegal edges raise TransitionError."""
    row = c.execute("SELECT status FROM jobs WHERE id=? AND firm_id=?", (job_id, firm_id)).fetchone()
    if not row:
        raise TransitionError("job not found")
    cur = row["status"]
    if cur == to_status:
        return False
    if to_status not in TRANSITIONS.get(cur, set()):
        raise TransitionError(f"illegal transition {cur} -> {to_status}")
    c.execute("UPDATE jobs SET status=? WHERE id=?", (to_status, job_id))
    audit(c, firm_id, job_id, actor, "status_transition", f"{cur}->{to_status} via {action}")
    return True


def try_transition(c, firm_id, job_id, to_status, actor, action):
    """Computed-status helper (reconciliation/request paths): illegal edges
    leave the job where it is instead of raising into the request path."""
    try:
        return apply_transition(c, firm_id, job_id, to_status, actor, action)
    except TransitionError:
        return False
OPEN_EXC = "('open','awaiting_verification')"

# R3 central permission matrix (s.3): who may do what, enforced server-side.
PERMISSION_MATRIX = {
    "investigate": {"ca", "staff"},
    "upload_evidence": {"ca", "staff"},
    "verify_evidence": {"ca", "staff"},
    "resolve_exception": {"ca", "staff"},
    "approve": {"ca"},
    "record_filing": {"ca"},
}


# R5 four-eyes (configurable, risk-based): designated high-risk evidence cannot be
# self-verified; CA-only categories require a CA verifier regardless of uploader.
FOUR_EYES_TYPES = {"DUPLICATE_INVOICE", "DUPLICATE_CROSS_PERIOD", "IMS_REJECTED",
                   "BLOCKED_CREDIT_175", "BLOCKED_CREDIT_UNCLASSIFIED",
                   "IMPORT_EVIDENCE_MISSING", "IMPORT_EVIDENCE_UNVERIFIED",
                   "ISD_EVIDENCE_MISSING", "ISD_EVIDENCE_UNVERIFIED", "MISSING_IN_2B"}
CA_ONLY_VERIFY_TYPES = {"BLOCKED_CREDIT_175", "BLOCKED_CREDIT_UNCLASSIFIED"}


def check_permission(user, action, exc=None):
    """Role + exception-owner rules. CA-owned exceptions can only be verified
    or resolved by a CA - staff supplying a note changes nothing."""
    if user["role"] not in PERMISSION_MATRIX.get(action, set()):
        return False
    if exc is not None and exc["owner"] == "ca" and action in ("verify_evidence", "resolve_exception"):
        return user["role"] == "ca"
    return True


def _current_evidence_sha(doc):
    """Fresh hash of the stored bytes right now (approval snapshot binding, R9 WS1)."""
    try:
        with open(os.path.join(DATA_DIR, doc["storage_path"]), "rb") as _f:
            return hashlib.sha256(_f.read()).hexdigest()
    except Exception:
        return "MISSING"


def _evidence_doc_valid(c, doc):
    """Central evidence integrity check (R8 WS2): exists, readable, current
    SHA-256 equals stored hash. Used at financial-use time, not just verify time."""
    if not doc or not doc["verified_at"]:
        return False
    try:
        with open(os.path.join(DATA_DIR, doc["storage_path"]), "rb") as _f:
            return hashlib.sha256(_f.read()).hexdigest() == doc["sha256"]
    except Exception:
        return False


PURPOSE_SPECIFIC = {"RCM_TAX_PAYMENT", "IMPORT_BOE", "IMPORT_IGST_PAYMENT", "ISD_DISTRIBUTION", "S16_EXCEPTION", "FILING_RECEIPT", "STATUTORY_DATE"}


def _verified_evidence_sets(c, firm_id, job_id):
    """Central evidence resolver (R8/R9): rehashes every candidate file NOW and
    partitions by purpose. Purpose-specific eligibility (RCM/import/ISD) requires
    integrity verification PLUS recorded CA substantive review for that exact
    purpose bound to the exact invoice. Generic evidence never enters those sets."""
    sets = {"generic": set(), "rcm": set(), "import_boe": set(), "import_igst": set(), "isd": set(), "s16": set()}
    for doc in c.execute("SELECT * FROM evidence_documents WHERE job_id=? AND firm_id=? AND verified_at!=''", (job_id, firm_id)):
        if not _evidence_doc_valid(c, doc):
            continue
        key = None
        if doc["exception_id"]:
            ex = c.execute("SELECT * FROM exceptions WHERE id=?", (doc["exception_id"],)).fetchone()
            if ex:
                key = gst_engine.match_key({"supplier_gstin": ex["supplier_gstin"],
                                            "invoice_no": ex["invoice_no"], "doc_type": ex["doc_type"]})
        elif doc["invoice_key"]:
            parts = doc["invoice_key"].split("|")
            if len(parts) == 3:
                key = (parts[0], parts[1], parts[2])
        if not key:
            continue
        purpose = doc["purpose"] or ""
        if purpose == "":
            sets["generic"].add(key)
        elif purpose == "RCM_TAX_PAYMENT" and doc["substantive_verified_at"]:
            sets["rcm"].add(key)
        elif purpose == "IMPORT_BOE" and doc["substantive_verified_at"]:
            sets["import_boe"].add(key)
        elif purpose == "IMPORT_IGST_PAYMENT" and doc["substantive_verified_at"]:
            sets["import_igst"].add(key)
        elif purpose == "ISD_DISTRIBUTION" and doc["substantive_verified_at"]:
            sets["isd"].add(key)
        elif purpose == "S16_EXCEPTION" and doc["substantive_verified_at"]:
            sets["s16"].add(key)
    return sets


def _issue_confirm_token(c, firm_id, actor, scope):
    token = secrets.token_urlsafe(24)
    expires = (utcnow() + timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
    c.execute("INSERT INTO destructive_confirmations(token_hash,firm_id,actor,scope_json,expires_at,used_at,created_at)"
              " VALUES(?,?,?,?,?,?,datetime('now'))",
              (sha256_hex(token), firm_id, actor, json.dumps(scope, sort_keys=True), expires, ""))
    audit(c, firm_id, None, actor, "destructive_preview_issued", f"action={scope.get('action')} jobs={len(scope.get('job_ids') or [])}")
    c.commit()
    return token


def _consume_confirm_token(c, firm_id, actor, token, scope):
    row = c.execute("SELECT * FROM destructive_confirmations WHERE token_hash=? AND firm_id=? AND actor=? AND used_at=''",
                    (sha256_hex(token or ""), firm_id, actor)).fetchone()
    if not row or row["expires_at"] < utcnow().strftime("%Y-%m-%d %H:%M:%S"):
        return False
    if json.loads(row["scope_json"] or "{}") != scope:
        return False
    c.execute("UPDATE destructive_confirmations SET used_at=datetime('now') WHERE token_hash=?", (row["token_hash"],))
    return True


class IdempotencyUnavailable(Exception):
    """Idempotency store could not persist the claim — caller must fail the
    request BEFORE any side effect (R10 corrective §13)."""


IDM_LEASE_SECONDS = 120
IDM_HEARTBEAT_SECONDS = 30


def _idem_now_s():
    return utcnow().strftime("%Y-%m-%d %H:%M:%S")


def _idem_parse_ts(v):
    s = str(v or "")[:19]
    for _fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, _fmt)
        except Exception:
            continue
    return None


def _idem_reconcile(c, firm_id, key, endpoint, data=None, claimed_at=""):
    """Reconcile a lease-expired pending claim against already-committed side
    effects, per job action (R10 corrective §2/§4). Uploads/evidence match ONLY
    on the durable claim receipt (documents/evidence idem_key stamped atomically
    with the side effect) plus request bindings — a pre-existing identical
    document can never satisfy a new claim. Returns a reconstructed response
    dict or None. Actions without a reconciler return None."""
    _parts = endpoint.split(":")
    if len(_parts) != 3:
        return None
    _jid = _parts[1]
    _action = _parts[2]
    _data = data or {}
    _job = c.execute("SELECT * FROM jobs WHERE id=? AND firm_id=?", (_jid, firm_id)).fetchone()
    if _action == "request-documents":
        _comm = c.execute("SELECT * FROM communications WHERE firm_id=? AND job_id=? AND event_id=? AND direction='out'"
                          " ORDER BY created_at DESC LIMIT 1", (firm_id, _jid, key)).fetchone()
        if not _comm:
            return None
        return {"sent": False, "queued": True,
                "delivered": _comm["status"] in ("delivered", "provider_accepted"),
                "channel": _comm["channel"], "to": _comm["to_addr"], "body": _comm["body"],
                "status": _job["status"] if _job else None, "reconciled": True}
    if _action == "client-reply":
        _ev = str(_data.get("event_id") or "")
        if not _ev:
            return None
        _comm = c.execute("SELECT * FROM communications WHERE firm_id=? AND job_id=? AND event_id=? ORDER BY created_at DESC LIMIT 1",
                          (firm_id, _jid, _ev)).fetchone()
        if not _comm:
            return None
        _n = c.execute("SELECT COUNT(*) n FROM exceptions WHERE job_id=? AND status='awaiting_verification'", (_jid,)).fetchone()["n"]
        return {"awaiting_verification": _n, "resolved": 0, "evidence_ref": _data.get("evidence_ref", ""),
                "status": _job["status"] if _job else None, "reconciled": True}
    if _action == "upload":
        _doc = c.execute("SELECT * FROM documents WHERE job_id=? AND firm_id=? AND idem_key=? ORDER BY created_at DESC LIMIT 1",
                         (_jid, firm_id, key)).fetchone()
        if not _doc:
            return None
        _n = c.execute("SELECT COUNT(*) n FROM invoices WHERE document_id=?", (_doc["id"],)).fetchone()["n"]
        _srow = c.execute("SELECT summary FROM summaries WHERE job_id=?", (_jid,)).fetchone()
        try:
            _summary = json.loads(_srow["summary"]) if _srow else {}
        except Exception:
            _summary = {}
        return {"rows": _n, "summary": _summary, "status": _job["status"] if _job else None,
                "document_id": _doc["id"], "reconciled": True}
    if _action in ("evidence", "exceptions"):
        _raw = None
        if _data.get("content_base64"):
            try:
                _raw = base64.b64decode(_data["content_base64"], validate=True)
            except Exception:
                _raw = None
        if _raw is None:
            return None
        _sha = hashlib.sha256(_raw).hexdigest()
        _doc = c.execute("SELECT * FROM evidence_documents WHERE job_id=? AND firm_id=? AND idem_key=? AND sha256=?"
                         " ORDER BY created_at DESC LIMIT 1", (_jid, firm_id, key, _sha)).fetchone()
        if not _doc:
            return None
        # Bindings must match the request: exception-bound docs verify against
        # their exception's invoice key; job-level docs against the request key.
        if _doc["exception_id"]:
            _ex = c.execute("SELECT * FROM exceptions WHERE id=?", (_doc["exception_id"],)).fetchone()
            if not _ex:
                return None
            _want_key = "|".join(gst_engine.match_key(
                {"supplier_gstin": _ex["supplier_gstin"], "invoice_no": _ex["invoice_no"],
                 "doc_type": _ex["doc_type"]}))
        else:
            _want_key = "|".join(gst_engine.match_key(
                {"supplier_gstin": _data.get("supplier_gstin", ""), "invoice_no": _data.get("invoice_no", ""),
                 "doc_type": _data.get("doc_type", "INV")}))
        if (_doc["invoice_key"] or "") != _want_key or (_doc["purpose"] or "") != str(_data.get("purpose") or ""):
            return None
        return {"evidence_id": _doc["id"], "sha256": _doc["sha256"], "version": _doc["version"], "reconciled": True}
    if _action == "approve":
        _ap = c.execute("SELECT * FROM approvals WHERE job_id=? AND firm_id=? AND idem_key=? ORDER BY created_at DESC LIMIT 1",
                        (_jid, firm_id, key)).fetchone()
        if not _ap:
            return None
        return {"approved": True, "status": "approved", "package_hash": _ap["package_hash"],
                "blocking_overridden": _ap["override_used"], "reconciled": True}
    if _action == "record-filing":
        _rcpt = c.execute("SELECT detail FROM audit_log WHERE firm_id=? AND job_id=? AND idem_key=? AND action='filing_acknowledgement_recorded' ORDER BY id DESC LIMIT 1",
                          (firm_id, _jid, key)).fetchone()
        if _rcpt:
            return {"filed_recorded": True, "acknowledgement": _rcpt["detail"], "status": "filed",
                    "note": "Acknowledgement recorded; this does not by itself prove portal submission.",
                    "reconciled": True}
        return None
    if _action == "close":
        _rcpt = c.execute("SELECT 1 FROM audit_log WHERE firm_id=? AND job_id=? AND idem_key=? AND action='job_closed' LIMIT 1",
                          (firm_id, _jid, key)).fetchone()
        if _rcpt and _job and _job["status"] == "closed":
            return {"closed": True, "status": "closed", "reconciled": True}
        return None
    if _action == "resolve-exception":
        _eid = _data.get("exception_id") or ""
        _rcpt = c.execute("SELECT 1 FROM audit_log WHERE firm_id=? AND job_id=? AND idem_key=? AND action='exception_resolved' LIMIT 1",
                          (firm_id, _jid, key)).fetchone()
        if not _eid or not _rcpt:
            return None
        _ex = c.execute("SELECT * FROM exceptions WHERE id=? AND job_id=? AND status='resolved'", (_eid, _jid)).fetchone()
        if _ex:
            return {"resolved": True, "status": _job["status"] if _job else None, "reconciled": True}
        return None
    if _action in ("run-reconciliation", "retry-reconciliation"):
        _run = c.execute("SELECT * FROM recon_runs WHERE job_id=? AND firm_id=? AND idem_key=? ORDER BY created_at DESC LIMIT 1",
                         (_jid, firm_id, key)).fetchone()
        if not _run:
            return None
        try:
            _summary = json.loads(_run["summary"] or "{}")
        except Exception:
            _summary = {}
        return {"summary": _summary, "status": _job["status"] if _job else None, "reconciled": True}
    return None


def _idem_action_reclaimable(endpoint, data):
    """Whether an expired-lease placeholder with NO reconciled side effect may
    be reclaimed for re-execution (corrective §2). Only actions with a proven
    reconciler (above) qualify; anything else stays pending fail-closed."""
    _parts = endpoint.split(":")
    if len(_parts) != 3:
        return False
    _action = _parts[2]
    _data = data or {}
    if _action in ("request-documents", "approve", "record-filing", "close",
                   "run-reconciliation", "retry-reconciliation"):
        return True
    if _action == "upload":
        return bool(_data.get("content_text") or _data.get("content_base64"))
    if _action in ("evidence", "exceptions"):
        return bool(_data.get("content_base64"))  # upload sub-actions only; verify/reply not reclaimable
    if _action == "client-reply":
        return bool(_data.get("event_id"))
    if _action == "resolve-exception":
        return bool(_data.get("exception_id"))
    return False


def _idem_existing_outcome(c, firm_id, key, endpoint, req_hash, data):
    """Map an existing claim row to (kind, value) — shared by the normal path
    and the concurrent-insert race path (corrective §3)."""
    row = c.execute("SELECT * FROM idempotency_keys WHERE firm_id=? AND idem_key=? AND endpoint=?",
                    (firm_id, key, endpoint)).fetchone()
    if not row:
        return None
    if row["request_hash"] != req_hash:
        return "conflict", row
    if row["response_json"]:
        return "replay", row
    _now = utcnow()
    _lease = _idem_parse_ts(row["lease_expires_at"]) if "lease_expires_at" in row.keys() else None
    if _lease is not None and _lease > _now:
        return "pending", row
    if _lease is None:
        _created = _idem_parse_ts(row["created_at"])
        if _created is not None and (_now - _created).total_seconds() < 600:
            return "pending", row
    _recon = _idem_reconcile(c, firm_id, key, endpoint, data, str(row["created_at"] or ""))
    if _recon is not None:
        return "reconciled", _recon
    if not _idem_action_reclaimable(endpoint, data):
        return "pending", row
    return "reclaimable", row


def _idem_claim(c, firm_id, key, endpoint, req_hash, data=None):
    """Durable leased idempotency claim (corrective §2/§3). Returns
    ('claimed', token) | ('replay', row) | ('pending', row) | ('conflict', row)
    | ('reconciled', response). Simultaneous first claims: the INSERT loser
    gets sqlite IntegrityError (UNIQUE) — caught, rolled back, and re-read so
    it returns the winner's pending/replay/conflict outcome instead of 500."""
    _token = uuid.uuid4().hex
    for _attempt in range(6):
        try:
            _existing = _idem_existing_outcome(c, firm_id, key, endpoint, req_hash, data)
            if _existing is not None:
                _kind, _val = _existing
                if _kind == "reclaimable":
                    # CAS reclaim (F-2): delete only the exact expired generation
                    # just read; a concurrent reclaimer loses with 0 rows and
                    # re-reads the winner's claim on the next loop iteration.
                    _cur = c.execute("DELETE FROM idempotency_keys WHERE firm_id=? AND idem_key=? AND endpoint=? AND claim_token=?",
                                     (firm_id, key, endpoint, _val["claim_token"] or ""))
                    c.commit()
                    continue
                return _kind, _val
            _lease_s = (utcnow() + timedelta(seconds=IDM_LEASE_SECONDS)).strftime("%Y-%m-%d %H:%M:%S")
            c.execute("INSERT INTO idempotency_keys(firm_id,idem_key,endpoint,request_hash,response_json,created_at,lease_expires_at,heartbeat_at,claim_token)"
                      " VALUES(?,?,?,?,?,datetime('now'),?,datetime('now'),?)",
                      (firm_id, key, endpoint, req_hash, "", _lease_s, _token))
            c.commit()
            return "claimed", _token
        except sqlite3.IntegrityError as ex:
            try:
                c.rollback()
            except Exception:
                pass
            if "UNIQUE" not in str(ex).upper():
                raise
            continue  # lost the insert race: loop re-reads the winner's claim
        except sqlite3.OperationalError:
            try:
                c.rollback()
            except Exception:
                pass
            if _attempt < 5:
                time.sleep(0.1 * (_attempt + 1))
    raise IdempotencyUnavailable("idempotency store busy after retries")


def _idem_start_heartbeat(firm_id, key, endpoint, claim_token=None, state=None):
    """Extend the claim lease while the operation runs; fencing (corrective §2):
    heartbeat updates are token-scoped — 0 rows updated means the claim was
    reclaimed by someone else, recorded in state['lost']; DB failures increment
    state['failures'] and mark lost after 3 consecutive failures. The handler
    checks state before recording completion so a fenced-out worker can never
    overwrite the newer claim's receipt."""
    if state is None:
        state = {}
    state.setdefault("lost", False)
    state.setdefault("failures", 0)
    _stop = threading.Event()

    def _run():
        while not _stop.wait(IDM_HEARTBEAT_SECONDS):
            try:
                _hc = conn()
                _lease_s = (utcnow() + timedelta(seconds=IDM_LEASE_SECONDS)).strftime("%Y-%m-%d %H:%M:%S")
                _q = ("UPDATE idempotency_keys SET lease_expires_at=?, heartbeat_at=datetime('now')"
                      " WHERE firm_id=? AND idem_key=? AND endpoint=? AND response_json=''"
                      + (" AND claim_token=?" if claim_token else ""))
                _params = (_lease_s, firm_id, key, endpoint) + ((claim_token,) if claim_token else ())
                _cur = _hc.execute(_q, _params)
                _hc.commit()
                _rows = _cur.rowcount
                _hc.close()
                if _rows == 0:
                    state["lost"] = True
                    return
                state["failures"] = 0
            except Exception:
                state["failures"] = state.get("failures", 0) + 1
                if state["failures"] >= 3:
                    state["lost"] = True
                    return

    _t = threading.Thread(target=_run, daemon=True)
    _t.start()
    return _stop, state


def _idem_complete(c, firm_id, key, endpoint, req_hash, resp_json, claim_token=None):
    """Record the captured response into the claimed placeholder row, fenced by
    claim_token when supplied (corrective §2): a stale worker whose claim was
    reclaimed gets False (0 rows, row exists under a newer token) and must not
    overwrite the newer receipt. Retries transient locks."""
    for _attempt in range(25):
        try:
            if claim_token:
                cur = c.execute("UPDATE idempotency_keys SET response_json=? WHERE firm_id=? AND idem_key=? AND endpoint=? AND claim_token=?",
                                (resp_json, firm_id, key, endpoint, claim_token))
                if not cur.rowcount:
                    _exists = c.execute("SELECT 1 FROM idempotency_keys WHERE firm_id=? AND idem_key=? AND endpoint=?",
                                        (firm_id, key, endpoint)).fetchone()
                    c.commit()
                    return False  # fenced out (or already completed by the new owner)
            else:
                cur = c.execute("UPDATE idempotency_keys SET response_json=? WHERE firm_id=? AND idem_key=? AND endpoint=?",
                                (resp_json, firm_id, key, endpoint))
                if not cur.rowcount:
                    c.execute("INSERT INTO idempotency_keys(firm_id,idem_key,endpoint,request_hash,response_json,created_at,claim_token)"
                              " VALUES(?,?,?,?,?,datetime('now'),?)",
                              (firm_id, key, endpoint, req_hash, resp_json, claim_token or ""))
            c.commit()
            return True
        except Exception:
            try:
                c.rollback()
            except Exception:
                pass
            if _attempt < 24:
                time.sleep(min(0.5, 0.05 * (_attempt + 1)))
    return False


def _invalid_verified_evidence(c, firm_id, job_id):
    """Docs recorded as verified whose bytes no longer validate (tampered/missing),
    plus evidence-backed resolutions whose document died. Used at approval/filing."""
    invalid = []
    for doc in c.execute("SELECT * FROM evidence_documents WHERE job_id=? AND firm_id=? AND verified_at!=''", (job_id, firm_id)):
        if not _evidence_doc_valid(c, doc):
            invalid.append(doc["id"])
    for ex in c.execute("SELECT * FROM exceptions WHERE job_id=? AND status='resolved' AND evidence_id!=''", (job_id,)):
        doc = c.execute("SELECT * FROM evidence_documents WHERE id=? AND firm_id=? AND job_id=?",
                        (ex["evidence_id"], firm_id, job_id)).fetchone()
        if not doc or not _evidence_doc_valid(c, doc):
            invalid.append(f"exception:{ex['id']}")
    return invalid


def _validate_rcm_payment_meta(c, job_id, ikey, data):
    """R7 WS1: substantive RCM payment metadata validation. Returns (meta, error)."""
    job = c.execute("SELECT period FROM jobs WHERE id=?", (job_id,)).fetchone()
    if not job:
        return None, "job not found"
    tax_period = str(data.get("tax_period") or "").strip()
    if tax_period != job["period"]:
        return None, f"tax_period {tax_period or 'MISSING'} does not match job period {job['period']}"
    _pd = str(data.get("payment_date") or "").strip()
    try:
        _pdt = datetime.strptime(_pd, "%Y-%m-%d")
        if _pdt.strftime("%Y-%m-%d") != _pd:
            raise ValueError
    except Exception:
        return None, "payment_date must be a valid YYYY-MM-DD date"
    challan = str(data.get("challan_ref") or "").strip()
    # R9 WS3: strict CIN/CPIN shape (14-18 digit CIN, or CPIN + 14-16 digits) -
    # a plausible-looking string is not a structured reference.
    if not re.fullmatch(r"(\d{14,18}|CPIN\d{14,16})", challan or "", re.IGNORECASE):
        return None, "challan_ref must be a CIN (14-18 digits) or CPIN reference"
    try:
        amount = D(data.get("amount"))
    except Exception:
        return None, "amount must be numeric"
    if amount <= 0:
        return None, "amount must be positive"
    split = data.get("tax_split") or {}
    try:
        split_total = sum(D(split.get(k, 0)) for k in ("cgst", "sgst", "igst", "cess"))
    except Exception:
        return None, "tax_split must be numeric cgst/sgst/igst/cess"
    if abs(split_total - amount) > D("1.00"):
        return None, f"amount {amount} != tax_split total {split_total} (tolerance Rs 1)"
    inv = None
    for r in c.execute("SELECT * FROM invoices WHERE job_id=? AND source='books'", (job_id,)):
        if gst_engine.match_key({k: r[k] for k in r.keys()}) == ikey:
            inv = r
            break
    if inv is None:
        return None, "invoice not found in this job's books"
    inv_tax = abs(D(inv["cgst"])) + abs(D(inv["sgst"])) + abs(D(inv["igst"])) + abs(D(inv["cess"] or 0))
    if abs(inv_tax - amount) > D("1.00"):
        return None, f"amount {amount} does not match invoice tax {inv_tax} (tolerance Rs 1)"
    # per-head comparison (R8 WS3): each head must match the invoice head within Rs 1
    for _h in ("cgst", "sgst", "igst", "cess"):
        _split_v = D(split.get(_h, 0))
        _inv_v = abs(D(inv[_h] or 0))
        if abs(_split_v - _inv_v) > D("1.00"):
            return None, f"tax_split {_h} {_split_v} does not match invoice {_h} {_inv_v} (tolerance Rs 1)"
    return {"tax_period": tax_period, "payment_date": str(data["payment_date"]),
            "challan_ref": challan, "amount": str(amount),
            "tax_split": {k: str(D(split.get(k, 0))) for k in ("cgst", "sgst", "igst", "cess")}}, None


def _safe_upload_filename(name):
    """Shared filename policy (R10 §3 + corrective §7): reject CR/LF/NUL, C0 and
    C1 controls, DEL, Unicode format/control characters (category Cf/Cc/Cs,
    Zl/Zp — including bidi overrides U+202A–202E and isolates U+2066–2069) and
    any path separator; legitimate Unicode names (e.g. Devanagari) preserved."""
    if not name or name in (".", ".."):
        return False
    if "/" in name or "\\" in name:
        return False
    import unicodedata
    for ch in name:
        o = ord(ch)
        if o < 32 or o == 127 or 128 <= o <= 159:
            return False
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            return False
    return True


def _content_disposition(filename):
    """RFC 6266 header: ASCII fallback (quoted, delimiter-safe) + UTF-8 filename*."""
    import urllib.parse
    ascii_fb = "".join(ch if 32 <= ord(ch) <= 126 and ch not in ('"', "\\", ";") else "_" for ch in filename) or "evidence"
    utf8 = urllib.parse.quote(filename, safe="!#$&+-.^_`|~")
    return f"attachment; filename=\"{ascii_fb}\"; filename*=UTF-8''{utf8}"


def _reset_encryption_key():
    """32-byte AES key from GST_RESET_ENCRYPTION_KEY (hex), or None."""
    raw = os.environ.get("GST_RESET_ENCRYPTION_KEY", "")
    try:
        key = bytes.fromhex(raw) if raw else b""
        return key if len(key) == 32 else None
    except Exception:
        return None


def _encrypt_reset_payload(token):
    """Build the at-rest outbox body carrying ENC1:<nonce_hex>:<b64 ciphertext>.
    Returns None when no valid key is configured or encryption fails — callers
    must then NOT create/dispatch a usable token (fail closed)."""
    key = _reset_encryption_key()
    if not key:
        return None
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
        nonce = os.urandom(12)
        ct = _AESGCM(key).encrypt(nonce, token.encode(), b"pwreset")
        return ("Use this single-use reset token within {} minutes (encrypted at rest): ENC1:{}:{}"
                .format(RESET_TOKEN_TTL_MINUTES, nonce.hex(), base64.b64encode(ct).decode()))
    except Exception:
        return None


def _decrypt_reset_token_from_body(body):
    """In-memory-only decryption immediately before provider delivery.
    Returns the token string or None (missing/invalid key or payload). The
    plaintext is never persisted by this server code path."""
    try:
        m = re.search(r"ENC1:([0-9a-fA-F]+):([A-Za-z0-9+/=]+)", body or "")
        if not m:
            return None
        key = _reset_encryption_key()
        if not key:
            return None
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
        pt = _AESGCM(key).decrypt(bytes.fromhex(m.group(1)), base64.b64decode(m.group(2)), b"pwreset")
        return pt.decode()
    except Exception:
        return None


def _read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


_MAGIC_BY_EXT = {".pdf": b"%PDF-", ".png": b"\x89PNG", ".jpg": b"\xff\xd8", ".jpeg": b"\xff\xd8"}


# R10 corrective §4: genuine parsing/decoding with maintained libraries
# (pypdf + Pillow), replacing handcrafted byte heuristics. A file qualifies
# only if it FULLY parses/decodes. Resource limits: PDF <= 200 pages (plus the
# callers' 5MB attachment cap); images <= 12000px/side and <= 40M pixels with
# Pillow's decompression-bomb warning treated as a failure. Marker-satisfying
# fabrications (balanced obj/endobj + trailer + EOF, valid PNG CRCs over
# corrupt IDAT, JPEG SOF/SOS/EOI around garbage entropy) fail here.
PDF_MAX_PAGES = 200
IMAGE_MAX_SIDE = 12000
IMAGE_MAX_PIXELS = 40_000_000


def _validate_pdf_structure(raw):
    """Parse with pypdf in strict mode; every page object must resolve."""
    if not raw:
        return False
    try:
        import io as _io
        from pypdf import PdfReader
        reader = PdfReader(_io.BytesIO(raw), strict=True)
        if reader.is_encrypted and not reader.decrypt(""):
            return False
        pages = reader.pages
        if not (1 <= len(pages) <= PDF_MAX_PAGES):
            return False
        for page in pages:
            _ = page.mediabox  # force page-object resolution under strict parsing
        return True
    except Exception:
        return False


def _validate_image_structure(raw, expected_format):
    """Fully decode with Pillow; format must match the declared extension."""
    if not raw:
        return False
    try:
        import io as _io
        import warnings as _warnings
        from PIL import Image, ImageFile
        ImageFile.LOAD_TRUNCATED_IMAGES = False
        with _warnings.catch_warnings():
            _warnings.filterwarnings("error", category=Image.DecompressionBombWarning)
            with Image.open(_io.BytesIO(raw)) as img:
                if img.format != expected_format:
                    return False
                w, h = img.size
                if w < 1 or h < 1 or w > IMAGE_MAX_SIDE or h > IMAGE_MAX_SIDE or w * h > IMAGE_MAX_PIXELS:
                    return False
                img.load()  # full decode of image data, not just headers
        with Image.open(_io.BytesIO(raw)) as img2:
            img2.verify()
        return True
    except Exception:
        return False


def _validate_png_structure(raw):
    return _validate_image_structure(raw, "PNG")


def _validate_jpeg_structure(raw):
    return _validate_image_structure(raw, "JPEG")


def _validate_document_structure(filename, raw):
    ext = os.path.splitext(filename or "")[1].lower()
    if ext == ".pdf":
        return _validate_pdf_structure(raw)
    if ext == ".png":
        return _validate_png_structure(raw)
    if ext in (".jpg", ".jpeg"):
        return _validate_jpeg_structure(raw)
    return False


def _validate_purpose_meta(c, job_id, ikey, purpose, data):
    """Purpose-specific metadata binding (R9 WS2). Returns error string or None."""
    # R10 corrective §7: canonicalise the filing_ack alias BEFORE any handler
    # captures metadata, so persisted meta always stores `acknowledgement`
    # (the key record-filing compares against) regardless of the input name.
    if data.get("filing_ack") and not data.get("acknowledgement"):
        data["acknowledgement"] = data["filing_ack"]
    inv = None
    if ikey:
        for r in c.execute("SELECT * FROM invoices WHERE job_id=? AND source='books'", (job_id,)):
            if gst_engine.match_key({k: r[k] for k in r.keys()}) == ikey:
                inv = r
                break
        if inv is None:
            return "invoice not found in this job's books"
    elif purpose not in ("STATUTORY_DATE", "S16_EXCEPTION"):
        return "invoice not found in this job's books"
    # Client-level evidence (F-5): STATUTORY_DATE / S16_EXCEPTION may be bound
    # to firm+client+job without an invoice (nil-return clients included).
    if purpose == "IMPORT_BOE":
        boe = str(data.get("boe_no") or "").strip()
        if not boe:
            return "boe_no metadata required for IMPORT_BOE evidence"
        if not (inv["boe_no"] or "").strip():
            return "invoice has no bill-of-entry number to bind this evidence to"
        if boe != inv["boe_no"].strip():
            return "boe_no does not match the invoice's bill of entry"
    elif purpose == "IMPORT_IGST_PAYMENT":
        try:
            amount = D(data.get("amount"))
        except Exception:
            return "amount (IGST paid) required and must be numeric"
        if amount <= 0 or abs(amount - abs(D(inv["igst"] or 0))) > D("1.00"):
            return "amount must equal the invoice IGST amount (tolerance Rs 1)"
        _pd = str(data.get("payment_date") or "").strip()
        try:
            if datetime.strptime(_pd, "%Y-%m-%d").strftime("%Y-%m-%d") != _pd:
                raise ValueError
        except Exception:
            return "payment_date must be a valid YYYY-MM-DD date"
        _challan = str(data.get("challan_ref") or "").strip()
        if not re.fullmatch(r"(\d{14,18}|CPIN\d{14,16})", _challan or "", re.IGNORECASE):
            return "challan_ref must be a CIN (14-18 digits) or CPIN reference"
        _inv_ref = (inv["import_igst_ref"] or "").strip()
        if _inv_ref and _challan != _inv_ref:
            return "challan_ref does not match the invoice's recorded IGST payment reference"
        _split = data.get("tax_split") or {}
        if _split:
            try:
                if abs(D(_split.get("igst", 0)) - amount) > D("1.00"):
                    return "tax_split igst must equal the IGST amount paid"
                if any(abs(D(_split.get(h, 0))) > D("1.00") for h in ("cgst", "sgst", "cess")):
                    return "import IGST payment split must be IGST-only (cgst/sgst/cess must be zero)"
            except Exception:
                return "tax_split must be numeric"
    elif purpose == "ISD_DISTRIBUTION":
        ref = str(data.get("document_ref") or "").strip()
        if not ref:
            return "document_ref required for ISD distribution evidence"
        if (inv["isd_document_ref"] or "").strip() and ref != inv["isd_document_ref"].strip():
            return "document_ref does not match the invoice ISD reference"
    elif purpose == "STATUTORY_DATE":
        # Supporting evidence for per-FY statutory-date records (corrective §1):
        # metadata must carry the exact FY + date value it supports.
        try:
            _fyv = int(data.get("fy_start"))
        except Exception:
            return "fy_start required in STATUTORY_DATE evidence metadata"
        _dv = str(data.get("date_value") or data.get("date") or "").strip()
        try:
            if datetime.strptime(_dv, "%Y-%m-%d").strftime("%Y-%m-%d") != _dv:
                raise ValueError
        except Exception:
            return "date_value (YYYY-MM-DD) required in STATUTORY_DATE evidence metadata"
    elif purpose == "FILING_RECEIPT":
        # Verified filing receipt (R10 corrective §3): binds a portal filing date
        # + acknowledgement to this job/invoice carrier. Upload alone proves
        # nothing — record-filing additionally requires integrity verification
        # AND separate CA substantive review of this document.
        _fd = str(data.get("filing_date") or "").strip()
        try:
            if datetime.strptime(_fd, "%Y-%m-%d").strftime("%Y-%m-%d") != _fd:
                raise ValueError
        except Exception:
            return "filing_date (YYYY-MM-DD) required in filing receipt metadata"
        _ack = str(data.get("acknowledgement") or data.get("filing_ack") or "").strip()
        if not _ack:
            return "acknowledgement required in filing receipt metadata"
    elif purpose == "S16_EXCEPTION":
        # R10 corrective §2: structured, invoice-bound statutory metadata for the
        # Section 16(6) cancellation/revocation exception. The document must
        # carry parseable order dates (and order references where the client
        # record has them); CA substantive review remains a separate step.
        def _pdate(key):
            v = str(data.get(key) or "").strip()
            if not v:
                return None
            try:
                return datetime.strptime(v, "%Y-%m-%d").date()
            except Exception:
                return False
        _order = _pdate("cancellation_order_date")
        _eff = _pdate("cancellation_effective_date")
        _rev = _pdate("revocation_order_date")
        if _order is False or _eff is False or _rev is False:
            return "cancellation/revocation dates must be valid YYYY-MM-DD dates"
        if _order is None and _rev is None:
            return "S16_EXCEPTION evidence requires cancellation_order_date and revocation_order_date (Section 16(6) orders)"
        if _order is not None and _rev is not None and _rev < _order:
            return "revocation_order_date cannot precede cancellation_order_date"
        # NOTE: an effective cancellation date EARLIER than the order date is
        # valid — s.29(2) permits cancellation from a specified (retrospective)
        # date. No chronological order/effective ordering is imposed here; the
        # engine applies the statutory tests to each date separately.
        # F-6: metadata is validated against the PROPOSED dates it carries, not
        # against the currently recorded date — corrections are legitimate and
        # the statutory-date POST (which compares doc meta to the submitted
        # date, audits prev->new, and reruns affected jobs) is the control point.
    return None


def _signature_ok(filename, raw):
    """Compatibility shim: known document types now require genuine parsing
    (R10 corrective §4), not a magic-prefix check."""
    ext = os.path.splitext(filename)[1].lower()
    if ext in _MAGIC_BY_EXT:
        return _validate_document_structure(filename, raw)
    return True


def _store_evidence(c, firm_id, client_id, job_id, exception_id, filename, content_type, raw, actor, invoice_key="", purpose="", meta=None, idem_key=""):
    """Store actual document bytes, hash server-side, bind to firm/client/job/exception."""
    doc_id = str(uuid.uuid4())
    sha = hashlib.sha256(raw).hexdigest()
    rel = os.path.join("evidence", firm_id, f"{doc_id}.bin")
    path = os.path.join(DATA_DIR, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(raw)
    scope_q = "exception_id=?" if exception_id else "job_id=?"
    scope_v = exception_id or job_id
    version = c.execute(f"SELECT COUNT(*) n FROM evidence_documents WHERE {scope_q}", (scope_v,)).fetchone()["n"] + 1
    retention = (utcnow() + timedelta(days=int(os.environ.get("GST_EVIDENCE_RETENTION_DAYS", "2920")))).strftime("%Y-%m-%d %H:%M:%S")
    c.execute("INSERT INTO evidence_documents(id,firm_id,client_id,job_id,exception_id,invoice_key,purpose,meta_json,filename,content_type,size_bytes,sha256,storage_path,"
              "uploaded_by,verified_by,verified_at,version,retention_until,idem_key,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'))",
              (doc_id, firm_id, client_id, job_id, exception_id, invoice_key, purpose, json.dumps(meta or {}), filename, content_type, len(raw), sha, rel, actor, "", "", version, retention, idem_key or ""))
    audit(c, firm_id, job_id, actor, "evidence_uploaded", f"{filename} sha256={sha[:16]} version={version} size={len(raw)}")
    return {"id": doc_id, "sha256": sha, "version": version, "filename": filename}


def legal_gstin(base14):
    return base14 + gstin_checksum_digit(base14)


KDF_ITERATIONS = 600_000


def hash_password(pw):
    """Versioned v2 format: v2$pbkdf2-sha256$<iterations>$<salt_hex>$<hash_hex>."""
    salt = secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, KDF_ITERATIONS)
    return f"v2$pbkdf2-sha256${KDF_ITERATIONS}${salt.hex()}${h.hex()}"


def verify_password(pw, stored):
    """Verifies v2 (current) and v1 legacy (salt$hash @120k) formats."""
    try:
        if str(stored).startswith("v2$"):
            _v, _algo, iters, salt_hex, hash_hex = stored.split("$")
            h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt_hex), int(iters))
            return secrets.compare_digest(h.hex(), hash_hex)
        salt_hex, hash_hex = stored.split("$")
        h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt_hex), 120_000)
        return secrets.compare_digest(h.hex(), hash_hex)
    except Exception:
        return False


def needs_rehash(stored):
    try:
        if str(stored).startswith("v2$pbkdf2-sha256$"):
            return int(str(stored).split("$")[2]) < KDF_ITERATIONS
        return True
    except Exception:
        return True


DUMMY_HASH = hash_password("dummy-password-for-timing-equalization-only")


def _kdf_iterations(stored):
    """Iteration count encoded in a stored hash (v2 explicit; legacy v1 = 120k;
    empty/unparseable = 0)."""
    try:
        s = str(stored or "")
        if s.startswith("v2$pbkdf2-sha256$"):
            return int(s.split("$")[2])
        if "$" in s:
            return 120_000
    except Exception:
        pass
    return 0


def _equalise_failed_login_kdf(pw, performed_iters):
    """Top up failed-login KDF work to KDF_ITERATIONS (R10 corrective §10):
    legacy (120k) and any sub-current hashes get the remainder via a dummy
    verify, so unknown/legacy/current/empty-hash failures all cost ~600k."""
    extra = KDF_ITERATIONS - int(performed_iters or 0)
    if extra > 0:
        _parts = DUMMY_HASH.split("$")
        _parts[2] = str(extra)
        verify_password(pw, "$".join(_parts))  # result deliberately ignored (timing only)


def _stepup_ok(c, user, data):
    """Fresh step-up: password + current TOTP (counter consumed) or single-use
    recovery code. Used for MFA disable/reset and destructive operations."""
    if not verify_password(data.get("password") or "", user["password_hash"] or ""):
        return False
    accepted = totp_verify(user["mfa_secret"] or "", data.get("totp") or data.get("mfa_code") or "",
                           int(user["mfa_last_counter"] or 0))
    if accepted is not None:
        if accepted > 0:
            c.execute("UPDATE users SET mfa_last_counter=? WHERE id=?", (accepted, user["id"]))
            # R10 corrective §8: persist factor consumption IMMEDIATELY. A later
            # authorization rejection must never roll this back and allow replay.
            c.commit()
        return True
    recovery = str(data.get("recovery_code") or "").strip()
    if recovery:
        rh = c.execute("SELECT * FROM mfa_recovery_codes WHERE user_id=? AND code_hash=? AND used_at=''",
                       (user["id"], sha256_hex(recovery.upper()))).fetchone()
        if rh:
            c.execute("UPDATE mfa_recovery_codes SET used_at=datetime('now') WHERE id=?", (rh["id"],))
            c.commit()  # durable single-use consumption (see above)
            return True
    return False


def sha256_hex(s):
    return hashlib.sha256(s.encode() if isinstance(s, str) else s).hexdigest()


def _totp_code(secret_b32, counter):
    """RFC 4226/6238 TOTP (SHA-1, 6 digits, 30s step). Stdlib only."""
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def totp_verify(secret_b32, code, last_counter=0, now=None):
    """Returns accepted counter or None. Window +/-1 step; replay of an accepted
    counter (or older) is rejected via mfa_last_counter."""
    code = str(code or "").strip()
    if not code.isdigit() or len(code) != 6 or not secret_b32:
        return None
    counter = int((now or time.time()) // 30)
    for cand in (counter - 1, counter, counter + 1):
        if cand > last_counter and secrets.compare_digest(_totp_code(secret_b32, cand), code):
            return cand
    return None


def verify_chain_detailed(c, upto_id=None):
    """Recompute the audit hash chain (R4: empty hashes FAIL, correct prev_hash
    linkage required on every row). With upto_id, verifies the exact historical
    prefix a checkpoint refers to - later events do not disturb it."""
    prev, count, last_id = "", 0, 0
    q = "SELECT * FROM audit_log" + (f" WHERE id<={int(upto_id)}" if upto_id else "") + " ORDER BY id ASC"
    for r in c.execute(q):
        if int(r["chain_version"] or 1) >= 2:
            expect = _chain_hash_v2(prev, r["firm_id"], r["job_id"], r["actor"], r["action"], r["detail"], r["created_at"])
        else:
            expect = sha256_hex(f"{prev}|{r['firm_id']}|{r['job_id']}|{r['actor']}|{r['action']}|{r['detail']}|{r['created_at']}")
        if not r["entry_hash"]:
            return {"ok": False, "reason": f"entry {r['id']} has empty entry_hash", "upto_id": last_id, "head_hash": prev, "count": count}
        if expect != r["entry_hash"]:
            return {"ok": False, "reason": f"entry {r['id']} hash mismatch (altered?)", "upto_id": last_id, "head_hash": prev, "count": count}
        if (r["prev_hash"] or "") != prev:
            return {"ok": False, "reason": f"entry {r['id']} prev_hash mismatch (deleted/reordered?)", "upto_id": last_id, "head_hash": prev, "count": count}
        prev = r["entry_hash"]
        count += 1
        last_id = r["id"]
    if upto_id and last_id != upto_id:
        return {"ok": False, "reason": f"prefix truncated: expected upto_id {upto_id}, found {last_id}", "upto_id": last_id, "head_hash": prev, "count": count}
    return {"ok": True, "reason": "", "upto_id": last_id, "head_hash": prev, "count": count}


def checkpoint_hash_for(upto_id, head_hash, count):
    # v2 checkpoint commitment (legacy v1 formula still accepted by verifiers)
    return sha256_hex(f"v2|{upto_id}|{head_hash}|{count}")


SCHEMA = """
CREATE TABLE IF NOT EXISTS firms(id TEXT PRIMARY KEY, name TEXT, plan TEXT, client_limit INT);
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, firm_id TEXT, email TEXT UNIQUE, name TEXT, role TEXT, password_hash TEXT, must_change_password INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id TEXT, firm_id TEXT, csrf_token TEXT, created_at TEXT, expires_at TEXT, last_seen_at TEXT DEFAULT '', scope TEXT DEFAULT 'full');
CREATE TABLE IF NOT EXISTS mfa_recovery_codes(id TEXT PRIMARY KEY, user_id TEXT, code_hash TEXT, used_at TEXT DEFAULT '', created_at TEXT);
CREATE TABLE IF NOT EXISTS evidence_documents(id TEXT PRIMARY KEY, firm_id TEXT, client_id TEXT, job_id TEXT, exception_id TEXT DEFAULT '',
  invoice_key TEXT DEFAULT '', purpose TEXT DEFAULT '', meta_json TEXT DEFAULT '{}',
  substantive_verified_by TEXT DEFAULT '', substantive_verified_at TEXT DEFAULT '',
  filename TEXT, content_type TEXT, size_bytes INT, sha256 TEXT, storage_path TEXT, uploaded_by TEXT, verified_by TEXT DEFAULT '',
  verified_at TEXT DEFAULT '', version INT DEFAULT 1, retention_until TEXT DEFAULT '', idem_key TEXT DEFAULT '', created_at TEXT);
CREATE TABLE IF NOT EXISTS ai_decisions(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, worker_action TEXT, provider TEXT,
  input_hash TEXT, output_json TEXT, confidence REAL, accepted INT, created_at TEXT);
CREATE TABLE IF NOT EXISTS timing_events(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, actor TEXT, kind TEXT,
  event TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS login_attempts(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT, success INT, created_at TEXT);
CREATE TABLE IF NOT EXISTS password_resets(token_hash TEXT PRIMARY KEY, user_id TEXT, expires_at TEXT, used_at TEXT DEFAULT '', ip TEXT DEFAULT '', created_at TEXT);
CREATE TABLE IF NOT EXISTS destructive_confirmations(token_hash TEXT PRIMARY KEY, firm_id TEXT, actor TEXT, scope_json TEXT, expires_at TEXT, used_at TEXT DEFAULT '', created_at TEXT);
CREATE TABLE IF NOT EXISTS webhook_events(provider TEXT, firm_id TEXT, event_id TEXT, callback_type TEXT, created_at TEXT,
  PRIMARY KEY(provider, firm_id, event_id, callback_type));
CREATE TABLE IF NOT EXISTS firm_webhook_secrets(firm_id TEXT PRIMARY KEY, secret_text TEXT, created_at TEXT, revoked_at TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS statutory_dates(id TEXT PRIMARY KEY, firm_id TEXT, client_id TEXT, fy_start INT, kind TEXT,
  date_value TEXT, scope_json TEXT DEFAULT '{}', evidence_ref TEXT DEFAULT '', reason TEXT DEFAULT '', created_by TEXT, created_at TEXT,
  UNIQUE(client_id, fy_start, kind));
CREATE TABLE IF NOT EXISTS audit_checkpoints(id TEXT PRIMARY KEY, upto_audit_id INT, head_hash TEXT, entry_count INT, checkpoint_hash TEXT, created_by TEXT, firm_id TEXT DEFAULT '', created_at TEXT, firm_count INT DEFAULT 0,
  export_status TEXT DEFAULT 'not_configured', export_error TEXT DEFAULT '', exported_at TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS user_clients(user_id TEXT, client_id TEXT, PRIMARY KEY(user_id, client_id));
CREATE TABLE IF NOT EXISTS clients(id TEXT PRIMARY KEY, firm_id TEXT, name TEXT, gstin TEXT, state_code TEXT,
  contact_name TEXT, contact_email TEXT, contact_phone TEXT, active INT DEFAULT 1, is_qrmp INT DEFAULT 0, created_at TEXT);
CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, firm_id TEXT, client_id TEXT, period TEXT, status TEXT,
  due_date TEXT, human_interventions INT DEFAULT 0, reviewer_minutes INT DEFAULT 0,
  approved_by TEXT, approved_at TEXT, filing_ack TEXT, data_hash TEXT, attempt_count INT DEFAULT 0,
  last_error TEXT, created_at TEXT, UNIQUE(client_id, period));
CREATE TABLE IF NOT EXISTS invoices(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, source TEXT, invoice_no TEXT,
  date TEXT, supplier_gstin TEXT, supplier_name TEXT, taxable TEXT, cgst TEXT, sgst TEXT, igst TEXT, total TEXT, gst_rate TEXT,
  cess TEXT DEFAULT '0', doc_type TEXT DEFAULT 'INV', ims_status TEXT DEFAULT '', itc_category TEXT DEFAULT '',
  place_of_supply TEXT DEFAULT '', recipient_gstin TEXT DEFAULT '', rcm_flag TEXT DEFAULT '', rcm_tax_paid TEXT DEFAULT '',
  import_flag TEXT DEFAULT '', isd_flag TEXT DEFAULT '', is_amendment TEXT DEFAULT '', amends_invoice_no TEXT DEFAULT '',
  original_invoice_no TEXT DEFAULT '', document_id TEXT DEFAULT '', document_version INT DEFAULT 1,
  receipt_status TEXT DEFAULT '', receipt_value TEXT DEFAULT '', paid_amount TEXT DEFAULT '',
  paid_date TEXT DEFAULT '', payment_deemed_paid TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, filename TEXT, kind TEXT,
  content_hash TEXT, extracted TEXT, confidence TEXT, version_no INT DEFAULT 1, idem_key TEXT DEFAULT '', created_at TEXT);
CREATE TABLE IF NOT EXISTS exceptions(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, fingerprint TEXT, type TEXT,
  severity TEXT, invoice_no TEXT, supplier_gstin TEXT, supplier_name TEXT, doc_type TEXT DEFAULT 'INV',
  explanation TEXT, recommended_action TEXT, owner TEXT, blocks_filing INT, evidence TEXT, amount TEXT,
  evidence_ref TEXT DEFAULT '', status TEXT DEFAULT 'open', resolution_note TEXT, resolved_by TEXT, resolved_at TEXT, created_at TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS communications(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, channel TEXT,
  to_addr TEXT, subject TEXT, body TEXT, status TEXT, event_id TEXT DEFAULT '', msg_type TEXT DEFAULT 'message', created_at TEXT);
CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, firm_id TEXT, job_id TEXT,
  actor TEXT, action TEXT, detail TEXT, prev_hash TEXT DEFAULT '', entry_hash TEXT DEFAULT '', idem_key TEXT DEFAULT '', created_at TEXT);
CREATE TABLE IF NOT EXISTS recon_results(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, source TEXT, status TEXT,
  invoice_no TEXT, supplier_gstin TEXT, supplier_name TEXT, doc_type TEXT DEFAULT 'INV', taxable TEXT, tax TEXT, total TEXT, evidence TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS summaries(job_id TEXT PRIMARY KEY, firm_id TEXT, summary TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS recon_runs(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, seq INT, summary TEXT,
  data_hash TEXT, created_by TEXT, idem_key TEXT DEFAULT '', created_at TEXT);
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, package_hash TEXT, data_hash TEXT,
  summary_snapshot TEXT, approved_by TEXT, note TEXT, override_used INT DEFAULT 0, invalidated_at TEXT, idem_key TEXT DEFAULT '', created_at TEXT);
CREATE TABLE IF NOT EXISTS deletion_intents(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, evidence_id TEXT, doc_kind TEXT DEFAULT 'evidence', row_id TEXT DEFAULT '', storage_path TEXT DEFAULT '', phase TEXT, error TEXT DEFAULT '', created_at TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS idempotency_keys(firm_id TEXT, idem_key TEXT, endpoint TEXT, request_hash TEXT, response_json TEXT,
  created_at TEXT, lease_expires_at TEXT DEFAULT '', heartbeat_at TEXT DEFAULT '', claim_token TEXT DEFAULT '', PRIMARY KEY(firm_id, idem_key, endpoint));
"""

# columns added by R1 to pre-existing demo DBs (fresh DBs get them from SCHEMA)
MIGRATIONS = {
    "password_resets": [("ip", "TEXT DEFAULT ''")],
    "idempotency_keys": [("lease_expires_at", "TEXT DEFAULT ''"), ("heartbeat_at", "TEXT DEFAULT ''"), ("claim_token", "TEXT DEFAULT ''")],
    "deletion_intents": [("doc_kind", "TEXT DEFAULT 'evidence'"), ("row_id", "TEXT DEFAULT ''"), ("storage_path", "TEXT DEFAULT ''")],
    "destructive_confirmations": [],
    "users": [("password_hash", "TEXT"), ("mfa_secret", "TEXT DEFAULT ''"), ("mfa_enabled", "INT DEFAULT 0"),
              ("mfa_pending_secret", "TEXT DEFAULT ''"), ("mfa_last_counter", "INT DEFAULT 0"),
              ("must_change_password", "INT DEFAULT 0")],
    "sessions": [("last_seen_at", "TEXT DEFAULT ''"), ("scope", "TEXT DEFAULT 'full'")],
    "login_attempts": [("ip", "TEXT DEFAULT ''")],
    "audit_checkpoints": [("firm_id", "TEXT DEFAULT ''")],
    "evidence_documents": [("invoice_key", "TEXT DEFAULT ''"), ("purpose", "TEXT DEFAULT ''"),
                           ("meta_json", "TEXT DEFAULT '{}'"), ("substantive_verified_by", "TEXT DEFAULT ''"),
                           ("substantive_verified_at", "TEXT DEFAULT ''"), ("idem_key", "TEXT DEFAULT ''")],
    "clients": [("is_qrmp", "INT DEFAULT 0"), ("whatsapp_opt_in", "INT DEFAULT 0"), ("contact_verified", "INT DEFAULT 0"),
                ("legal_hold", "INT DEFAULT 0"), ("proceedings_until", "TEXT DEFAULT ''"),
                ("annual_return_filed_date", "TEXT DEFAULT ''"), ("cancellation_date", "TEXT DEFAULT ''"),
                ("revocation_date", "TEXT DEFAULT ''"), ("deleted_at", "TEXT DEFAULT ''"),
                ("annual_return_due_date", "TEXT DEFAULT ''"), ("proceedings_final_disposal_date", "TEXT DEFAULT ''"),
                ("cancellation_order_date", "TEXT DEFAULT ''"), ("cancellation_effective_date", "TEXT DEFAULT ''"),
                ("revocation_order_date", "TEXT DEFAULT ''")],
    "jobs": [("data_hash", "TEXT"), ("attempt_count", "INT DEFAULT 0"), ("last_error", "TEXT"),
             ("filing_evaluation_date", "TEXT DEFAULT ''"), ("filing_evaluation_basis", "TEXT DEFAULT ''")],
    "documents": [("version_no", "INT DEFAULT 1"), ("storage_path", "TEXT DEFAULT ''"), ("idem_key", "TEXT DEFAULT ''")],
    "exceptions": [("doc_type", "TEXT DEFAULT 'INV'"), ("evidence_ref", "TEXT DEFAULT ''"), ("updated_at", "TEXT"),
                   ("evidence_id", "TEXT DEFAULT ''"), ("ai_explanation", "TEXT DEFAULT ''"), ("ai_needs_review", "INT DEFAULT 0"),
                   ("resolved_raw_invoice", "TEXT DEFAULT ''")],
    "communications": [("msg_type", "TEXT DEFAULT 'message'"), ("event_id", "TEXT DEFAULT ''"), ("attempts", "INT DEFAULT 0"), ("last_error", "TEXT DEFAULT ''"),
                       ("provider_message_id", "TEXT DEFAULT ''"), ("direction", "TEXT DEFAULT 'out'"),
                       ("claimed_at", "TEXT DEFAULT ''"), ("claim_token", "TEXT DEFAULT ''")],
    "audit_log": [("prev_hash", "TEXT DEFAULT ''"), ("entry_hash", "TEXT DEFAULT ''"), ("chain_version", "INT DEFAULT 1"), ("idem_key", "TEXT DEFAULT ''")],
    "approvals": [("idem_key", "TEXT DEFAULT ''")],
    "recon_runs": [("idem_key", "TEXT DEFAULT ''")],
    "audit_checkpoints": [("firm_id", "TEXT DEFAULT ''"), ("firm_count", "INT DEFAULT 0"),
                          ("export_status", "TEXT DEFAULT 'not_configured'"), ("export_error", "TEXT DEFAULT ''"),
                          ("exported_at", "TEXT DEFAULT ''")],
    "invoices": [("cess", "TEXT DEFAULT '0'"), ("doc_type", "TEXT DEFAULT 'INV'"), ("ims_status", "TEXT DEFAULT ''"),
                 ("itc_category", "TEXT DEFAULT ''"), ("place_of_supply", "TEXT DEFAULT ''"),
                 ("recipient_gstin", "TEXT DEFAULT ''"), ("rcm_flag", "TEXT DEFAULT ''"),
                 ("rcm_tax_paid", "TEXT DEFAULT ''"), ("import_flag", "TEXT DEFAULT ''"),
                 ("isd_flag", "TEXT DEFAULT ''"), ("is_amendment", "TEXT DEFAULT ''"),
                 ("amends_invoice_no", "TEXT DEFAULT ''"), ("original_invoice_no", "TEXT DEFAULT ''"),
                 ("document_id", "TEXT DEFAULT ''"), ("document_version", "INT DEFAULT 1"),
                 ("source_level", "TEXT DEFAULT ''"), ("ims_applicable", "TEXT DEFAULT ''"),
                 ("itc_category_applicable", "TEXT DEFAULT ''"), ("boe_no", "TEXT DEFAULT ''"),
                 ("import_igst_ref", "TEXT DEFAULT ''"), ("isd_document_ref", "TEXT DEFAULT ''"),
                 ("blocked_credit_flag", "TEXT DEFAULT ''"), ("rcm_payment_ref", "TEXT DEFAULT ''"),
                 ("original_invoice_date", "TEXT DEFAULT ''"),
                 ("blocked_category", "TEXT DEFAULT ''"), ("blocked_source", "TEXT DEFAULT ''"),
                 ("blocked_rule_version", "TEXT DEFAULT ''"), ("blocked_reviewer", "TEXT DEFAULT ''"),
              ("receipt_status", "TEXT DEFAULT ''"), ("receipt_value", "TEXT DEFAULT ''"),
              ("paid_amount", "TEXT DEFAULT ''"), ("paid_date", "TEXT DEFAULT ''"),
              ("payment_deemed_paid", "TEXT DEFAULT ''")],
    "recon_results": [("doc_type", "TEXT DEFAULT 'INV'"), ("evidence", "TEXT DEFAULT ''"),
                      ("blockers", "TEXT DEFAULT '[]'"), ("eligibility", "TEXT DEFAULT '{}'")],
}


class FencingLost(Exception):
    """This worker's idempotency lease was reclaimed by another worker;
    its pending transaction was rolled back instead of committing (F-2)."""


class _FencedConnection(sqlite3.Connection):
    """Connection whose commit() is fenced by an idempotency claim token:
    before committing, it proves the claim still belongs to this worker
    (UPDATE ... WHERE claim_token match); zero rows -> rollback + FencingLost,
    so a stale worker can never commit side effects after reclaim."""

    _fence = None

    def commit(self):
        _f = getattr(self, "_fence", None)
        if _f:
            _firm, _key, _endpoint, _token = _f
            _cur = self.execute(
                "UPDATE idempotency_keys SET heartbeat_at=heartbeat_at"
                " WHERE firm_id=? AND idem_key=? AND endpoint=? AND claim_token=?",
                (_firm, _key, _endpoint, _token))
            if _cur.rowcount == 0:
                try:
                    super().rollback()
                except Exception:
                    pass
                raise FencingLost(f"claim {_key} on {_endpoint} no longer owned by this worker")
        return super().commit()


def conn():
    c = sqlite3.connect(DB_PATH, timeout=10, factory=_FencedConnection)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=5000")
    c.execute("PRAGMA foreign_keys=ON")
    return c


def _legacy_reset_link_genuine(c, comm):
    """Gate 2: a legacy communications row may be promoted to
    msg_type='password_reset' ONLY if it links to a genuine password_resets
    record: the event suffix must be the 16-hex prefix of that record's
    token_hash, the record's user must belong to the row's firm, and the
    user's email must equal the row recipient. Where the ENC1 payload is
    decryptable in this environment, the decrypted token's full SHA-256
    must equal the linked token_hash. The `pwreset:` prefix alone (caller-
    controllable via idempotency keys) proves NOTHING."""
    _ev = str(comm.get("event_id") or "")
    if not _ev.startswith("pwreset:"):
        return False
    _suffix = _ev[len("pwreset:"):]
    if not re.fullmatch(r"[0-9a-f]{16}", _suffix):
        return False
    _cands = c.execute(
        "SELECT pr.token_hash FROM password_resets pr JOIN users u ON u.id=pr.user_id"
        " WHERE pr.token_hash LIKE ? AND u.firm_id=? AND lower(u.email)=lower(?)",
        (_suffix + "%", comm.get("firm_id") or "", comm.get("to_addr") or "")).fetchall()
    if not _cands:
        return False
    _body = comm.get("body") or ""
    _tok = _decrypt_reset_token_from_body(_body) if "ENC1:" in _body else None
    if _tok is not None:
        return any(sha256_hex(_tok) == _cand["token_hash"] for _cand in _cands)
    # Payload not decryptable here (no/wrong reset key in this environment)
    # or legacy non-ENC1 format: the 64-bit token-hash prefix bound to
    # firm+recipient account is the strongest verifiable link; the
    # dispatcher still re-verifies decryptability, expiry and single-use
    # at delivery and fails closed.
    return True


def _backfill_legacy_pwreset_types(c):
    """Promote ONLY genuinely-linked legacy reset rows (Gate 2). Unverifiable
    rows remain ordinary messages forever (never reach token lookup).
    Returns the number promoted. Errors propagate (no silent swallow)."""
    _rows = [dict(r) for r in c.execute(
        "SELECT * FROM communications WHERE event_id LIKE 'pwreset:%'"
        " AND status IN ('queued','failed','processing')"
        " AND (msg_type IS NULL OR msg_type='' OR msg_type='message')")]
    _promoted = 0
    for _r in _rows:
        if _legacy_reset_link_genuine(c, _r):
            c.execute("UPDATE communications SET msg_type='password_reset' WHERE id=?"
                      " AND (msg_type IS NULL OR msg_type='' OR msg_type='message')", (_r["id"],))
            audit(c, _r["firm_id"], None, "system:migration", "legacy_pwreset_backfilled",
                  f"comm={_r['id']} verified_token_link=1")
            _promoted += 1
    return _promoted


def migrate(c):
    c.executescript(SCHEMA)
    for table, cols in MIGRATIONS.items():
        existing = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
        for name, decl in cols:
            if name not in existing:
                c.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
    # R3: NO automatic demo-password restoration. Users without a password hash
    # stay locked out until the bootstrap/reset process sets one explicitly.
    # Server-controlled message typing (Gate 2): legacy queued reset mails are
    # backfilled ONLY when cryptographically linked to a genuine
    # password_resets record for the same firm+recipient (event marker alone
    # is caller-controllable and is never proof). No silent exception
    # handling: migration failures propagate observably.
    _backfill_legacy_pwreset_types(c)
    # Legacy deletion intents (evidence-only era): row_id mirrors evidence_id.
    c.execute("UPDATE deletion_intents SET row_id=evidence_id WHERE (row_id IS NULL OR row_id='') AND evidence_id!=''")
    c.commit()


def _chain_hash_v2(prev, firm_id, job_id, actor, action, detail, created):
    return sha256_hex(json.dumps([prev, firm_id, job_id, actor, action, detail, created],
                                  ensure_ascii=False, separators=(",", ":")))


def audit(c, firm_id, job_id, actor, action, detail="", idem_key=None):
    """Append-only hash chain. New entries are chain_version=2 (canonical JSON
    serialization, unambiguous field boundaries); historical v1 pipe-format rows
    remain verifiable and are never rewritten (R10 §15). The idem_key receipt
    stamp (F-11) is outside the hash preimage, so history stays verifiable."""
    prev = c.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = prev["entry_hash"] if prev and prev["entry_hash"] else ""
    created = utcnow().strftime("%Y-%m-%d %H:%M:%S")
    entry_hash = _chain_hash_v2(prev_hash, firm_id, job_id, actor, action, detail, created)
    _ik = _IDEM_CTX.get("") if idem_key is None else idem_key
    c.execute("INSERT INTO audit_log(firm_id,job_id,actor,action,detail,prev_hash,entry_hash,created_at,chain_version,idem_key)"
              " VALUES(?,?,?,?,?,?,?,?,2,?)", (firm_id, job_id, actor, action, detail, prev_hash, entry_hash, created, _ik))


def verify_chain(c):
    return verify_chain_detailed(c)["ok"]


def due_date_for(period, is_qrmp=False, state_code=""):
    """Job due date: QRMP M1/M2 jobs are PMT-06 payment jobs (25th of following
    month); M3/monthly jobs are return jobs (GSTR-3B deadline)."""
    sched = gst_engine.filing_schedule(period, bool(is_qrmp), state_code)
    if is_qrmp:
        m = int(period.split("-")[1])
        if (m - 1) % 3 + 1 in (1, 2):
            return sched["pmt06_due"]
    return sched["gstr3b_due"]


def current_period(today=None):
    """The tax period currently being closed = previous calendar month in
    Asia/Kolkata (R4: statutory calendar is IST-based, not UTC)."""
    if today is None:
        from zoneinfo import ZoneInfo
        today = datetime.now(ZoneInfo("Asia/Kolkata")).date()
    y, m = today.year, today.month
    return f"{y - (m == 1):04d}-{(m - 2) % 12 + 1:02d}"


def validate_period(period):
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", period or ""):
        return "period must be YYYY-MM with month 01-12"
    from zoneinfo import ZoneInfo
    now_m = datetime.now(ZoneInfo("Asia/Kolkata")).strftime("%Y-%m")
    if period > now_m:
        return "period is in the future relative to the current calendar month (Asia/Kolkata)"
    return None


def _checkpoint_dir_probe():
    """Validate GST_CHECKPOINT_DIR for production: set, absolute, outside the
    DB directory, and probe-writable. Returns (ok, error)."""
    _d = os.environ.get("GST_CHECKPOINT_DIR", "")
    if not _d:
        return False, "GST_CHECKPOINT_DIR not configured (required in production)"
    if not os.path.isabs(_d):
        return False, "GST_CHECKPOINT_DIR must be an absolute path"
    try:
        _resolved = os.path.realpath(_d)
        _db_dir = os.path.dirname(os.path.realpath(DB_PATH))
        if _resolved == _db_dir or _resolved.startswith(_db_dir + os.sep):
            return False, "GST_CHECKPOINT_DIR inside DB directory refused"
        os.makedirs(_resolved, exist_ok=True)
        _probe = os.path.join(_resolved, f".probe-{uuid.uuid4().hex}.tmp")
        with open(_probe, "w") as _f:
            _f.write("ok")
            _f.flush()
            os.fsync(_f.fileno())
        os.unlink(_probe)
        return True, ""
    except Exception as ex:
        return False, f"GST_CHECKPOINT_DIR not writable: {ex}"


def production_gate_errors(production, demo_mode, has_tls, attested, has_demo_users,
                           checkpoint_dir_ok=True, webhook_encryption_ok=True):
    """Fail-closed production startup gate (R3 s.1/2 + corrective F-3/F-9)."""
    errs = []
    if not production:
        return errs
    if demo_mode:
        errs.append("demo mode must never run in production")
    if has_demo_users:
        errs.append("demo accounts with fixed passwords are present in this database")
    if not attested:
        errs.append("encryption attestation missing (set GST_ENCRYPTION_ATTESTED=1 only after deploy/ENCRYPTION.md controls are in place)")
    if not has_tls:
        errs.append("TLS certificate/key required in production (--tls-cert/--tls-key)")
    if not COOKIE_SECURE:
        errs.append("secure cookies disabled (GST_COOKIE_SECURE=0) not allowed in production")
    if not checkpoint_dir_ok:
        errs.append("external audit checkpoint directory required in production (GST_CHECKPOINT_DIR absolute, outside DB dir, writable)")
    if not webhook_encryption_ok:
        errs.append("webhook secret encryption key required in production (GST_WEBHOOK_SECRET_ENCRYPTION_KEY, 32-byte hex)")
    return errs


def bootstrap_ca(c):
    """Secure first-CA bootstrap from environment (no demo passwords involved).
    Requires GST_BOOTSTRAP_CA_EMAIL + GST_BOOTSTRAP_CA_PASSWORD (>=12 chars).
    The account starts must_change_password + MFA-enrollment-pending."""
    email = (os.environ.get("GST_BOOTSTRAP_CA_EMAIL") or "").strip().lower()
    pw = os.environ.get("GST_BOOTSTRAP_CA_PASSWORD") or ""
    firm_name = os.environ.get("GST_BOOTSTRAP_FIRM_NAME") or "My CA Firm"
    if not email or len(pw) < 12:
        raise RuntimeError("bootstrap requires GST_BOOTSTRAP_CA_EMAIL and GST_BOOTSTRAP_CA_PASSWORD (>=12 chars)")
    if c.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        raise RuntimeError("bootstrap refused: users already exist")
    fid = "firm-" + uuid.uuid4().hex[:8]
    c.execute("INSERT INTO firms VALUES(?,?,?,?)", (fid, firm_name, "Growth", 75))
    c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash,must_change_password) VALUES(?,?,?,?,?,?,1)",
              ("u-bootstrap-ca", fid, email, "Bootstrap CA (change password + enrol MFA)", "ca", hash_password(pw)))
    audit(c, fid, None, email, "bootstrap_ca_created", "must_change_password=1 mfa_required=1")
    c.commit()
    return fid


def ensure_period_jobs(c, period, actor="system:scheduler"):
    """Recurring automation (R3 s.11): idempotently create the period job for
    every active client. Returns count created."""
    created = 0
    for cl in c.execute("SELECT * FROM clients WHERE active=1"):
        jid = f"job-{cl['id']}-{period}"
        cur = c.execute("INSERT OR IGNORE INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                        " VALUES(?,?,?,?,?,?,datetime('now'))",
                        (jid, cl["firm_id"], cl["id"], period, "documents_requested",
                         due_date_for(period, cl["is_qrmp"], cl["state_code"])))
        if cur.rowcount:
            created += 1
            audit(c, cl["firm_id"], jid, actor, "job_created_auto", period)
    c.commit()
    return created


def recover_interrupted(c, actor="system:startup"):
    """Resume interrupted work after restart: jobs with ingested documents but
    no reconciliation summary are re-run from stored documents."""
    recovered = 0
    rows = c.execute("SELECT j.id,j.firm_id FROM jobs j WHERE j.status NOT IN ('filed','closed','approved')"
                     " AND EXISTS(SELECT 1 FROM invoices i WHERE i.job_id=j.id)"
                     " AND NOT EXISTS(SELECT 1 FROM summaries s WHERE s.job_id=j.id)").fetchall()
    for r in rows:
        try:
            _run_reconciliation(c, r["firm_id"], r["id"], actor)
            recovered += 1
        except Exception:
            c.rollback()
    if recovered:
        c.commit()
    return recovered


def parse_csv_rows(text):
    rows = []
    rdr = csv.DictReader(io.StringIO(text))
    if not rdr.fieldnames or "invoice_no" not in [f.strip().lower() for f in rdr.fieldnames if f]:
        raise ValueError("CSV must include an invoice_no header column")
    for r in rdr:
        if not r.get("invoice_no"):
            continue
        rows.append({(k or "").strip().lower(): (v or "").strip() for k, v in r.items()})
    return rows


def seed_demo(c, demo_mode=False):
    """R3: demo seeding requires explicit demo mode. Production startup never
    calls this; tests/harness pass demo_mode=True deliberately."""
    if not demo_mode:
        raise RuntimeError("seed_demo requires explicit demo_mode=True (production must use --bootstrap-ca)")
    if c.execute("SELECT COUNT(*) FROM firms").fetchone()[0]:
        return
    c.executescript(SCHEMA)
    c.executemany("INSERT INTO firms VALUES(?,?,?,?)",
                  [("firm-sharma", "Sharma & Co. Chartered Accountants", "Growth", 75),
                   ("firm-patel", "Patel Associates", "Solo", 20)])
    users = [("u-sharma-ca", "firm-sharma", "ca@sharmaca.in", "R. Sharma, FCA (Reviewer)", "ca"),
             ("u-sharma-ca2", "firm-sharma", "ca2@sharmaca.in", "Second CA (four-eyes verifier)", "ca"),
             ("u-sharma-staff", "firm-sharma", "staff@sharmaca.in", "Priya Nair (Staff)", "staff"),
             ("u-patel-ca", "firm-patel", "ca@patelassociates.in", "A. Patel, FCA (Reviewer)", "ca")]
    for uid, fid, email, name, role in users:
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash) VALUES(?,?,?,?,?,?)",
                  (uid, fid, email, name, role, hash_password(DEMO_PASSWORDS[email])))
    clients = [
        ("cl-acme", "firm-sharma", "Acme Retail Pvt Ltd", legal_gstin("27AABCA7788B1Z"), "27",
         "Rohan Mehta", "accounts@acmeretail.example", "+91 98200 11111", 0),
        ("cl-verde", "firm-sharma", "Verde Foods LLP", legal_gstin("29AAKCV3344C1Z"), "29",
         "Kavya Rao", "finance@verdefoods.example", "+91 98450 22222", 1),
        ("cl-northwind", "firm-sharma", "Northwind Textiles", legal_gstin("24AAKCN5566D1Z"), "24",
         "Dev Shah", "accounts@northwind.example", "+91 98980 33333", 0),
        ("cl-patel1", "firm-patel", "Patel Client Traders", legal_gstin("27AABCP9900E1Z"), "27",
         "Imran Sheikh", "imran@patelclient.example", "+91 98111 44444", 0),
    ]
    # Acme has verified contact + WhatsApp opt-in (consent gate demo); others have not.
    _optin = {"cl-acme": (1, 1)}
    c.executemany("INSERT INTO clients(id,firm_id,name,gstin,state_code,contact_name,contact_email,contact_phone,is_qrmp,whatsapp_opt_in,contact_verified,created_at)"
                  " VALUES(?,?,?,?,?,?,?,?,?,?,?,datetime('now'))",
                  [x + _optin.get(x[0], (0, 0)) for x in clients])
    # staff client-level assignments: Acme + Verde only (Northwind is CA-only for staff)
    c.executemany("INSERT INTO user_clients VALUES(?,?)",
                  [("u-sharma-staff", "cl-acme"), ("u-sharma-staff", "cl-verde")])
    for x in clients:
        cid, fid, state_code, is_qrmp = x[0], x[1], x[4], x[8]
        c.execute("INSERT INTO jobs(id,firm_id,client_id,period,status,due_date,created_at) VALUES(?,?,?,?,?,?,datetime('now'))",
                  (f"job-{cid}-{DEMO_PERIOD}", fid, cid, DEMO_PERIOD, "documents_requested", due_date_for(DEMO_PERIOD, is_qrmp, state_code)))
    c.commit()
    with open(os.path.join(ROOT, "sample_data", "purchase_register.csv")) as f:
        _ingest_csv(c, "firm-sharma", "job-cl-acme-2026-11", "books", f.read(), "purchase_register.csv", "system:seed")
    with open(os.path.join(ROOT, "sample_data", "gstr2b.csv")) as f:
        _ingest_csv(c, "firm-sharma", "job-cl-acme-2026-11", "gstr2b", f.read(), "gstr2b.csv", "system:seed")
    _run_reconciliation(c, "firm-sharma", "job-cl-acme-2026-11", "system:seed")
    c.commit()
    enrich_exceptions(c, "firm-sharma", "job-cl-acme-2026-11", actor="system:seed")
    c.commit()


INV_FIELDS = ["invoice_no", "date", "supplier_gstin", "supplier_name", "taxable", "cgst", "sgst", "igst", "total",
              "gst_rate", "cess", "doc_type", "ims_status", "itc_category", "place_of_supply", "recipient_gstin",
              "rcm_flag", "rcm_tax_paid", "import_flag", "isd_flag", "is_amendment", "amends_invoice_no", "original_invoice_no",
              "source_level", "ims_applicable", "itc_category_applicable", "boe_no", "import_igst_ref",
              "isd_document_ref", "blocked_credit_flag", "rcm_payment_ref", "original_invoice_date",
              "blocked_category", "blocked_source", "blocked_rule_version", "blocked_reviewer",
              "receipt_status", "receipt_value", "paid_amount", "paid_date", "payment_deemed_paid"]


def _doc_version(c, firm_id, job_id, kind):
    n = c.execute("SELECT COUNT(*) n FROM documents WHERE job_id=? AND kind=?", (job_id, kind)).fetchone()["n"]
    return n + 1


# R5: key normalisation lives in gst_import (versioned adapters); kept as shim for callers.
_normalize_row_keys = gst_import.normalize_row_keys


class PeriodMismatchError(ValueError):
    pass


def _normalize_declared_period(v):
    v = str(v or "").strip()
    if re.fullmatch(r"\d{4}-\d{2}", v):
        return v
    if re.fullmatch(r"\d{6}", v):  # MMYYYY portal style, e.g. 112026
        return f"{v[2:]}-{v[:2]}"
    if re.fullmatch(r"\d{4}", v):
        return None
    for fmt in ("%b-%Y", "%B-%Y", "%b%Y", "%B%Y"):
        try:
            from datetime import datetime as _dt
            return _dt.strptime(v.title(), fmt).strftime("%Y-%m")
        except Exception:
            continue
    return None


def _promote_staged(staged):
    for src, dst in staged or []:
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        os.replace(src, dst)


def _discard_staged(staged):
    for src, _dst in staged or []:
        try:
            os.unlink(src)
        except Exception:
            pass


def _promote_staged_safe(staged, c, firm_id, job_id):
    """Promote staged import files after DB commit (R8 WS5). On failure the
    committed document is marked original_unavailable (never falsely 'retained')
    and an audit record is written. Returns list of failed final paths."""
    failures = []
    for src, dst in staged or []:
        try:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            os.replace(src, dst)
        except Exception as ex:
            failures.append(dst)
            rel = os.path.relpath(dst, DATA_DIR) if os.path.isabs(dst) else dst
            doc = c.execute("SELECT * FROM documents WHERE storage_path=?", (rel,)).fetchone()
            if doc:
                try:
                    meta = json.loads(doc["extracted"] or "{}")
                except Exception:
                    meta = {}
                meta["original_unavailable"] = True
                meta["promotion_error"] = str(ex)[:200]
                c.execute("UPDATE documents SET extracted=? WHERE id=?", (json.dumps(meta), doc["id"]))
            audit(c, firm_id, job_id, "system:importer", "import_promotion_failed", f"path={rel} error={str(ex)[:160]}")
            try:
                os.unlink(src)
            except Exception:
                pass
    return failures


def sweep_orphan_imports(c):
    """Crash recovery + orphan reconciliation (R8 WS5):
    1. Staged files whose document row COMMITTED (final path referenced) are promoted
       and hash-verified; hash mismatch marks the document original_unavailable.
    2. Staged files with no committed reference are deleted.
    3. Final files no document references are deleted as orphans."""
    promoted = marked = removed = 0
    staging_dir = os.path.join(DATA_DIR, "imports", ".staging")
    if os.path.isdir(staging_dir):
        for fn in os.listdir(staging_dir):
            full = os.path.join(staging_dir, fn)
            if not os.path.isfile(full):
                continue
            doc_id = fn.rsplit(".", 1)[0]
            doc = next((r for r in c.execute("SELECT * FROM documents WHERE storage_path!=''")
                        if doc_id in (r["storage_path"] or "")), None)
            if doc:
                final_full = os.path.join(DATA_DIR, doc["storage_path"])
                try:
                    with open(full, "rb") as _f:
                        _sha = hashlib.sha256(_f.read()).hexdigest()
                except Exception:
                    _sha = None
                if _sha == doc["content_hash"]:
                    try:
                        os.makedirs(os.path.dirname(final_full), exist_ok=True)
                        os.replace(full, final_full)
                        promoted += 1
                        continue
                    except Exception:
                        pass
                # hash mismatch or promotion failure: mark unavailable, never claim retained
                try:
                    _meta = json.loads(doc["extracted"] or "{}")
                except Exception:
                    _meta = {}
                _meta["original_unavailable"] = True
                _meta["recovery"] = "staged_hash_mismatch_or_promotion_failure"
                c.execute("UPDATE documents SET extracted=? WHERE id=?", (json.dumps(_meta), doc["id"]))
                audit(c, doc["firm_id"], doc["job_id"], "system:retention", "import_original_unavailable", f"doc={doc['id']}")
                marked += 1
                try:
                    os.unlink(full)
                except Exception:
                    pass
            else:
                try:
                    os.unlink(full); removed += 1
                except Exception:
                    pass
    referenced = {r["storage_path"] for r in c.execute("SELECT storage_path FROM documents WHERE storage_path!=''")}
    base = os.path.join(DATA_DIR, "imports")
    if os.path.isdir(base):
        for root, _dirs, files in os.walk(base):
            if ".staging" in root:
                continue
            for fn in files:
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, DATA_DIR)
                if rel not in referenced:
                    try:
                        os.unlink(full); removed += 1
                    except Exception:
                        pass
    if promoted or marked or removed:
        audit(c, "system", None, "system:retention", "import_recovery_sweep", f"promoted={promoted} marked_unavailable={marked} orphans_removed={removed}")
    return {"promoted": promoted, "marked_unavailable": marked, "orphans_removed": removed}


def _insert_rows(c, firm_id, job_id, source, rows, filename, actor, fmt, content_hash, meta=None, raw_bytes=None, _staged=None, idem_key=""):
    declared = _normalize_declared_period((meta or {}).get("declared_period")) if meta else None
    if declared:
        job_row = c.execute("SELECT period FROM jobs WHERE id=?", (job_id,)).fetchone()
        if job_row and declared != job_row["period"]:
            raise PeriodMismatchError(f"declared tax period {declared} does not match job period {job_row['period']}")
    invalidate_approval(c, firm_id, job_id, actor, "financial records changed (re-upload)")
    version = _doc_version(c, firm_id, job_id, source)
    doc_id = str(uuid.uuid4())
    storage_path = ""
    if raw_bytes is not None:
        ext = {"csv": ".csv", "json": ".json", "excel": ".xlsx"}.get(fmt, ".bin")
        storage_path = os.path.join("imports", firm_id, doc_id + ext)
        final_full = os.path.join(DATA_DIR, storage_path)
        # R7 WS5: staged private file first; promoted only after the caller's DB commit.
        staging_full = os.path.join(DATA_DIR, "imports", ".staging", doc_id + ".tmp")
        os.makedirs(os.path.dirname(staging_full), exist_ok=True)
        with open(staging_full, "wb") as f:
            f.write(raw_bytes)
        if _staged is not None:
            _staged.append((staging_full, final_full))
        else:
            os.makedirs(os.path.dirname(final_full), exist_ok=True)
            os.replace(staging_full, final_full)
    extracted = {"rows": len(rows), "format": fmt, "source": source, "parser_version": gst_import.PARSER_VERSION}
    if meta:
        extracted.update({k: v for k, v in meta.items() if v not in (None, "")})
    c.execute("INSERT INTO documents(id,firm_id,job_id,filename,kind,content_hash,extracted,confidence,version_no,storage_path,idem_key,created_at)"
              " VALUES(?,?,?,?,?,?,?,?,?,?,?,datetime('now'))",
              (doc_id, firm_id, job_id, filename, source, content_hash,
               json.dumps(extracted), json.dumps({"rows": 1.0}), version, storage_path, idem_key or ""))
    c.execute("DELETE FROM invoices WHERE job_id=? AND source=?", (job_id, source))  # idempotent re-upload
    cols = ",".join(INV_FIELDS)
    ph = ",".join("?" * len(INV_FIELDS))
    for r in rows:
        vals = [r.get(f, "") for f in INV_FIELDS]
        c.execute(f"INSERT INTO invoices(id,firm_id,job_id,source,{cols},document_id,document_version) VALUES(?,?,?,?,{ph},?,?)",
                  [str(uuid.uuid4()), firm_id, job_id, source, *vals, doc_id, version])
    audit(c, firm_id, job_id, actor, f"document_ingested:{source}",
          f"{filename} v{version} ({len(rows)} rows, {fmt}) sha256={content_hash[:12]} provenance=hash+source+period+version")
    return len(rows)


def _ingest_csv(c, firm_id, job_id, source, text, filename, actor, meta=None, _staged=None, idem_key=""):
    # R6 WS3: the real API path uses the versioned CSV adapter (alias canonicalisation,
    # duplicate-header quarantine) - not the legacy ad-hoc parser.
    try:
        rows, ameta = gst_import.CsvAdapter().parse(text)
    except gst_import.QuarantineError as e:
        raise ValueError(str(e))
    merged = dict(meta or {})
    merged.update({k: v for k, v in ameta.items() if k not in merged})
    return _insert_rows(c, firm_id, job_id, source, rows, filename, actor, "csv", sha256_hex(text), merged,
                        raw_bytes=text.encode(), _staged=_staged, idem_key=idem_key)


def _ingest_json(c, firm_id, job_id, source, text, filename, actor, _staged=None, idem_key=""):
    """Portal JSON via versioned adapter (R5 WS4): parse fully, then ingest."""
    try:
        rows, meta = gst_import.JsonPortalAdapter().parse(text)
    except gst_import.QuarantineError as e:
        raise ValueError(str(e))
    return _insert_rows(c, firm_id, job_id, source, rows, filename, actor, "json", sha256_hex(text), meta,
                        raw_bytes=text.encode(), _staged=_staged, idem_key=idem_key)


def _ingest_excel(c, firm_id, job_id, source, raw, filename, actor, meta=None, _staged=None, idem_key=""):
    """XLSX via hardened versioned adapter (R5 WS4)."""
    try:
        rows, ameta = gst_import.ExcelAdapter().parse(raw)
    except gst_import.QuarantineError as e:
        raise ValueError(str(e))
    merged = dict(meta or {})
    merged.update({k: v for k, v in ameta.items() if k not in merged})
    return _insert_rows(c, firm_id, job_id, source, rows, filename, actor, "excel", sha256_hex(raw), merged,
                        raw_bytes=raw, _staged=_staged, idem_key=idem_key)


def fingerprint(exc):
    return sha256_hex(f"{exc['type']}|{exc.get('doc_type','INV')}|{exc['invoice_no']}|{exc['supplier_gstin']}|{exc.get('amount','')}")[:24]


def _data_hash(c, job_id):
    rows = c.execute("SELECT source,invoice_no,supplier_gstin,doc_type,taxable,cgst,sgst,igst,cess,total,ims_status,itc_category,"
                     "rcm_flag,import_flag,isd_flag,amends_invoice_no,original_invoice_no,receipt_status,receipt_value,"
                     "paid_amount,paid_date,payment_deemed_paid FROM invoices WHERE job_id=?"
                     " ORDER BY source,supplier_gstin,invoice_no,doc_type,taxable", (job_id,)).fetchall()
    return sha256_hex(json.dumps([dict(r) for r in rows], sort_keys=True))


def compute_package_hash(c, firm_id, job):
    core = build_package_core(c, firm_id, job)
    return sha256_hex(json.dumps(core, sort_keys=True, default=str))


def build_package_core(c, firm_id, job):
    detail = job_detail(c, firm_id, job, for_package=True)
    s = detail["summary"] or {}
    return {
        "client": job["client_name"], "period": job["period"], "due_date": job["due_date"],
        "summary": s,
        "results": [(r["source"], r["status"], r["invoice_no"], r["supplier_gstin"], r["taxable"], r["tax"]) for r in detail["results"]],
        "exceptions": [(e["fingerprint"], e["status"]) for e in detail["exceptions"]],
        "documents": [(d["filename"], d["kind"], d.get("version_no")) for d in detail["documents"]],
        "evidence_documents": [(d["id"], _current_evidence_sha(d), bool(d["verified_at"])) for d in
                               c.execute("SELECT id,sha256,verified_at,storage_path FROM evidence_documents WHERE job_id=? ORDER BY id", (job["id"],))],
        "data_hash": job.get("data_hash"),
    }


def invalidate_approval(c, firm_id, job_id, actor, reason):
    """Approvals are bound to an exact data version. Any financial change after
    approval invalidates the snapshot (marked, never deleted) and reopens review."""
    job = c.execute("SELECT status FROM jobs WHERE id=? AND firm_id=?", (job_id, firm_id)).fetchone()
    if not job or job["status"] != "approved":
        return False
    c.execute("UPDATE approvals SET invalidated_at=datetime('now') WHERE job_id=? AND firm_id=? AND invalidated_at IS NULL",
              (job_id, firm_id))
    try_transition(c, firm_id, job_id, "awaiting_review", actor, "approval_invalidated")
    audit(c, firm_id, job_id, actor, "approval_invalidated", reason)
    return True


def _eligibility_snapshot(c, job_id):
    """Per-invoice Section 16 eligibility snapshot (R10 corrective §4): keyed by
    (source, supplier GSTIN, invoice no) with deadline, filing-date basis,
    exception path, blockers and claim-ready amount per invoice."""
    snap = {}
    for r in c.execute("SELECT source,supplier_gstin,invoice_no,doc_type,blockers,eligibility FROM recon_results WHERE job_id=?", (job_id,)):
        try:
            elig = json.loads(r["eligibility"] or "{}")
            blockers = tuple(json.loads(r["blockers"] or "[]"))
        except Exception:
            elig, blockers = {}, ()
        s16 = elig.get("s16") or {}
        # Drift tuple = statutory DECISIONS (deadline, exception path, blockers,
        # amount). Filing-date basis/date are provenance inputs recorded in the
        # snapshot rows but a provenance-only change with identical decisions is
        # not an eligibility change (e.g. intended due date vs recorded today).
        # Identity includes doc_type (corrective §5): an invoice and a debit/
        # credit note sharing supplier+number are distinct eligibility rows.
        snap[(r["source"], r["supplier_gstin"], r["invoice_no"], r["doc_type"])] = (
            s16.get("s16_4_deadline"), s16.get("exception_applied"),
            blockers, elig.get("claim_ready_amount"))
    return snap


def _run_reconciliation(c, firm_id, job_id, actor, return_filing_date=None, filing_date_basis=None):
    """Idempotent, resumable: safe to re-run any number of times. Open exceptions
    keep their identity/age/evidence across runs (merge by fingerprint); vanished
    ones are marked cleared, never silently deleted. Writes a versioned run row."""
    if not c.in_transaction:
        c.execute("BEGIN IMMEDIATE")
    job = c.execute("SELECT * FROM jobs WHERE id=? AND firm_id=?", (job_id, firm_id)).fetchone()
    client = c.execute("SELECT state_code,gstin,is_qrmp,annual_return_filed_date,cancellation_date,revocation_date,"
                       " cancellation_order_date,cancellation_effective_date,revocation_order_date "
                       "FROM clients WHERE id=?", (job["client_id"],)).fetchone()

    def load(source):
        return [{k: r[k] for k in r.keys() if k not in ("id", "firm_id", "job_id", "source", "document_id", "document_version")}
                for r in c.execute("SELECT * FROM invoices WHERE job_id=? AND source=?", (job_id, source))]

    # R4 cross-period sets (distinct histories - a portal appearance is NOT a claim):
    #  prior_books = earlier book entries; prior_portal = earlier 2B appearances;
    #  prior_claimed = books in jobs that were CA-approved (valid snapshot) or filed.
    claimed_jobs = {r["id"] for r in c.execute(
        "SELECT j.id FROM jobs j WHERE j.firm_id=? AND j.client_id=? AND j.id!=?"
        " AND (j.status IN ('filed','closed') OR EXISTS(SELECT 1 FROM approvals a WHERE a.job_id=j.id AND a.invalidated_at IS NULL))",
        (firm_id, job["client_id"], job_id))}
    prior_books, prior_portal, prior_claimed = set(), set(), set()
    for r in c.execute("SELECT i.*, j.id AS _job FROM invoices i JOIN jobs j ON j.id=i.job_id"
                       " WHERE i.firm_id=? AND j.client_id=? AND j.id!=?", (firm_id, job["client_id"], job_id)):
        k = gst_engine.match_key({kk: r[kk] for kk in r.keys() if not kk.startswith("_")})
        if r["source"] == "books":
            prior_books.add(k)
            if r["_job"] in claimed_jobs:
                prior_claimed.add(k)
        elif r["source"] in ("gstr2b", "gstr2bq"):
            prior_portal.add(k)
    # R8 WS2: ONE central resolver rehashes every candidate file at financial-use
    # time. Tampered/missing/unverified/wrongly-bound evidence contributes nothing.
    _ev_sets = _verified_evidence_sets(c, firm_id, job_id)
    verified_keys = _ev_sets["generic"]
    # Evidence-backed resolutions are revalidated too: if their evidence died
    # (tampered/deleted/unverified), the exception REOPENS and its blocker returns.
    # Interpretive resolutions without documentary evidence (e.g. collision) stay
    # distinct and are not reopened by evidence state.
    resolved_blockers = set()
    for ex in c.execute("SELECT * FROM exceptions WHERE job_id=? AND status='resolved'", (job_id,)):
        if ex["evidence_id"]:
            _doc = c.execute("SELECT * FROM evidence_documents WHERE id=? AND firm_id=? AND job_id=?",
                             (ex["evidence_id"], firm_id, job_id)).fetchone()
            if _doc and _evidence_doc_valid(c, _doc):
                resolved_blockers.add((ex["type"], (ex["supplier_gstin"] or "").strip().upper(),
                                        (ex["resolved_raw_invoice"] or ex["invoice_no"] or "").strip(), ex["doc_type"]))
            else:
                c.execute("UPDATE exceptions SET status='open', resolution_note=COALESCE(resolution_note,'') || ' [REOPENED: supporting evidence no longer valid at rerun]',"
                          " resolved_by='', resolved_at=NULL, updated_at=datetime('now') WHERE id=?", (ex["id"],))
                audit(c, firm_id, job_id, actor, "evidence_backed_resolution_reopened",
                      f"exception={ex['id']} type={ex['type']} evidence={ex['evidence_id']}")
        else:
            resolved_blockers.add((ex["type"], (ex["supplier_gstin"] or "").strip().upper(),
                                    (ex["resolved_raw_invoice"] or ex["invoice_no"] or "").strip(), ex["doc_type"]))
    portal_rows = load("gstr2b") + load("gstr2bq")
    # Per-FY statutory dates (R10 corrective §7): annual-return DUE/FIELD dates are
    # strictly per financial year; a value for one FY never affects another.
    _smap = _statutory_date_map(c, job["client_id"])
    _filed_by_fy = {fy: row["date_value"] for (k, fy), row in _smap.items()
                    if k == "annual_return_filed" and row.get("date_value")}
    if not _filed_by_fy and client["annual_return_filed_date"]:
        _filed_by_fy = {int((client["annual_return_filed_date"] or "")[:4]) - 1: client["annual_return_filed_date"]}
    results, exceptions, summary = gst_engine.reconcile(
        load("books"), portal_rows, client["state_code"], client["gstin"],
        prior_book_keys=prior_books, prior_claimed_keys=prior_claimed,
        prior_portal_keys=prior_portal, verified_evidence_keys=set(), resolved_blockers=resolved_blockers,
        rcm_verified_keys=_ev_sets["rcm"], import_boe_keys=_ev_sets["import_boe"],
        import_igst_keys=_ev_sets["import_igst"], isd_verified_keys=_ev_sets["isd"],
        claim_period=job["period"],
        annual_return_dates=_filed_by_fy or None,
        # Explicit filing/evaluation date: ACTUAL s.39 filing date at record-filing
        # (threaded in), otherwise the engine derives the INTENDED statutory due
        # date for this claim period (QRMP-aware via is_qrmp/state). Never period-end.
        return_filing_date=return_filing_date or (job["filing_evaluation_date"] or None),
        filing_date_basis=filing_date_basis or (job["filing_evaluation_basis"] or None),
        is_qrmp=bool(client["is_qrmp"]),
        cancellation_order_date=(_sd_value(_smap, "cancellation_order")
                                 or client["cancellation_order_date"] or client["cancellation_date"]) or None,
        cancellation_effective_date=(_sd_value(_smap, "cancellation_effective")
                                     or client["cancellation_effective_date"] or client["cancellation_order_date"]
                                     or client["cancellation_date"]) or None,
        revocation_order_date=(_sd_value(_smap, "revocation_order")
                               or client["revocation_order_date"] or client["revocation_date"]) or None,
        s16_exception_keys=_ev_sets["s16"])
    data_hash = _data_hash(c, job_id)

    c.execute("DELETE FROM recon_results WHERE job_id=?", (job_id,))
    for r in results:
        c.execute("INSERT INTO recon_results VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (str(uuid.uuid4()), firm_id, job_id, r["source"], r["status"], r["invoice_no"],
                   r["supplier_gstin"], r["supplier_name"], r.get("doc_type", "INV"), r["taxable"], r["tax"], r["total"],
                   r.get("evidence", ""), json.dumps(r.get("blockers") or []), json.dumps(r.get("eligibility") or {})))
    # merge exceptions by fingerprint (preserve id, created_at, status, evidence, notes)
    existing = {r["fingerprint"]: dict(r) for r in
                c.execute("SELECT * FROM exceptions WHERE job_id=?", (job_id,))}
    new_fps = set()
    for e in exceptions:
        fp = fingerprint(e)
        if fp in new_fps:
            continue  # duplicate books rows raise identical fingerprints; store one row per fingerprint per run
        new_fps.add(fp)
        if fp in existing:
            ex = existing[fp]
            if ex["status"] in ("open", "awaiting_verification"):
                c.execute("UPDATE exceptions SET explanation=?,recommended_action=?,evidence=?,amount=?,updated_at=datetime('now') WHERE id=?",
                          (e["explanation"], e["recommended_action"], e["evidence"], e["amount"], ex["id"]))
            continue  # resolved/cleared history is immutable evidence
        c.execute("INSERT INTO exceptions(id,firm_id,job_id,fingerprint,type,severity,invoice_no,supplier_gstin,"
                  "supplier_name,doc_type,explanation,recommended_action,owner,blocks_filing,evidence,amount,status,created_at,updated_at)"
                  " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'open',datetime('now'),datetime('now'))",
                  (str(uuid.uuid4()), firm_id, job_id, fp, e["type"], e["severity"], e["invoice_no"],
                   e["supplier_gstin"], e["supplier_name"], e.get("doc_type", "INV"), e["explanation"],
                   e["recommended_action"], e["owner"], 1 if e["blocks_filing"] else 0, e["evidence"], e["amount"]))
    for fp, ex in existing.items():
        if fp not in new_fps and ex["status"] in ("open", "awaiting_verification"):
            c.execute("UPDATE exceptions SET status='cleared', resolution_note='Cleared by reconciliation rerun (no longer raised)',"
                      " updated_at=datetime('now') WHERE id=?", (ex["id"],))
    # R4 s.9.2: AI enrichment deliberately NOT in this financial transaction.
    # Callers invoke enrich_exceptions() after commit (see upload/rerun paths + scheduler).
    c.execute("DELETE FROM summaries WHERE job_id=?", (job_id,))
    c.execute("INSERT INTO summaries VALUES(?,?,?,datetime('now'))", (job_id, firm_id, json.dumps(summary)))
    seq = c.execute("SELECT COALESCE(MAX(seq),0)+1 s FROM recon_runs WHERE job_id=?", (job_id,)).fetchone()["s"]
    c.execute("INSERT INTO recon_runs(id,firm_id,job_id,seq,summary,data_hash,created_by,idem_key,created_at)"
              " VALUES(?,?,?,?,?,?,?,?,datetime('now'))",
              (str(uuid.uuid4()), firm_id, job_id, seq, json.dumps(summary), data_hash, actor, _IDEM_CTX.get("")))
    open_blocking = c.execute(f"SELECT COUNT(*) n FROM exceptions WHERE job_id=? AND status IN {OPEN_EXC} AND blocks_filing=1",
                              (job_id,)).fetchone()["n"]
    cur = job["status"]
    if cur == "approved":
        new_status = cur  # approval invalidation is handled explicitly by mutating endpoints
    elif open_blocking:
        new_status = "exceptions_open"
    else:
        new_status = "awaiting_review"
    try_transition(c, firm_id, job_id, new_status, actor, "reconciliation_run")
    c.execute("UPDATE jobs SET data_hash=?, last_error=NULL WHERE id=?", (data_hash, job_id))
    summary["exceptions"] = c.execute(f"SELECT COUNT(*) n FROM exceptions WHERE job_id=? AND status IN {OPEN_EXC}", (job_id,)).fetchone()["n"]
    audit(c, firm_id, job_id, actor, "reconciliation_run",
          f"seq={seq} matched={summary['matched']}/{summary['books_count']} blocking={open_blocking} status={new_status}")
    return summary


def _validate_ai_citations(c, firm_id, job, citations):
    """R6 WS6: citations must RESOLVE against the registry (effective by the tax
    period being explained) or actual firm/job-scoped DB records. Prefix-only
    acceptance is gone: evidence-doc ids must exist, be verified, and belong to
    this firm+job; evidence:/exception: refs must match real rows of this job."""
    import calendar as _cal
    y, m = map(int, job["period"].split("-"))
    period_end = f"{y:04d}-{m:02d}-{_cal.monthrange(y, m)[1]:02d}"
    registry = {s["id"]: s for s in ai_worker.SOURCE_REGISTRY}
    for cit in citations or []:
        cit = str(cit)
        if cit in registry:
            if registry[cit].get("effective", "0000-01-01") > period_end:
                return cit
            continue
        if cit.startswith("evidence-doc:"):
            doc = c.execute("SELECT * FROM evidence_documents WHERE id=? AND firm_id=? AND job_id=? AND verified_at!=''",
                            (cit.split(":", 1)[1], firm_id, job["id"])).fetchone()
            if not doc:
                return cit
            # R7: a document altered after verification must not remain a valid citation
            try:
                with open(os.path.join(DATA_DIR, doc["storage_path"]), "rb") as _f:
                    _actual = hashlib.sha256(_f.read()).hexdigest()
            except Exception:
                return cit
            if _actual != doc["sha256"]:
                return cit
            continue
        if cit.startswith("evidence:"):
            ref = cit.split(":", 1)[1]
            hit = c.execute("SELECT 1 FROM exceptions WHERE job_id=? AND evidence=?", (job["id"], ref)).fetchone()
            if not hit:
                return cit
            continue
        if cit.startswith("exception:"):
            rest = cit.split(":", 1)[1]
            if "/" not in rest:
                return cit
            etype, einv = rest.split("/", 1)
            hit = c.execute("SELECT 1 FROM exceptions WHERE job_id=? AND type=? AND invoice_no=?",
                            (job["id"], etype, einv)).fetchone()
            if not hit:
                return cit
            continue
        if cit in ai_worker.EXTRACTOR_REGISTRY:
            continue
        return cit
    return None


def enrich_exceptions(c, firm_id, job_id, actor="system:ai-worker"):
    """Post-commit AI enrichment (R4 s.9.2): runs OUTSIDE the financial write
    transaction, in its own commit. Explanations only - never eligibility,
    transitions, or approvals. Every decision is audited in ai_decisions."""
    n = 0
    job_row = c.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    job_dict = dict(job_row) if job_row else {"id": job_id, "period": current_period()}
    for ex in c.execute("SELECT * FROM exceptions WHERE job_id=? AND status='open' AND (ai_explanation='' OR ai_explanation IS NULL)", (job_id,)):
        try:
            out = AI_WORKER.execute_tool("explain_exception", {"exception": dict(ex)})
        except Exception:
            continue
        if out.get("accepted"):
            bad = _validate_ai_citations(c, firm_id, job_dict, out.get("citations") or [])
            if bad:
                out = {**out, "accepted": False, "needs_human_review": True,
                       "rejection_reason": f"citation_unresolved:{bad}"}
        c.execute("UPDATE exceptions SET ai_explanation=?, ai_needs_review=? WHERE id=?",
                  (json.dumps(out), 1 if out.get("needs_human_review") else 0, ex["id"]))
        c.execute("INSERT INTO ai_decisions VALUES(?,?,?,?,?,?,?,?,?,datetime('now'))",
                  (str(uuid.uuid4()), firm_id, job_id, "explain_exception", out.get("provider", ""),
                   sha256_hex(f"{ex['fingerprint']}|{ex['evidence']}"), json.dumps(out),
                   float(out.get("confidence") or 0), 1 if out.get("accepted") else 0))
        n += 1
    if n:
        audit(c, firm_id, job_id, actor, "ai_enrichment_completed", f"explained={n} provider={getattr(AI_WORKER.provider, 'name', '')}")
    return n


def _quarantine_upload(c, firm_id, job_id, source, filename, raw_bytes, actor, reason, fmt, _staged=None, idem_key=""):
    """Retain quarantined originals durably (R6 WS5): bytes + hash + binding +
    reason + parser version. Quarantined data NEVER enters invoices.
    R7 WS5: bytes are staged and promoted only after the caller's commit, so a
    DB failure leaves neither orphan files nor partial metadata."""
    doc_id = str(uuid.uuid4())
    ext = {"csv": ".csv", "json": ".json", "excel": ".xlsx"}.get(fmt, ".bin")
    storage_path = ""
    h = sha256_hex(raw_bytes or b"")
    if raw_bytes is not None:
        storage_path = os.path.join("imports", firm_id, doc_id + ext)
        final_full = os.path.join(DATA_DIR, storage_path)
        staging_full = os.path.join(DATA_DIR, "imports", ".staging", doc_id + ".tmp")
        os.makedirs(os.path.dirname(staging_full), exist_ok=True)
        with open(staging_full, "wb") as f:
            f.write(raw_bytes)
        if _staged is not None:
            _staged.append((staging_full, final_full))
        else:
            os.makedirs(os.path.dirname(final_full), exist_ok=True)
            os.replace(staging_full, final_full)
    version = _doc_version(c, firm_id, job_id, source)
    c.execute("INSERT INTO documents(id,firm_id,job_id,filename,kind,content_hash,extracted,confidence,version_no,storage_path,idem_key,created_at)"
              " VALUES(?,?,?,?,?,?,?,?,?,?,?,datetime('now'))",
              (doc_id, firm_id, job_id, filename, source, h,
               json.dumps({"quarantined": True, "reason": str(reason)[:300], "parser_version": gst_import.PARSER_VERSION,
                           "format": fmt, "rows": 0}),
               json.dumps({"rows": 0.0}), version, storage_path, idem_key or ""))
    audit(c, firm_id, job_id, actor, "import_quarantined", f"{filename} reason={str(reason)[:160]} sha256={h[:12]}")
    return doc_id


class RetentionError(Exception):
    pass


def _parse_date_or_none(v):
    try:
        return datetime.strptime(str(v)[:10], "%Y-%m-%d").date()
    except Exception:
        return None


# Annual-return (GSTR-9) DUE dates by financial year (FY start year), including
# officially notified extensions under s.44(1) first proviso:
#  FY2017-18 -> 2020-02-07 (Noti. 06/2020-CT 03-02-2020; Group-A states 05-02-2020,
#               Group-B incl. Maharashtra 07-02-2020 — per-client override available)
#  FY2018-19 -> 2020-12-31 (Noti. 41/2020-CT as amended by 80/2020-CT 28-10-2020)
#  FY2019-20 -> 2021-03-31 (Noti. 95/2020-CT as amended by 04/2021-CT 28-02-2021)
#  FY2020-21 -> 2022-02-28 (CBIC-notified extension; GST Council annual-return flyer)
# All other FYs: 31 December following the FY (Rule 80). DUE dates are stored
# separately from ACTUAL filing dates (clients.annual_return_due_date vs
# clients.annual_return_filed_date); Section 36 runs from the DUE date.
ANNUAL_RETURN_DUE_DATES = {
    2017: date(2020, 2, 7),
    2018: date(2020, 12, 31),
    2019: date(2021, 3, 31),
    2020: date(2022, 2, 28),
}


def annual_return_due_date(fy_start, due_override=None):
    """Effective due date = MAX(notified table date, stored override) (F-4):
    a recorded override may EXTEND retention (later notified dates) but can
    never shorten it below the statutory table date."""
    table = ANNUAL_RETURN_DUE_DATES.get(int(fy_start), date(int(fy_start) + 1, 12, 31))
    ov = _parse_date_or_none(due_override)
    return max(table, ov) if ov else table


def _add_months(d, months):
    """Calendar month addition preserving the day (clamped to month-end only
    when the target month is shorter, e.g. 31 Jan + 1mo -> 28/29 Feb)."""
    import calendar as _cal
    total = d.year * 12 + (d.month - 1) + int(months)
    y, m0 = divmod(total, 12)
    m = m0 + 1
    return date(y, m, min(d.day, _cal.monthrange(y, m)[1]))


def statutory_retention_deadline(period, proceedings_final_disposal=None, legal_hold=False,
                                 doc_max=None, annual_due=None, proceedings_until=None):
    """Section 36 retention (R10 corrective §3): retain until expiry of 72
    months from the applicable annual-return DUE date (per-FY table incl.
    notified extensions, or the client's stored due date) — exact calendar
    date, never truncated to day 28. Proceedings/investigation proviso: the
    LATER of the normal deadline and one year after FINAL DISPOSAL (legacy
    `proceedings_until` is honoured as a disposal-date fallback). Document
    retention_until extensions and legal holds (indefinite) always win.
    GST_RETENTION_MONTHS may extend beyond 72 but never shorten the floor."""
    if legal_hold:
        return date(9999, 12, 31)
    y, m = map(int, str(period).split("-")[:2])
    fy_start = y if m >= 4 else y - 1
    due = annual_return_due_date(fy_start, annual_due)
    months = max(72, int(os.environ.get("GST_RETENTION_MONTHS", "72") or 72))
    cands = [_add_months(due, months)]
    _disp = _parse_date_or_none(proceedings_final_disposal) or _parse_date_or_none(proceedings_until)
    if _disp:
        cands.append(_add_months(_disp, 12))
    _d = _parse_date_or_none(doc_max)
    if _d:
        cands.append(_d)
    return max(cands)


def _today_ist():
    from zoneinfo import ZoneInfo
    return datetime.now(ZoneInfo("Asia/Kolkata")).date()


def _job_doc_max(c, job_id):
    vals = [r["retention_until"] for r in c.execute(
        "SELECT retention_until FROM evidence_documents WHERE job_id=? AND retention_until!=''", (job_id,))]
    parsed = [_parse_date_or_none(v) for v in vals]
    parsed = [p for p in parsed if p]
    return max(parsed).isoformat() if parsed else None


STATUTORY_DATE_KINDS = {"annual_return_due", "annual_return_filed", "proceedings_disposal",
                        "cancellation_order", "cancellation_effective", "revocation_order"}
STATUTORY_FY_KINDS = {"annual_return_due", "annual_return_filed", "proceedings_disposal"}


def _statutory_date_map(c, client_id):
    """Per-FY statutory date records (R10 corrective §7): {(kind, fy_start): row}.
    Event kinds (cancellation/revocation) use fy_start=0.
    Fail-closed (corrective §2): read failures PROPAGATE — a failed lookup must
    never be treated as 'no statutory date exists', which could shorten
    retention or grant eligibility on incomplete data."""
    out = {}
    for r in c.execute("SELECT * FROM statutory_dates WHERE client_id=?", (client_id,)):
        out[(r["kind"], int(r["fy_start"] or 0))] = dict(r)
    return out


def _sd_value(smap, kind, fy_start=0):
    row = smap.get((kind, int(fy_start)))
    return row["date_value"] if row and row.get("date_value") else None


def _job_retention_deadline(c, job):
    client = c.execute("SELECT * FROM clients WHERE id=?", (job["client_id"],)).fetchone()
    _smap = _statutory_date_map(c, job["client_id"])
    _y, _m = map(int, str(job["period"]).split("-")[:2])
    _fy = _y if _m >= 4 else _y - 1
    return statutory_retention_deadline(
        job["period"],
        proceedings_final_disposal=(_sd_value(_smap, "proceedings_disposal", _fy)
                                    or (client["proceedings_final_disposal_date"] or client["proceedings_until"]) if client else None),
        legal_hold=bool(client["legal_hold"]) if client else False,
        doc_max=_job_doc_max(c, job["id"]),
        annual_due=(_sd_value(_smap, "annual_return_due", _fy)
                    or (client["annual_return_due_date"] if client else None)))


def _job_deletable(c, job):
    # Deletion is allowed only AFTER the retention deadline has fully expired:
    # on the deadline date itself the records are still within the 72 months.
    return _today_ist() > _job_retention_deadline(c, job)


def _entry_takeover(c):
    """Transaction contract for TOP-LEVEL deletion entry points
    (_delete_job_data, retention_sweep): the entry point owns transaction
    boundaries. Any implicit transaction the caller left open is committed
    EXPLICITLY here (documented takeover, never accidental helper commits);
    afterwards helpers run their own short BEGIN IMMEDIATE transactions.
    Internal helpers assert no caller transaction is open and never commit
    or roll back a transaction they do not own (Gate 1)."""
    if c.in_transaction:
        c.commit()


def _begin_immediate(c):
    if c.in_transaction:
        raise RuntimeError("retention helper entered with a caller-owned transaction open (ownership violated)")
    c.execute("BEGIN IMMEDIATE")


def _purge_one_file(c, doc_kind, doc, actor, intent_id=None):
    """Purge ONE stored file + its metadata row under Gate-1 ownership rules.

    PRECONDITION: no transaction is open on c (asserted). This helper owns
    its short transactions and NEVER commits/rolls back a caller's.

    Protocol (both file classes: evidence_documents, documents):
      Phase A (own txn, fresh intents only): re-read job + statutory dates.
        Missing job -> durable intent phase='failed' (orphan retained
        fail-closed, file NOT touched). Not deletable -> intent 'cancelled'.
        Deletable -> intent 'pending_file'. COMMIT (intent durable BEFORE
        any filesystem effect).
      Phase B (own txn): BEGIN IMMEDIATE; intent must still exist; re-read
        job + statutory dates AGAIN. Missing job -> intent 'failed' (orphan,
        retained; no unlink). Not deletable (extension landed) -> intent
        'cancelled', file+row preserved. Deletable -> unlink (FileNotFound
        tolerated = crash-after-unlink retry; other OSError -> rollback,
        intent 'failed' in a fresh short txn, row intact), delete the
        metadata row, mark intent 'done', audit — one COMMIT.
    Crash windows: after A (pending_file + intact file/row -> recovery
    re-runs B), during B (B rollback; pending_file durable; file may be gone
    -> recovery B tolerates FileNotFound and finishes the row delete), after
    B commit (done). Every phase is idempotent under repeated recovery.
    Returns True iff file+row were purged."""
    if doc_kind not in ("evidence", "document"):
        raise ValueError(f"unknown purge doc_kind {doc_kind!r}")
    _table = "evidence_documents" if doc_kind == "evidence" else "documents"
    _audit_action = "evidence_retention_expired_deleted" if doc_kind == "evidence" else "document_retention_expired_deleted"
    if c.in_transaction:
        raise RuntimeError("_purge_one_file requires no open caller transaction (Gate 1 ownership)")
    _intent_id = intent_id or str(uuid.uuid4())
    if not intent_id:
        # ---- Phase A: durable intent BEFORE any filesystem effect ----
        _begin_immediate(c)
        try:
            _job_now = c.execute("SELECT * FROM jobs WHERE id=?", (doc["job_id"],)).fetchone()
            if not _job_now:
                c.execute("INSERT INTO deletion_intents(id,firm_id,job_id,evidence_id,doc_kind,row_id,storage_path,phase,error,created_at,updated_at)"
                          " VALUES(?,?,?,?,?,?,?,'failed','orphan: parent job missing at intent check; retained fail-closed',datetime('now'),datetime('now'))",
                          (_intent_id, doc["firm_id"], doc["job_id"], doc["id"] if doc_kind == "evidence" else "", doc_kind, doc["id"], doc["storage_path"]))
                c.commit()
                return False
            try:
                _still = _job_deletable(c, _job_now)
            except Exception:
                _still = False  # fail closed on unreadable statutory data
            if not _still:
                c.execute("INSERT INTO deletion_intents(id,firm_id,job_id,evidence_id,doc_kind,row_id,storage_path,phase,error,created_at,updated_at)"
                          " VALUES(?,?,?,?,?,?,?,'cancelled','retention protected at intent check',datetime('now'),datetime('now'))",
                          (_intent_id, doc["firm_id"], doc["job_id"], doc["id"] if doc_kind == "evidence" else "", doc_kind, doc["id"], doc["storage_path"]))
                c.commit()
                return False
            c.execute("INSERT INTO deletion_intents(id,firm_id,job_id,evidence_id,doc_kind,row_id,storage_path,phase,error,created_at,updated_at)"
                      " VALUES(?,?,?,?,?,?,?,'pending_file','',datetime('now'),datetime('now'))",
                      (_intent_id, doc["firm_id"], doc["job_id"], doc["id"] if doc_kind == "evidence" else "", doc_kind, doc["id"], doc["storage_path"]))
            c.commit()  # intent durable BEFORE unlink; lock released, Phase B rechecks
        except Exception:
            try:
                c.rollback()
            except Exception:
                pass
            return False  # no durable intent -> no file was touched; safe to retry fresh
    # ---- Phase B: locked recheck + unlink + row delete + intent done ----
    _begin_immediate(c)
    try:
        _intent_now = c.execute("SELECT * FROM deletion_intents WHERE id=?", (_intent_id,)).fetchone()
        if not _intent_now:
            c.rollback()
            return False  # no durable intent -> fail closed, nothing deleted
        _job_now = c.execute("SELECT * FROM jobs WHERE id=?", (doc["job_id"],)).fetchone()
        if not _job_now:
            c.execute("UPDATE deletion_intents SET phase='failed', error='orphan: parent job missing at final locked check; retained fail-closed',"
                      " updated_at=datetime('now') WHERE id=?", (_intent_id,))
            c.commit()
            return False
        try:
            _still = _job_deletable(c, _job_now)
        except Exception:
            _still = False
        if not _still:
            c.execute("UPDATE deletion_intents SET phase='cancelled', error='retention extended before final locked check',"
                      " updated_at=datetime('now') WHERE id=?", (_intent_id,))
            c.commit()
            return False
        try:
            os.unlink(os.path.join(DATA_DIR, doc["storage_path"]))
        except FileNotFoundError:
            pass  # crash after unlink in a previous attempt: finish row+intent
        except OSError as _ex:
            c.rollback()  # Phase-B txn undone; durable pending_file intent remains
            _begin_immediate(c)
            c.execute("UPDATE deletion_intents SET phase='failed', error=?, updated_at=datetime('now') WHERE id=?",
                      (str(_ex)[:200], _intent_id))
            c.commit()
            return False  # metadata ROW intact; intent failed -> automatic retry
        c.execute(f"DELETE FROM {_table} WHERE id=?", (doc["id"],))
        c.execute("UPDATE deletion_intents SET phase='done', error='', updated_at=datetime('now') WHERE id=?", (_intent_id,))
        audit(c, doc["firm_id"], doc["job_id"], actor, _audit_action, f"doc={doc['id']} intent={_intent_id}")
        c.commit()
        return True
    except Exception:
        try:
            c.rollback()
        except Exception:
            pass
        try:
            _begin_immediate(c)
            c.execute("UPDATE deletion_intents SET phase='failed', error='purge error', updated_at=datetime('now') WHERE id=?", (_intent_id,))
            c.commit()
        except Exception:
            pass
        return False


def _purge_one_evidence(c, doc, actor, intent_id=None):
    """Backward-compatible alias (evidence class of _purge_one_file)."""
    return _purge_one_file(c, "evidence", doc, actor, intent_id=intent_id)


def _recover_deletion_intents(c, actor="system:retention"):
    """Retry incomplete file deletions (crash/fs-failure recovery, Gate 1):
    pending_file/failed intents whose metadata row still exists are re-driven
    through Phase B (locked recheck; orphan intents fail closed retained);
    intents whose row is already gone are closed 'done' idempotently."""
    if c.in_transaction:
        raise RuntimeError("_recover_deletion_intents requires no open caller transaction")
    _recovered = 0
    for _intent in [dict(r) for r in c.execute(
            "SELECT * FROM deletion_intents WHERE phase IN ('pending_file','failed') ORDER BY created_at")]:
        _kind = _intent.get("doc_kind") or "evidence"
        _table = "evidence_documents" if _kind == "evidence" else "documents"
        _row_id = _intent.get("row_id") or _intent.get("evidence_id") or ""
        _row = c.execute(f"SELECT * FROM {_table} WHERE id=?", (_row_id,)).fetchone() if _row_id else None
        if not _row:
            _begin_immediate(c)
            c.execute("UPDATE deletion_intents SET phase='done', updated_at=datetime('now') WHERE id=?", (_intent["id"],))
            c.commit()
            _recovered += 1
            continue
        if _purge_one_file(c, _kind, dict(_row), actor, intent_id=_intent["id"]):
            _recovered += 1
    return _recovered


def _delete_job_data(c, firm_id, job_id):
    """Cascade-delete a job's data INCLUDING evidence files, imported
    originals and AI records. Gate-1 transaction ownership: this ENTRY POINT
    owns boundaries (_entry_takeover commits any caller implicit txn
    explicitly); file purges run Phase A/B short transactions with a locked
    recheck immediately before each unlink; the final metadata deletion runs
    in ONE BEGIN IMMEDIATE transaction that re-reads the job + statutory
    dates and verifies zero file rows remain. Any incomplete file purge
    aborts the whole job deletion (metadata intact, intents retry)."""
    _entry_takeover(c)
    # Step 1: under-lock eligibility check (check-only txn, released before
    # any filesystem effect; every later destructive step rechecks afresh).
    _begin_immediate(c)
    _job = c.execute("SELECT * FROM jobs WHERE id=? AND firm_id=?", (job_id, firm_id)).fetchone()
    if not _job:
        c.rollback()
        raise RetentionError(f"job {job_id} not found for firm; deletion refused (no orphan bypass)")
    if not _job_deletable(c, _job):
        _deadline = _job_retention_deadline(c, _job)
        c.rollback()
        raise RetentionError(f"job {job_id} is within its statutory retention window (deadline {_deadline})")
    c.commit()
    # Step 2: evidence files (durable intents, locked recheck per file).
    for _doc in [dict(r) for r in c.execute("SELECT * FROM evidence_documents WHERE job_id=?", (job_id,))]:
        if not _purge_one_file(c, "evidence", _doc, "system:retention"):
            raise RetentionError(f"evidence purge incomplete for job {job_id} (doc {_doc['id']}); deletion aborted, metadata retained, retry via durable intents")
    # Step 3: imported originals (documents.storage_path) — same protocol;
    # unlink failures are NEVER swallowed here.
    for _doc in [dict(r) for r in c.execute("SELECT * FROM documents WHERE job_id=? AND storage_path!=''", (job_id,))]:
        if not _purge_one_file(c, "document", _doc, "system:retention"):
            raise RetentionError(f"imported-original purge incomplete for job {job_id} (doc {_doc['id']}); deletion aborted, metadata retained, retry via durable intents")
    # Step 4: final metadata deletion — ONE locked transaction, fresh
    # re-read + recheck, and proof no file rows remain before any row goes.
    _begin_immediate(c)
    _job = c.execute("SELECT * FROM jobs WHERE id=? AND firm_id=?", (job_id, firm_id)).fetchone()
    if not _job:
        c.rollback()
        raise RetentionError(f"job {job_id} missing at final deletion check; deletion aborted (no orphan bypass)")
    if not _job_deletable(c, _job):
        _deadline = _job_retention_deadline(c, _job)
        c.rollback()
        raise RetentionError(f"job {job_id} became retention-protected before final deletion check (deadline {_deadline}); all metadata retained")
    _rem_ev = c.execute("SELECT COUNT(*) n FROM evidence_documents WHERE job_id=?", (job_id,)).fetchone()["n"]
    _rem_doc = c.execute("SELECT COUNT(*) n FROM documents WHERE job_id=? AND storage_path!=''", (job_id,)).fetchone()["n"]
    if _rem_ev or _rem_doc:
        c.rollback()
        raise RetentionError(f"file purge incomplete at final deletion check for job {job_id} (evidence={_rem_ev} originals={_rem_doc}); deletion aborted, metadata retained")
    for t in ("evidence_documents", "ai_decisions", "timing_events", "invoices", "documents", "exceptions",
              "communications", "recon_results", "summaries", "recon_runs", "approvals"):
        c.execute(f"DELETE FROM {t} WHERE job_id=?", (job_id,))
    c.execute("DELETE FROM jobs WHERE id=? AND firm_id=?", (job_id, firm_id))
    c.commit()


def retention_sweep(c, actor="system:retention"):
    """Scheduled retention: recover incomplete deletions first, then purge
    only past statutory deadlines. Entry point owns transaction boundaries
    (_entry_takeover); the deletable cache is a hint only — every file
    deletion rechecks under BEGIN IMMEDIATE inside _purge_one_file (Phases
    A/B), serialized against statutory-date writes. Idempotent and audited."""
    _entry_takeover(c)
    _recover_deletion_intents(c, actor)
    ev_deleted = purged = skipped = 0
    deletable_jobs = {}
    for job in c.execute("SELECT * FROM jobs WHERE status='closed'"):
        try:
            deletable_jobs[job["id"]] = _job_deletable(c, job)
        except Exception:
            deletable_jobs[job["id"]] = False
    for doc in [dict(r) for r in c.execute("SELECT * FROM evidence_documents WHERE retention_until!=''")]:
        if not deletable_jobs.get(doc["job_id"], False):
            continue  # parent job still statutorily protected - doc (and file) survive
        if _purge_one_file(c, "evidence", doc, actor):
            ev_deleted += 1
    for job in [dict(r) for r in c.execute("SELECT * FROM jobs WHERE status='closed'")]:
        if not deletable_jobs.get(job["id"], False):
            skipped += 1
            continue
        try:
            _delete_job_data(c, job["firm_id"], job["id"])
        except RetentionError:
            skipped += 1
            continue
        audit(c, job["firm_id"], None, actor, "retention_purge_closed_job", f"job={job['id']}")
        purged += 1
    if c.in_transaction:
        c.commit()  # persist sweep audit rows (entry-owned boundary)
    return {"evidence_deleted": ev_deleted, "closed_jobs_purged": purged, "protected_jobs_retained": skipped}


def can_access_client(c, user, client_id):
    if user["role"] == "ca":
        return True
    return c.execute("SELECT 1 FROM user_clients WHERE user_id=? AND client_id=?", (user["id"], client_id)).fetchone() is not None


def job_or_none(c, user, job_id):
    job = c.execute("SELECT j.*, cl.name client_name, cl.state_code, cl.gstin client_gstin, cl.is_qrmp,"
                    " cl.whatsapp_opt_in, cl.contact_verified,"
                    " cl.contact_email, cl.contact_phone, cl.contact_name FROM jobs j JOIN clients cl ON cl.id=j.client_id"
                    " WHERE j.id=? AND j.firm_id=?", (job_id, user["firm_id"])).fetchone()
    if not job or not can_access_client(c, user, job["client_id"]):
        return None
    return job


def _age_days(created_at):
    try:
        dt = datetime.strptime(created_at[:19], "%Y-%m-%d %H:%M:%S")
        return max(0, (utcnow() - dt).days)
    except Exception:
        return 0


def _parse_result_row(r):
    for k in ("blockers", "eligibility"):
        v = r.get(k)
        if isinstance(v, str) and v:
            try:
                r[k] = json.loads(v)
            except Exception:
                pass
    return r


def job_detail(c, firm_id, job, for_package=False):
    jid = job["id"]
    s = c.execute("SELECT summary FROM summaries WHERE job_id=?", (jid,)).fetchone()
    summary = json.loads(s["summary"]) if s else None
    excs = []
    for r in c.execute("SELECT * FROM exceptions WHERE job_id=? ORDER BY blocks_filing DESC, created_at", (jid,)):
        e = dict(r)
        age = _age_days(e["created_at"] or "")
        e["age_days"] = age
        e["escalated_to"] = ("CA" if (e["blocks_filing"] and age >= 2) or age >= 7
                             else ("staff" if e["owner"] == "client" and age >= 3 else None))
        excs.append(e)
    runs = [dict(r) for r in c.execute("SELECT seq,created_at,created_by,data_hash FROM recon_runs WHERE job_id=? ORDER BY seq", (jid,))]
    changes = None
    if len(runs) >= 2:
        cur = json.loads(c.execute("SELECT summary FROM recon_runs WHERE job_id=? ORDER BY seq DESC LIMIT 1", (jid,)).fetchone()["summary"])
        prev = json.loads(c.execute("SELECT summary FROM recon_runs WHERE job_id=? ORDER BY seq DESC LIMIT 1 OFFSET 1", (jid,)).fetchone()["summary"])
        keys = ["book_reported_itc", "portal_reported_itc", "itc_eligible_recommended", "matched", "blocking", "exceptions"]
        changes = {k: {"previous": prev.get(k), "current": cur.get(k)} for k in keys if str(prev.get(k)) != str(cur.get(k))}
    approval = c.execute("SELECT * FROM approvals WHERE job_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1", (jid,)).fetchone()
    return {
        "id": jid, "client_id": job["client_id"], "client_name": job["client_name"], "period": job["period"],
        "status": job["status"], "due_date": job["due_date"],
        "schedule": gst_engine.filing_schedule(job["period"], bool(job.get("is_qrmp")), job.get("state_code", "")),
        "obligations": gst_engine.quarterly_obligations(job["period"], bool(job.get("is_qrmp")), job.get("state_code", "")),
        "obligation_kind": (gst_engine.quarterly_obligations(job["period"], bool(job.get("is_qrmp")), job.get("state_code", ""))[0]["kind"]),
        "human_interventions": job["human_interventions"], "reviewer_minutes": job["reviewer_minutes"],
        "reviewer_minutes_estimated_counter": job["reviewer_minutes"],
        "interventions_breakdown": _audit_metrics(c, firm_id, jid),
        "approved_by": job["approved_by"], "filing_ack": job["filing_ack"], "data_hash": job.get("data_hash"),
        "attempt_count": job.get("attempt_count", 0), "last_error": job.get("last_error"),
        "ai_provider": getattr(AI_WORKER.provider, "name", ""), "ai_mode": AI_WORKER.mode,
        "contact": {"name": job["contact_name"], "email": job["contact_email"], "phone": job["contact_phone"]},
        "summary": summary, "results": [_parse_result_row(dict(r)) for r in c.execute("SELECT * FROM recon_results WHERE job_id=? ORDER BY invoice_no", (jid,))],
        "exceptions": excs,
        "documents": [dict(r) for r in c.execute("SELECT id,filename,kind,extracted,confidence,version_no,content_hash,created_at FROM documents WHERE job_id=? ORDER BY created_at DESC", (jid,))],
        "communications": [dict(r) for r in c.execute("SELECT * FROM communications WHERE job_id=? ORDER BY created_at DESC", (jid,))],
        "audit": [dict(r) for r in c.execute("SELECT * FROM audit_log WHERE job_id=? ORDER BY id DESC LIMIT 60", (jid,))],
        "runs": runs, "changes_since_previous": changes,
        "approval": (dict(approval) if approval else None),
        "package_hash": compute_package_hash(c, firm_id, job) if not for_package else None,
    }


def followup_message(job, exceptions):
    lines = [f"Hello {job['contact_name']}, this is the GST Close Associate from your CA firm "
             f"regarding {job['client_name']}'s {job['period']} GST close (due {job['due_date']})."]
    client_excs = [e for e in exceptions if e["owner"] == "client" and e["status"] == "open"]
    if client_excs:
        lines.append("We need your help on the following invoices:")
        for e in client_excs[:12]:
            lines.append(f"- {e['invoice_no']} ({e['supplier_name']}): {e['recommended_action']}")
    else:
        lines.append("Could you please share this month's purchase register export and sales invoices?")
    lines.append("Please reply with the corrected invoice / clarification and we will resume your filing immediately.")
    return "\n".join(lines)


def _apply_client_response(c, firm_id, job, actor_label, note, evidence_ref, event_id, channel, to_addr, exception_ids=None):
    """Shared Rule-7 path for client replies (direct API or provider webhook).
    Records the response + evidence, moves client-owned exceptions to
    awaiting_verification, resumes the workflow. NEVER resolves anything.
    Returns count moved. Caller handles commit."""
    jid = job["id"]
    invalidate_approval(c, firm_id, jid, actor_label, "client response changed exception states")
    ids = exception_ids or [r["id"] for r in c.execute(
        f"SELECT id FROM exceptions WHERE job_id=? AND status IN {OPEN_EXC} AND owner='client'", (jid,))]
    n = 0
    for eid in ids:
        cur = c.execute("UPDATE exceptions SET status='awaiting_verification', evidence_ref=?, resolution_note=?,"
                        " updated_at=datetime('now') WHERE id=? AND job_id=? AND status='open'",
                        (evidence_ref, note, eid, jid))
        n += cur.rowcount
    c.execute("INSERT INTO communications(id,firm_id,job_id,channel,to_addr,subject,body,status,event_id,direction,created_at)"
              " VALUES(?,?,?,?,?,?,?,?,?,'in',datetime('now'))",
              (str(uuid.uuid4()), firm_id, jid, channel, to_addr,
               f"Client reply {job['period']}", note, "recorded", event_id))
    blocking = c.execute(f"SELECT COUNT(*) n FROM exceptions WHERE job_id=? AND status IN {OPEN_EXC} AND blocks_filing=1", (jid,)).fetchone()["n"]
    newst = "exceptions_open" if blocking else "awaiting_review"
    try_transition(c, firm_id, jid, newst, "client-coordinator", "client-reply")
    audit(c, firm_id, jid, "client-coordinator", "client_reply_recorded_awaiting_verification",
          f"evidence_ref={evidence_ref or 'NONE'} items={n} via={channel}")
    return n


def _audit_metrics(c, firm_id, job_id=None, user=None):
    """Measured operational metrics from the audit trail (R3 s.16).
    Interventions are counted from actual audited human actions on jobs -
    not just resolves/approvals. Reviewer minutes are measured from gaps
    between consecutive actions by the same human actor (capped at 30 min
    per gap), clearly labelled measured-via-audit, distinct from the legacy
    estimated counter column which no longer increments."""
    sql = "SELECT actor,action,created_at,job_id FROM audit_log WHERE firm_id=?"
    args = [firm_id]
    if job_id:
        sql += " AND job_id=?"; args.append(job_id)
    elif user is not None and user["role"] == "staff":
        # staff metrics scoped to assigned clients only (same denominator as jobs count)
        sql += (" AND EXISTS(SELECT 1 FROM jobs j JOIN user_clients uc ON uc.client_id=j.client_id"
                " WHERE j.id=audit_log.job_id AND uc.user_id=?)")
        args.append(user["id"])
    rows = [dict(r) for r in c.execute(sql + " ORDER BY id ASC", args)]
    role_by_email = {r["email"]: r["role"] for r in c.execute("SELECT email,role FROM users WHERE firm_id=?", (firm_id,))}
    automated_prefixes = ("system:", "client-coordinator", "provider-webhook")
    breakdown = {"automated": 0, "staff": 0, "ca": 0, "other_human": 0}
    by_actor = {}
    for r in rows:
        actor = r["actor"] or ""
        email = actor[actor.find("<") + 1:actor.find(">")] if "<" in actor else ""
        role = role_by_email.get(email)
        if actor.startswith(automated_prefixes):
            kind = "automated"
        elif role in ("staff", "ca"):
            kind = role
        else:
            kind = "other_human"
        if not r.get("job_id"):
            continue  # only job-scoped actions count as workflow interventions
        if r["action"] in ("status_transition", "package_exported"):
            continue  # derived/system-generated echoes, not human interventions
        if kind == "automated":
            breakdown["automated"] += 1
        else:
            breakdown[kind] += 1
        if kind in ("staff", "ca"):
            by_actor.setdefault(actor, []).append(r["created_at"])
    measured_seconds = 0
    for actor, stamps in by_actor.items():
        prev = None
        for ts in stamps:
            try:
                dt = datetime.strptime((ts or "")[:19], "%Y-%m-%d %H:%M:%S")
            except Exception:
                continue
            if prev is not None:
                gap = (dt - prev).total_seconds()
                if 0 <= gap <= 1800:
                    measured_seconds += gap
            prev = dt
    # explicit task timing (R4 s.9.1): measured active work from start/stop events,
    # client wait from awaiting_client transition intervals in the audit trail.
    tsql = "SELECT * FROM timing_events WHERE firm_id=?"
    targs = [firm_id]
    if job_id:
        tsql += " AND job_id=?"; targs.append(job_id)
    active_seconds = 0
    by_kind = {"staff_work": 0.0, "ca_review": 0.0, "client_wait": 0.0}
    open_starts = {}
    for t in c.execute(tsql + " ORDER BY created_at, id", targs):
        key = (t["actor"], t["kind"], t["job_id"])
        dt = None
        for _fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(t["created_at"] or "", _fmt)
                break
            except Exception:
                continue
        if dt is None:
            continue
        if t["event"] == "start":
            open_starts.setdefault(key, []).append(dt)
        elif t["event"] == "stop" and open_starts.get(key):
            started = open_starts[key].pop(0)
            delta = max(0.0, (dt - started).total_seconds())
            active_seconds += delta
            by_kind[t["kind"]] = by_kind.get(t["kind"], 0.0) + delta
    client_wait = 0.0
    waiting_since = {}
    for r in rows:
        if r["action"] != "status_transition":
            continue
        detail = r.get("detail") or ""
        jid_r = None
        # job_id is available on rows fetched with job filter only via detail parse fallback:
        m_to = "->awaiting_client " in detail
        m_from = detail.startswith("awaiting_client->")
        key = r.get("job_id")
        try:
            dt = datetime.strptime((r["created_at"] or "")[:19], "%Y-%m-%d %H:%M:%S")
        except Exception:
            continue
        if m_to:
            waiting_since[key] = dt
        elif m_from and key in waiting_since:
            client_wait += max(0.0, (dt - waiting_since.pop(key)).total_seconds())
    return {"breakdown": breakdown,
            "human_interventions_total": breakdown["staff"] + breakdown["ca"] + breakdown["other_human"],
            "reviewer_minutes_measured": round(measured_seconds / 60.0, 1),
            "measured_active_seconds": round(active_seconds, 1),
            "measured_by_kind_seconds": {k: round(v, 3) for k, v in by_kind.items()},
            "open_timing_events": sum(len(v) for v in open_starts.values()),
            "client_wait_seconds": round(client_wait, 1),
            "estimated_time_saved": None}  # explicitly not claimed (no baseline study)


def csv_cell(v):
    """Neutralise spreadsheet formula injection in exports (D-29)."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def process_communications(c, firm, actor, limit=10, access_user=None):
    """Outbound delivery via provider-independent adapters. A configured
    provider URL receives a signed POST; no provider configured means the
    message honestly stays queued (not marked sent/delivered)."""
    limit = min(int(limit or 10), 50)
    # stale claim recovery (>10 min in processing -> back to queued)
    c.execute("UPDATE communications SET status='queued', claim_token='' WHERE firm_id=? AND status='processing'"
              " AND claimed_at < datetime('now','-10 minutes')", (firm,))
    c.commit()
    # atomic claim: select+mark processing under BEGIN IMMEDIATE so concurrent
    # workers can never dispatch the same communication twice (R4 s.7)
    claim_token = uuid.uuid4().hex
    c.execute("BEGIN IMMEDIATE")
    cand_ids = [r["id"] for r in c.execute(
        "SELECT cm.id FROM communications cm LEFT JOIN jobs j ON j.id=cm.job_id"
        " WHERE cm.firm_id=? AND cm.status IN ('queued','failed') ORDER BY cm.created_at LIMIT ?", (firm, limit))]
    for _cid in cand_ids:
        c.execute("UPDATE communications SET status='processing', claim_token=?, claimed_at=datetime('now') WHERE id=? AND status IN ('queued','failed')",
                  (claim_token, _cid))
    c.commit()
    rows = [dict(r) for r in c.execute(
        "SELECT cm.*, j.client_id FROM communications cm LEFT JOIN jobs j ON j.id=cm.job_id"
        " WHERE cm.firm_id=? AND cm.claim_token=? ORDER BY cm.created_at", (firm, claim_token))]
    delivered = accepted = dead = skipped = 0
    for m in rows:
        # Jobless account-security messages (password/MFA reset, job_id='')
        # are firm-scoped already; the client-access check applies only to
        # job-bound client communications (R10 corrective §5).
        if access_user is not None and m.get("client_id") and not can_access_client(c, access_user, m["client_id"]):
            c.execute("UPDATE communications SET status='queued', claim_token='' WHERE id=?", (m["id"],))
            c.commit()
            continue
        url = PROVIDER_URLS.get(m["channel"], "")
        if not url or not PROVIDER_SECRET:
            skipped += 1
            c.execute("UPDATE communications SET status='queued', claim_token='', claimed_at='' WHERE id=?", (m["id"],))
            c.commit()
            continue
        if not _provider_deliverable(url):
            # Never send decrypted reset payloads (or any comms) over cleartext
            # or an unsupported scheme in production (corrective §1, parsed
            # case-insensitive scheme): fail closed, nothing dispatched.
            attempts = (m["attempts"] or 0) + 1
            new_status = "dead_letter" if attempts >= COMMS_MAX_ATTEMPTS else "failed"
            c.execute("UPDATE communications SET status=?, attempts=?, claim_token='',"
                      " last_error='production provider delivery requires HTTPS; refused non-HTTPS/invalid scheme' WHERE id=?",
                      (new_status, attempts, m["id"]))
            audit(c, firm, m["job_id"], actor, "comm_delivery_failed" + ("_dead_letter" if new_status == "dead_letter" else ""),
                  "production HTTPS required for provider delivery; nothing sent")
            if new_status == "dead_letter":
                dead += 1
            c.commit()
            continue
        _send_body = m["body"]
        # Decryption is gated to the server-controlled msg_type (P1): only rows
        # created by the password-reset issuance path (msg_type='password_reset')
        # ever reach token lookup — caller-controlled event ids/keys cannot spoof it.
        if str(m.get("msg_type") or "") == "password_reset" and "ENC1:" in (m["body"] or ""):
            # Decrypt ONLY in memory, immediately before provider delivery;
            # the stored outbox body remains ciphertext. Undecryptable or
            # expired/consumed tokens fail closed: nothing is sent.
            _tok = _decrypt_reset_token_from_body(m["body"])
            _pr = c.execute("SELECT * FROM password_resets WHERE token_hash=?",
                            (sha256_hex(_tok),)).fetchone() if _tok else None
            _bind_ok = False
            if _pr:
                _u = c.execute("SELECT firm_id,email FROM users WHERE id=?", (_pr["user_id"],)).fetchone()
                _bind_ok = bool(_u and _u["firm_id"] == m["firm_id"]
                                and (_u["email"] or "").lower() == (m["to_addr"] or "").lower())
            if not (_pr and _bind_ok and not _pr["used_at"] and _pr["expires_at"] >= utcnow().strftime("%Y-%m-%d %H:%M:%S")):
                attempts = (m["attempts"] or 0) + 1
                new_status = "dead_letter" if attempts >= COMMS_MAX_ATTEMPTS else "failed"
                c.execute("UPDATE communications SET status=?, attempts=?, claim_token='',"
                          " last_error='reset delivery refused: payload undecryptable, token expired/consumed, or recipient/firm unbound (fail closed, nothing sent)' WHERE id=?",
                          (new_status, attempts, m["id"]))
                audit(c, firm, m["job_id"], actor, "comm_delivery_failed" + ("_dead_letter" if new_status == "dead_letter" else ""),
                      "reset payload undecryptable/expired; not dispatched")
                if new_status == "dead_letter":
                    dead += 1
                c.commit()
                continue
            _send_body = ("Use this single-use password reset token within "
                          f"{RESET_TOKEN_TTL_MINUTES} minutes: {_tok}")
        payload = json.dumps({"comm_id": m["id"], "channel": m["channel"], "to": m["to_addr"],
                              "subject": m["subject"], "body": _send_body}).encode()
        sig = hmac.new(PROVIDER_SECRET.encode(), payload, hashlib.sha256).hexdigest()
        req = urllib.request.Request(url, data=payload, method="POST",
                                     headers={"Content-Type": "application/json", "X-Signature": sig,
                                              "Idempotency-Key": m["id"]})  # stable across retries: provider dedupes
        try:
            with urllib.request.build_opener(_NoDowngradeRedirectHandler()).open(req, timeout=5) as resp:
                resp_body = resp.read().decode(errors="ignore")
                try:
                    parsed = json.loads(resp_body or "{}")
                except Exception:
                    parsed = {}
                provider_id = parsed.get("id", "")
                p_status = str(parsed.get("status", "")).lower()
                new_comm_status = "delivered" if p_status == "delivered" else "provider_accepted"
                c.execute("UPDATE communications SET status=?, attempts=attempts+1, provider_message_id=?, last_error='' WHERE id=?",
                          (new_comm_status, str(provider_id), m["id"]))
                audit(c, firm, m["job_id"], actor, f"comm_{new_comm_status}", f"{m['channel']} provider_id={provider_id}")
                # job may now legitimately wait for the client (accepted by provider)
                if m.get("job_id"):
                    try_transition(c, firm, m["job_id"], "awaiting_client", "system:comms", "comm_accepted")
                if new_comm_status == "delivered":
                    delivered += 1
                else:
                    accepted += 1
        except Exception as ex:
            attempts = (m["attempts"] or 0) + 1
            new_status = "dead_letter" if attempts >= COMMS_MAX_ATTEMPTS else "failed"
            c.execute("UPDATE communications SET status=?, attempts=?, last_error=? WHERE id=?",
                      (new_status, attempts, str(ex)[:300], m["id"]))
            audit(c, firm, m["job_id"], actor, "comm_delivery_failed" + ("_dead_letter" if new_status == "dead_letter" else ""),
                  str(ex)[:200])
            if new_status == "dead_letter":
                dead += 1
                # failure-driven escalation: job leaves awaiting_client back to staff attention
                if m.get("job_id"):
                    try_transition(c, firm, m["job_id"], "exceptions_open", "system:comms", "comm_dead_letter")
                    audit(c, firm, m["job_id"], "system:comms", "comm_dead_letter_escalated", f"comm={m['id']}")
        c.commit()
    return {"processed": len(rows), "delivered": delivered, "provider_accepted": accepted,
                           "dead_lettered": dead, "skipped_no_provider": skipped}


class Handler(BaseHTTPRequestHandler):
    # Buffered output (R10 corrective §13): BaseHTTPRequestHandler defaults to
    # unbuffered wfile, which let a client receive a response and retry BEFORE
    # the do_POST finally-block recorded the idempotency completion (observed
    # flake on CI 3.11). Buffering flushes only after the handler method —
    # including finally-block completion — returns, closing that race.
    wbufsize = -1

    def log_message(self, *a):
        pass

    # ---------- plumbing ----------
    def send_json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self._captured = (code, obj)
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw or b"{}")
        except Exception:
            return {}

    def session_user(self, c):
        cookie = self.headers.get("Cookie", "")
        token = None
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("gst_session="):
                token = part.split("=", 1)[1]
        if not token:
            return None, None
        sess = c.execute("SELECT * FROM sessions WHERE token_hash=?", (sha256_hex(token),)).fetchone()
        if not sess:
            return None, None
        now_s = utcnow().strftime("%Y-%m-%d %H:%M:%S")
        if sess["expires_at"] < now_s:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (sess["token_hash"],))
            c.commit()
            return None, None
        # idle expiry (4h): last_seen falls back to created_at for pre-R2 sessions
        seen = sess["last_seen_at"] or sess["created_at"] or now_s
        try:
            seen_dt = datetime.strptime(seen[:19], "%Y-%m-%d %H:%M:%S")
            if (utcnow() - seen_dt).total_seconds() > SESSION_IDLE_HOURS * 3600:
                c.execute("DELETE FROM sessions WHERE token_hash=?", (sess["token_hash"],))
                c.commit()
                return None, None
        except Exception:
            pass
        # persist idle tracking immediately (R3: GET handlers never commit later)
        if (sess["last_seen_at"] or "")[:16] != now_s[:16]:
            c.execute("UPDATE sessions SET last_seen_at=? WHERE token_hash=?", (now_s, sess["token_hash"]))
            c.commit()
        user = c.execute("SELECT * FROM users WHERE id=?", (sess["user_id"],)).fetchone()
        return user, sess

    def cookie_flags(self):
        # R3: Secure by default regardless of proxy/TLS termination sightings;
        # GST_COOKIE_SECURE=0 is a localhost-dev-only escape hatch (production gate rejects it)
        secure = "; Secure" if COOKIE_SECURE else ""
        return f"HttpOnly; SameSite=Strict; Path=/{secure}"

    def authz_gate(self, user, sess, path):
        """Scope + must-change enforcement. Returns (code,error_obj) or None."""
        if sess and (sess["scope"] or "full") == "enroll_only" and path not in ENROLL_ONLY_ALLOWED:
            return 403, {"error": "MFA enrollment required before normal use", "code": "MFA_ENROLLMENT_REQUIRED"}
        if user["must_change_password"] and path not in ENROLL_ONLY_ALLOWED:
            return 403, {"error": "Password change required before normal use", "code": "PASSWORD_CHANGE_REQUIRED"}
        return None

    def require_csrf(self, sess):
        tok = self.headers.get("X-CSRF-Token", "")
        return bool(sess) and secrets.compare_digest(str(tok), sess["csrf_token"])

    def serve_static(self, path):
        name = path.lstrip("/") or "index.html"
        if name not in ("index.html", "app.js", "styles.css"):
            name = "index.html"
        fp = os.path.join(ROOT, "static", name)
        if not os.path.exists(fp):
            self.send_response(404); self.end_headers(); return
        with open(fp, "rb") as _f:
            data = _f.read()
        ctype = {"index.html": "text/html; charset=utf-8", "app.js": "text/javascript", "styles.css": "text/css"}[name]
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def new_status(self, c, jid):
        r = c.execute("SELECT status FROM jobs WHERE id=?", (jid,)).fetchone()
        return r["status"] if r else None

    # ---------- GET ----------
    def do_GET(self):
        p = urlparse(self.path)
        parts = [x for x in p.path.split("/") if x]
        c = conn()
        try:
            if not parts:
                return self.serve_static("/")
            if parts[0] != "api":
                return self.serve_static(p.path)
            if parts == ["api", "health"]:
                return self.send_json({"ok": True})
            user, sess = self.session_user(c)
            if not user:
                return self.send_json({"error": "authentication required"}, 401)
            gate = self.authz_gate(user, sess, p.path)
            if gate:
                return self.send_json(gate[1], gate[0])
            firm = user["firm_id"]
            if parts == ["api", "auth", "me"]:
                f = c.execute("SELECT * FROM firms WHERE id=?", (firm,)).fetchone()
                return self.send_json({"user": {k: user[k] for k in ("id", "firm_id", "email", "name", "role")},
                                       "firm": dict(f), "csrf_token": sess["csrf_token"]})
            if parts == ["api", "clients"]:
                if user["role"] == "ca":
                    rows = [dict(r) for r in c.execute("SELECT * FROM clients WHERE firm_id=? AND active=1 ORDER BY name", (firm,))]
                else:
                    rows = [dict(r) for r in c.execute(
                        "SELECT cl.* FROM clients cl JOIN user_clients uc ON uc.client_id=cl.id"
                        " WHERE cl.firm_id=? AND uc.user_id=? AND cl.active=1 ORDER BY cl.name", (firm, user["id"]))]
                return self.send_json({"clients": rows})
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "clients" and parts[3] == "statutory-dates":
                client = c.execute("SELECT * FROM clients WHERE id=? AND firm_id=?", (parts[2], firm)).fetchone()
                if not client or not can_access_client(c, user, parts[2]):
                    return self.send_json({"error": "client not found"}, 404)
                rows = [dict(r) for r in c.execute(
                    "SELECT kind,fy_start,date_value,scope_json,evidence_ref,reason,created_by,created_at"
                    " FROM statutory_dates WHERE client_id=? AND firm_id=? ORDER BY kind,fy_start", (parts[2], firm))]
                return self.send_json({"statutory_dates": rows})
            if parts == ["api", "jobs"]:
                period = parse_qs(p.query).get("period", [None])[0]
                sql = ("SELECT j.id,j.firm_id,j.client_id,j.period,j.status,j.due_date,j.human_interventions,"
                       "j.reviewer_minutes,j.approved_by,j.filing_ack,j.created_at, cl.name client_name, cl.is_qrmp"
                       " FROM jobs j JOIN clients cl ON cl.id=j.client_id WHERE j.firm_id=?")
                args = [firm]
                if user["role"] != "ca":
                    sql += " AND EXISTS(SELECT 1 FROM user_clients uc WHERE uc.client_id=j.client_id AND uc.user_id=?)"
                    args.append(user["id"])
                if period:
                    sql += " AND j.period=?"; args.append(period)
                rows = [dict(r) for r in c.execute(sql + " ORDER BY j.due_date, cl.name", args)]
                for r in rows:
                    s = c.execute("SELECT summary FROM summaries WHERE job_id=?", (r["id"],)).fetchone()
                    r["summary"] = json.loads(s["summary"]) if s else None
                    r["open_exceptions"] = c.execute(f"SELECT COUNT(*) n FROM exceptions WHERE job_id=? AND status IN {OPEN_EXC}", (r["id"],)).fetchone()["n"]
                    r["blocking"] = c.execute(f"SELECT COUNT(*) n FROM exceptions WHERE job_id=? AND status IN {OPEN_EXC} AND blocks_filing=1", (r["id"],)).fetchone()["n"]
                return self.send_json({"jobs": rows})
            if parts == ["api", "metrics"]:
                jobs = c.execute("SELECT COUNT(*) n, COALESCE(SUM(human_interventions),0) hi,"
                                 " COALESCE(SUM(reviewer_minutes),0) mins FROM jobs j JOIN clients cl ON cl.id=j.client_id"
                                 " WHERE j.firm_id=? " + ("" if user["role"] == "ca" else
                                 "AND EXISTS(SELECT 1 FROM user_clients uc WHERE uc.client_id=j.client_id AND uc.user_id=?)"),
                                 (firm,) if user["role"] == "ca" else (firm, user["id"])).fetchone()
                exc = c.execute(f"SELECT COUNT(*) n, COALESCE(SUM(blocks_filing),0) b FROM exceptions WHERE firm_id=? AND status IN {OPEN_EXC}", (firm,)).fetchone()
                total_inv = c.execute("SELECT COUNT(*) n FROM invoices i JOIN jobs j ON j.id=i.job_id JOIN clients cl ON cl.id=j.client_id"
                                      " WHERE i.firm_id=? AND i.source='books' " + ("" if user["role"] == "ca" else
                                      "AND EXISTS(SELECT 1 FROM user_clients uc WHERE uc.client_id=cl.id AND uc.user_id=?)"),
                                      (firm,) if user["role"] == "ca" else (firm, user["id"])).fetchone()["n"]
                matched = c.execute("SELECT COUNT(*) n FROM recon_results r JOIN jobs j ON j.id=r.job_id JOIN clients cl ON cl.id=j.client_id"
                                    " WHERE r.firm_id=? AND r.status='MATCHED' " + ("" if user["role"] == "ca" else
                                    "AND EXISTS(SELECT 1 FROM user_clients uc WHERE uc.client_id=cl.id AND uc.user_id=?)"),
                                    (firm,) if user["role"] == "ca" else (firm, user["id"])).fetchone()["n"]
                _am = _audit_metrics(c, firm, user=user)
                return self.send_json({
                    "jobs": jobs["n"], "open_exceptions": exc["n"] or 0, "blocking": int(exc["b"] or 0),
                    "human_interventions_total": _am["human_interventions_total"],
                    "interventions_breakdown": _am["breakdown"],
                    "reviewer_minutes_total": _am["reviewer_minutes_measured"],
                    "reviewer_minutes_measured": _am["reviewer_minutes_measured"],
                    "measured_active_seconds": _am["measured_active_seconds"],
                    "measured_by_kind_seconds": _am["measured_by_kind_seconds"],
                    "open_timing_events": _am["open_timing_events"],
                    "client_wait_seconds": _am["client_wait_seconds"],
                    "estimated_time_saved": None,
                    "reviewer_minutes_estimated_counter": jobs["mins"],
                    "books_invoices": total_inv, "matched": matched,
                    "match_rate": round(100.0 * matched / total_inv, 1) if total_inv else None,
                    "interventions_per_client": round(_am["human_interventions_total"] / jobs["n"], 2) if jobs["n"] else 0,
                })
            if parts == ["api", "admin", "security-events"]:
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                # R4: firm-scoped only - unattributable 'auth-unknown' attempts are
                # never exposed to any firm (platform-operator visibility only)
                rows = [dict(r) for r in c.execute(
                    "SELECT id,actor,action,detail,created_at FROM audit_log WHERE firm_id=?"
                    " AND (action LIKE 'login%' OR action LIKE 'password_%' OR action LIKE 'mfa%' OR action LIKE 'sessions_%'"
                    " OR action LIKE 'webhook%' OR action LIKE 'csrf%' OR action LIKE 'bootstrap%')"
                    " ORDER BY id DESC LIMIT 100", (firm,))]
                return self.send_json({"security_events": rows})
            if parts == ["api", "admin", "audit-checkpoints"]:
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                rows = [dict(r) for r in c.execute("SELECT * FROM audit_checkpoints WHERE firm_id=? ORDER BY created_at DESC LIMIT 20", (firm,))]
                for _r in rows:
                    _r["entry_count"] = _r.get("firm_count") or 0  # never expose global chain volume to a firm
                    _r.pop("upto_audit_id", None)  # global sequence ID must never leak to tenants (§11)
                return self.send_json({"checkpoints": rows, "chain_ok": verify_chain_detailed(c)["ok"]})
            if len(parts) == 3 and parts[0] == "api" and parts[1] == "evidence":
                doc = c.execute("SELECT * FROM evidence_documents WHERE id=? AND firm_id=?", (parts[2], firm)).fetchone()
                if not doc or not can_access_client(c, user, doc["client_id"]):
                    return self.send_json({"error": "evidence not found"}, 404)
                path = os.path.join(DATA_DIR, doc["storage_path"])
                try:
                    with open(path, "rb") as _f:
                        raw = _f.read()
                except Exception:
                    return self.send_json({"error": "evidence file missing", "code": "EVIDENCE_MISSING"}, 500)
                if hashlib.sha256(raw).hexdigest() != doc["sha256"]:
                    audit(c, firm, doc["job_id"], f"{user['name']} <{user['email']}>", "evidence_integrity_failed", f"doc={doc['id']}")
                    c.commit()
                    return self.send_json({"error": "evidence integrity check failed", "code": "EVIDENCE_INTEGRITY_FAILED"}, 500)
                audit(c, firm, doc["job_id"], f"{user['name']} <{user['email']}>", "evidence_retrieved", f"doc={doc['id']}")
                c.commit()
                self.send_response(200)
                _safe_ctype = doc["content_type"] if doc["content_type"] in (
                    "application/pdf", "image/png", "image/jpeg", "text/plain", "text/csv", "application/octet-stream") else "application/octet-stream"
                self.send_header("Content-Type", _safe_ctype)
                self.send_header("Content-Disposition", _content_disposition(os.path.basename(doc["filename"])))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Evidence-Sha256", doc["sha256"])
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if len(parts) >= 3 and parts[0] == "api" and parts[1] == "jobs":
                job = job_or_none(c, user, parts[2])
                if not job:
                    return self.send_json({"error": "job not found"}, 404)
                if len(parts) == 3:
                    return self.send_json(job_detail(c, firm, dict(job)))
                if parts[3] == "package":
                    return self.package(c, user, dict(job), p.query)
            return self.send_json({"error": "not found"}, 404)
        finally:
            c.close()

    def package(self, c, user, job, query):
        firm = user["firm_id"]
        actor = f"{user['name']} <{user['email']}>"
        detail = job_detail(c, firm, job)
        pk_hash = detail["package_hash"]
        approval = detail["approval"]
        ca_itc = None
        if approval and not approval.get("invalidated_at"):
            snap = json.loads(approval["summary_snapshot"])
            ca_itc = snap.get("itc_eligible_recommended")
        summary = dict(detail["summary"] or {})
        summary["ca_approved_itc"] = ca_itc
        fmt = parse_qs(query).get("format", ["json"])[0]
        pkg = {
            "package": "GST Close Associate - review-ready filing package",
            "client": job["client_name"], "period": job["period"], "due_date": job["due_date"],
            "schedule": detail["schedule"], "status": job["status"], "package_hash": pk_hash,
            "summary": summary,
            "ims_summary": {s: max(0, len([r for r in detail["results"] if r["status"] == s]))
                            for s in ("IMS_PENDING", "IMS_REJECTED")},
            "exceptions_open": [e for e in detail["exceptions"] if e["status"] in ("open", "awaiting_verification")],
            "exceptions_resolved": [e for e in detail["exceptions"] if e["status"] == "resolved"],
            "approval": {"approved_by": job["approved_by"], "filing_ack": job["filing_ack"],
                         "snapshot_hash": approval["package_hash"] if approval else None,
                         "invalidated": bool(approval and approval.get("invalidated_at"))},
            "changes_since_previous_run": detail["changes_since_previous"],
            "audit_trail": detail["audit"],
            "note": "ca_approved_itc is set ONLY from a valid CA approval snapshot bound to package_hash. "
                    "ITC recommended = rule-based potential eligibility (matched, IMS-cleared). "
                    "Recording a filing acknowledgement is not a claim that a return was submitted on the portal.",
        }
        audit(c, firm, job["id"], actor, "package_exported", f"format={fmt} hash={pk_hash[:16]}")
        c.commit()
        if fmt == "csv":
            out = io.StringIO()
            w = csv.writer(out)
            w.writerow(["source", "status", "doc_type", "invoice_no", "supplier", "gstin", "taxable", "tax", "total", "evidence"])
            for r in detail["results"]:
                w.writerow([csv_cell(r["source"]), csv_cell(r["status"]), csv_cell(r.get("doc_type", "")),
                            csv_cell(r["invoice_no"]), csv_cell(r["supplier_name"]), csv_cell(r["supplier_gstin"]),
                            csv_cell(r["taxable"]), csv_cell(r["tax"]), csv_cell(r["total"]), csv_cell(r.get("evidence", ""))])
            body = out.getvalue().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Disposition", f'attachment; filename="workpaper-{job["client_id"]}-{job["period"]}.csv"')
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        if fmt == "html":
            def esc(x):
                return str(x).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            rows = "".join(f"<tr><td>{esc(r['invoice_no'])}</td><td>{esc(r['supplier_name'])}</td><td>{esc(r['status'])}</td><td>{esc(r['tax'])}</td></tr>" for r in detail["results"])
            excs = "".join(f"<li><b>{esc(e['type'])}</b> {esc(e['invoice_no'])}: {esc(e['explanation'])} <i>Action: {esc(e['recommended_action'])}</i> [{esc(e['status'])}]</li>" for e in detail["exceptions"])
            html = (f"<html><head><title>Workpaper</title></head><body><h1>GST Workpaper - {esc(job['client_name'])}</h1>"
                    f"<p>Period {job['period']} · Due {job['due_date']} · Status {esc(job['status'])} · Package hash {pk_hash}</p>"
                    f"<pre>{esc(json.dumps(summary, indent=2))}</pre><h2>Reconciliation</h2><table border=1>{rows}</table>"
                    f"<h2>Exceptions</h2><ul>{excs}</ul><h2>Approval</h2><p>Approved by: {esc(job['approved_by'])} · Ack: {esc(job['filing_ack'])} · Snapshot hash: {esc(approval['package_hash'] if approval else '')} · Invalidated: {bool(approval and approval.get('invalidated_at'))}</p></body></html>")
            body = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        self.send_json(pkg)

    # ---------- POST ----------
    def do_POST(self):
        p = urlparse(self.path)
        parts = [x for x in p.path.split("/") if x]
        _n = int(self.headers.get("Content-Length") or 0)
        if _n > MAX_BODY_BYTES:
            # R3: reject before reading the complete body into memory
            self.close_connection = True
            return self.send_json({"error": f"request body exceeds {MAX_BODY_BYTES} bytes"}, 413)
        self._raw_body = self.rfile.read(_n) if _n else b"{}"
        try:
            data = json.loads(self._raw_body or b"{}")
        except Exception:
            data = {}
        self._captured, self._idem_spec, self._idem_replay = None, None, False
        c = conn()
        try:
            # --- login / password reset (only unauthenticated mutations) ---
            if parts == ["api", "auth", "login"]:
                return self._login(c, data)
            if parts == ["api", "auth", "reset-request"]:
                return self._reset_request(c, data)
            if parts == ["api", "auth", "reset-confirm"]:
                return self._reset_confirm(c, data)
            if parts == ["api", "webhooks", "inbound"]:
                return self._webhook_inbound(c, data)
            if parts == ["api", "webhooks", "delivery"]:
                return self._webhook_delivery(c, data)
            user, sess = self.session_user(c)
            if not user:
                return self.send_json({"error": "authentication required"}, 401)
            if not self.require_csrf(sess):
                audit(c, user["firm_id"], None, user["email"], "csrf_rejected", self.path)
                c.commit()
                return self.send_json({"error": "CSRF token missing/invalid"}, 403)
            gate = self.authz_gate(user, sess, p.path)
            if gate:
                return self.send_json(gate[1], gate[0])
            firm, actor = user["firm_id"], f"{user['name']} <{user['email']}>"

            if parts == ["api", "auth", "logout"]:
                c.execute("DELETE FROM sessions WHERE token_hash=?", (sess["token_hash"],))
                audit(c, firm, None, actor, "logout", "")
                c.commit()
                self.send_response(200)
                self.send_header("Set-Cookie", "gst_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"logged_out":true}')
                return

            if parts == ["api", "auth", "logout-all"]:
                c.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
                audit(c, firm, None, actor, "logout_all_sessions_revoked", "")
                c.commit()
                self.send_response(200)
                self.send_header("Set-Cookie", f"gst_session=; {self.cookie_flags()}; Max-Age=0")
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"logged_out":true,"revoked_all":true}')
                return

            if parts == ["api", "auth", "change-password"]:
                if not verify_password(data.get("current_password") or "", user["password_hash"] or ""):
                    return self.send_json({"error": "current password incorrect"}, 401)
                new_pw = data.get("new_password") or ""
                min_len = 12 if user["role"] == "ca" else 8
                if len(new_pw) < min_len:
                    return self.send_json({"error": f"password must be at least {min_len} characters"}, 422)
                c.execute("UPDATE users SET password_hash=?, must_change_password=0 WHERE id=?",
                          (hash_password(new_pw), user["id"]))
                # R10 §8: revoke every OTHER session; current session is rotated to the new credential epoch
                _cur = c.execute("DELETE FROM sessions WHERE user_id=? AND token_hash!=?", (user["id"], sess["token_hash"]))
                audit(c, firm, None, actor, "password_changed", f"other_sessions_revoked={_cur.rowcount}")
                c.commit()
                return self.send_json({"changed": True, "must_change_password": False, "other_sessions_revoked": _cur.rowcount})

            if parts == ["api", "auth", "mfa", "enroll"]:
                if user["mfa_enabled"]:
                    return self.send_json({"error": "MFA already enabled"}, 409)
                secret_b32 = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
                c.execute("UPDATE users SET mfa_pending_secret=? WHERE id=?", (secret_b32, user["id"]))
                audit(c, firm, None, actor, "mfa_enroll_started", "")
                c.commit()
                uri = f"otpauth://totp/GSTClose:{user['email']}?secret={secret_b32}&issuer=GSTCloseAssociate"
                return self.send_json({"secret": secret_b32, "otpauth_uri": uri})

            if parts == ["api", "auth", "mfa", "confirm"]:
                pending = user["mfa_pending_secret"] or ""
                accepted = totp_verify(pending, data.get("code") or data.get("totp") or "", 0)
                if accepted is None:
                    audit(c, firm, None, actor, "mfa_confirm_failed", "")
                    c.commit()
                    return self.send_json({"error": "invalid MFA code"}, 401)
                c.execute("UPDATE users SET mfa_secret=?, mfa_enabled=1, mfa_pending_secret='', mfa_last_counter=? WHERE id=?",
                          (pending, accepted, user["id"]))
                # single-use recovery codes (hashes stored; plaintext returned once)
                codes = []
                for _ in range(8):
                    raw = secrets.token_hex(5).upper()
                    raw = f"{raw[:5]}-{raw[5:]}"
                    codes.append(raw)
                    c.execute("INSERT INTO mfa_recovery_codes VALUES(?,?,?,'',datetime('now'))",
                              (str(uuid.uuid4()), user["id"], sha256_hex(raw)))
                # upgrade any enroll-only session(s) of this user to full
                c.execute("UPDATE sessions SET scope='full' WHERE user_id=? AND scope='enroll_only'", (user["id"],))
                audit(c, firm, None, actor, "mfa_enabled", "recovery_codes_issued=8")
                c.commit()
                return self.send_json({"enabled": True, "recovery_codes": codes})

            if parts == ["api", "auth", "mfa", "disable"]:
                # R4: password-only disabling is prohibited - require TOTP or recovery-code step-up
                accepted = totp_verify(user["mfa_secret"] or "", data.get("totp") or data.get("mfa_code") or "",
                                       int(user["mfa_last_counter"] or 0))
                recovery = (data.get("recovery_code") or "").strip()
                if accepted is None and recovery:
                    rh = c.execute("SELECT * FROM mfa_recovery_codes WHERE user_id=? AND code_hash=? AND used_at=''",
                                   (user["id"], sha256_hex(recovery.upper()))).fetchone()
                    if rh:
                        c.execute("UPDATE mfa_recovery_codes SET used_at=datetime('now') WHERE id=?", (rh["id"],))
                        accepted = -1
                if accepted is None:
                    audit(c, firm, None, actor, "mfa_disable_rejected_no_stepup", "")
                    c.commit()
                    return self.send_json({"error": "MFA step-up required (current TOTP or recovery code); password alone is insufficient", "code": "STEPUP_REQUIRED"}, 403)
                if accepted > 0:
                    c.execute("UPDATE users SET mfa_last_counter=? WHERE id=?", (accepted, user["id"]))
                c.execute("UPDATE users SET mfa_enabled=0, mfa_secret='', mfa_pending_secret='' WHERE id=?", (user["id"],))
                c.execute("UPDATE mfa_recovery_codes SET used_at=datetime('now') WHERE user_id=? AND used_at=''", (user["id"],))
                c.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))  # revoke everything; CA must re-login into enroll-only
                audit(c, firm, None, actor, "mfa_disabled_stepup", "all_sessions_revoked re_enrollment_required_for_ca")
                c.commit()
                self.send_response(200)
                self.send_header("Set-Cookie", f"gst_session=; {self.cookie_flags()}; Max-Age=0")
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"enabled":false,"sessions_revoked":true}')
                return

            if parts == ["api", "admin", "revoke-sessions"]:
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                target = c.execute("SELECT * FROM users WHERE id=? AND firm_id=?", (data.get("user_id"), firm)).fetchone()
                if not target:
                    return self.send_json({"error": "user not found in firm"}, 404)
                cur = c.execute("DELETE FROM sessions WHERE user_id=?", (target["id"],))
                audit(c, firm, None, actor, "sessions_revoked", f"user={target['email']} count={cur.rowcount}")
                c.commit()
                return self.send_json({"revoked": cur.rowcount})

            if parts == ["api", "admin", "reset-mfa"]:
                # R10 §7: fresh step-up always; resetting ANOTHER CA additionally needs a
                # distinct second CA approval. Password-only sessions can never do this.
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                if not _stepup_ok(c, user, data):
                    audit(c, firm, None, actor, "mfa_reset_rejected_no_stepup", f"target={data.get('user_id')}")
                    c.commit()
                    return self.send_json({"error": "fresh TOTP/recovery step-up required for MFA reset", "code": "STEPUP_REQUIRED"}, 403)
                target = c.execute("SELECT * FROM users WHERE id=? AND firm_id=?", (data.get("user_id"), firm)).fetchone()
                if not target:
                    return self.send_json({"error": "user not found in firm"}, 404)
                reason = str(data.get("reason") or "").strip()
                if len(reason) < 5:
                    return self.send_json({"error": "reason (>=5 chars) required for MFA reset", "code": "REASON_REQUIRED"}, 422)
                second_approver = ""
                if target["id"] != user["id"] and target["role"] == "ca":
                    second = c.execute("SELECT * FROM users WHERE email=? AND firm_id=? AND role='ca'",
                                       ((data.get("second_ca_email") or "").strip().lower(), firm)).fetchone()
                    if not second or second["id"] in (user["id"], target["id"]):
                        return self.send_json({"error": "a distinct second CA approver (same firm) is required to reset another CA's MFA", "code": "DUAL_APPROVAL_REQUIRED"}, 403)
                    if not _stepup_ok(c, second, {"password": data.get("second_ca_password") or "",
                                                   "totp": data.get("second_ca_totp") or "",
                                                   "recovery_code": data.get("second_ca_recovery_code") or ""}):
                        return self.send_json({"error": "second approver step-up failed", "code": "DUAL_APPROVAL_REQUIRED"}, 403)
                    second_approver = second["email"]
                c.execute("UPDATE users SET mfa_enabled=0, mfa_secret='', mfa_pending_secret='', mfa_last_counter=0 WHERE id=?", (target["id"],))
                # Invalidate pre-reset recovery codes with the secret (Codex 4902172240):
                # an exposed code must not survive re-enrolment as a valid factor.
                c.execute("UPDATE mfa_recovery_codes SET used_at=datetime('now') WHERE user_id=? AND used_at=''", (target["id"],))
                c.execute("DELETE FROM sessions WHERE user_id=?", (target["id"],))
                c.execute("INSERT INTO communications(id,firm_id,job_id,channel,to_addr,subject,body,status,event_id,direction,attempts,msg_type,created_at)"
                          " VALUES(?,?,?,?,?,?,?,?,?,'out',0,'mfa_notice',datetime('now'))",
                          (str(uuid.uuid4()), firm, "", "email", target["email"],
                           "Your MFA was reset by your firm administrator",
                           "An administrator reset MFA for your account. Sign in and re-enrol MFA before normal use.", "queued", f"mfa-reset:{target['id']}:{uuid.uuid4().hex[:8]}"))
                audit(c, firm, None, actor, "mfa_reset_by_ca",
                      f"target={target['email']} reason={reason[:120]} second_approver={second_approver or 'self'} sessions_revoked=1 notified=queued")
                c.commit()
                return self.send_json({"mfa_reset": True, "sessions_revoked": True, "target_notified": "queued"})

            if parts == ["api", "admin", "webhook-secret"]:
                # R10 §13: per-firm webhook credential rotation/revocation (CA + step-up, audited; secret never in audit detail)
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                if not _stepup_ok(c, user, data):
                    return self.send_json({"error": "fresh step-up required for webhook credential changes", "code": "STEPUP_REQUIRED"}, 403)
                _act = str(data.get("action") or "").lower()
                if _act == "rotate":
                    _new_secret = secrets.token_urlsafe(32)
                    _stored = _encrypt_webhook_secret(_new_secret)
                    if _stored is None and _is_production_mode():
                        return self.send_json({"error": "webhook secret encryption key (GST_WEBHOOK_SECRET_ENCRYPTION_KEY) required in production",
                                                "code": "WEBHOOK_ENCRYPTION_UNAVAILABLE"}, 503)
                    c.execute("INSERT INTO firm_webhook_secrets(firm_id,secret_text,created_at,revoked_at) VALUES(?,?,datetime('now'),'') "
                              "ON CONFLICT(firm_id) DO UPDATE SET secret_text=excluded.secret_text, created_at=excluded.created_at, revoked_at=''",
                              (firm, _stored if _stored is not None else _new_secret))
                    audit(c, firm, None, actor, "firm_webhook_secret_rotated", "per-firm secret replaced (value not audited)")
                    c.commit()
                    return self.send_json({"rotated": True, "webhook_secret": _new_secret,
                                           "note": "store this once in the provider; global GST_WEBHOOK_SECRET no longer applies to this firm"})
                if _act == "revoke":
                    # Tombstone even for legacy firms with no row yet (F-7): insert a
                    # revoked placeholder so the resolver can never fall back to global.
                    _existed = c.execute("SELECT 1 FROM firm_webhook_secrets WHERE firm_id=?", (firm,)).fetchone()
                    c.execute("INSERT INTO firm_webhook_secrets(firm_id,secret_text,created_at,revoked_at) VALUES(?, '',datetime('now'),datetime('now'))"
                              " ON CONFLICT(firm_id) DO UPDATE SET secret_text='', revoked_at=datetime('now')",
                              (firm,))
                    audit(c, firm, None, actor, "firm_webhook_secret_revoked",
                          f"per-firm secret revoked tombstone_created={not _existed}")
                    c.commit()
                    return self.send_json({"revoked": True, "tombstone_created": not bool(_existed)})
                return self.send_json({"error": "action must be rotate|revoke"}, 422)

            if parts == ["api", "admin", "audit-checkpoint"]:
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                det = verify_chain_detailed(c)
                created = utcnow().strftime("%Y-%m-%d %H:%M:%S")
                cp_hash = checkpoint_hash_for(det["upto_id"], det["head_hash"], det["count"])
                cid = str(uuid.uuid4())
                _firm_count = c.execute("SELECT COUNT(*) n FROM audit_log WHERE firm_id=? AND id<=?", (firm, det["upto_id"])).fetchone()["n"]
                c.execute("INSERT INTO audit_checkpoints(id,upto_audit_id,head_hash,entry_count,checkpoint_hash,created_by,firm_id,created_at,firm_count,export_status)"
                          " VALUES(?,?,?,?,?,?,?,?,?,'pending')",
                          (cid, det["upto_id"], det["head_hash"], det["count"], cp_hash, actor, firm, created, _firm_count))
                audit(c, firm, None, actor, "audit_checkpoint_created", f"upto={det['upto_id']} firm_count={_firm_count}")
                c.commit()
                _cp_row = c.execute("SELECT * FROM audit_checkpoints WHERE id=?", (cid,)).fetchone()
                _exp_status, _exp_err = _apply_checkpoint_export(c, _cp_row)
                c.commit()
                return self.send_json({"checkpoint_id": cid,
                                       "head_hash": det["head_hash"], "entry_count": _firm_count,
                                       "checkpoint_hash": cp_hash, "chain_ok": det["ok"],
                                       "export_status": _exp_status, "export_error": _exp_err or None}, 201)

            if parts == ["api", "clients"]:
                gstin = (data.get("gstin") or "").upper().strip()
                if gstin and not validate_gstin(gstin)[0]:
                    return self.send_json({"error": "client GSTIN invalid: " + validate_gstin(gstin)[1]}, 422)
                _state = (data.get("state_code") or "").strip()
                if gstin and _state and _state != gstin[:2]:
                    return self.send_json({"error": f"state_code {_state} does not match GSTIN state {gstin[:2]}"}, 422)
                is_qrmp = 1 if str(data.get("is_qrmp", "")).lower() in ("1", "true", "y", "yes") or data.get("is_qrmp") is True else 0
                cid = "cl-" + uuid.uuid4().hex[:8]
                c.execute("INSERT INTO clients(id,firm_id,name,gstin,state_code,contact_name,contact_email,contact_phone,is_qrmp,created_at)"
                          " VALUES(?,?,?,?,?,?,?,?,?,datetime('now'))",
                          (cid, firm, data.get("name", "Untitled"), gstin, (data.get("state_code") or gstin[:2]),
                           data.get("contact_name", ""), data.get("contact_email", ""), data.get("contact_phone", ""), is_qrmp))
                if user["role"] != "ca":
                    c.execute("INSERT OR IGNORE INTO user_clients VALUES(?,?)", (user["id"], cid))
                _period = data.get("period") or current_period()
                _perr = validate_period(_period)
                if _perr:
                    return self.send_json({"error": _perr}, 422)
                c.execute("INSERT OR IGNORE INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                          " VALUES(?,?,?,?,?,?,datetime('now'))",
                          (f"job-{cid}-{_period}", firm, cid, _period, "documents_requested",
                           due_date_for(_period, is_qrmp, data.get("state_code") or gstin[:2])))
                audit(c, firm, None, actor, "client_onboarded", data.get("name", ""))
                c.commit()
                return self.send_json({"client_id": cid}, 201)

            if parts == ["api", "jobs"]:
                client = c.execute("SELECT * FROM clients WHERE id=? AND firm_id=?", (data.get("client_id"), firm)).fetchone()
                if not client or not can_access_client(c, user, client["id"]):
                    return self.send_json({"error": "client not found"}, 404)
                period = data.get("period") or current_period()
                _perr = validate_period(period)
                if _perr:
                    return self.send_json({"error": _perr}, 422)
                jid = f"job-{client['id']}-{period}"
                c.execute("INSERT OR IGNORE INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                          " VALUES(?,?,?,?,?,?,datetime('now'))",
                          (jid, firm, client["id"], period, "documents_requested", due_date_for(period, client["is_qrmp"], client["state_code"])))
                audit(c, firm, jid, actor, "job_created", period)
                c.commit()
                return self.send_json({"job_id": jid}, 201)

            if len(parts) == 4 and parts[0] == "api" and parts[1] == "clients" and parts[3] == "legal-hold":
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                client = c.execute("SELECT * FROM clients WHERE id=? AND firm_id=?", (parts[2], firm)).fetchone()
                if not client:
                    return self.send_json({"error": "client not found"}, 404)
                hold = 1 if data.get("hold") else 0
                c.execute("UPDATE clients SET legal_hold=? WHERE id=?", (hold, parts[2]))
                audit(c, firm, None, actor, "legal_hold_changed", f"client={parts[2]} hold={hold}")
                c.commit()
                return self.send_json({"legal_hold": bool(hold)})

            if len(parts) == 4 and parts[0] == "api" and parts[1] == "clients" and parts[3] == "statutory-dates":
                # R10 corrective §6: authenticated CA-controlled statutory-date management.
                # CA + fresh step-up + reason + supporting-evidence reference required;
                # every record/correction is audited with actor, previous and new values.
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                client = c.execute("SELECT * FROM clients WHERE id=? AND firm_id=?", (parts[2], firm)).fetchone()
                if not client:
                    return self.send_json({"error": "client not found"}, 404)
                kind = str(data.get("kind") or "").strip()
                if kind not in STATUTORY_DATE_KINDS:
                    return self.send_json({"error": f"kind must be one of {sorted(STATUTORY_DATE_KINDS)}", "code": "INVALID_KIND"}, 422)
                _date_v = str(data.get("date") or "").strip()
                try:
                    _parsed = datetime.strptime(_date_v, "%Y-%m-%d").date()
                except Exception:
                    return self.send_json({"error": "date must be YYYY-MM-DD"}, 422)
                if kind in STATUTORY_FY_KINDS:
                    try:
                        fy_start = int(data.get("fy_start"))
                    except Exception:
                        return self.send_json({"error": "fy_start (financial-year start year, e.g. 2023 for FY2023-24) required for this kind", "code": "FY_REQUIRED"}, 422)
                    if not (2000 <= fy_start <= 2100):
                        return self.send_json({"error": "fy_start out of range"}, 422)
                    if kind == "annual_return_due" and _parsed < annual_return_due_date(fy_start):
                        return self.send_json({"error": "annual_return_due earlier than the statutory table date would shorten Section 36 retention",
                                                "code": "DUE_DATE_BEFORE_STATUTORY_MINIMUM"}, 422)
                else:
                    fy_start = 0
                reason = str(data.get("reason") or "").strip()
                if len(reason) < 5:
                    return self.send_json({"error": "reason (>=5 chars) required for statutory-date changes", "code": "REASON_REQUIRED"}, 422)
                evidence_ref = str(data.get("evidence_ref") or "").strip()
                if not evidence_ref:
                    return self.send_json({"error": "evidence_ref (supporting evidence document id) required", "code": "EVIDENCE_REF_REQUIRED"}, 422)
                # Evidence-backed overrides only (corrective §1): a REAL document
                # bound to this firm+client, integrity-verified (bytes+hash),
                # CA-substantively-reviewed, correct purpose, and metadata whose
                # FY/date scope exactly matches the date being recorded.
                _ev = c.execute("SELECT * FROM evidence_documents WHERE id=? AND firm_id=?", (evidence_ref, firm)).fetchone()
                if not _ev:
                    return self.send_json({"error": "evidence_ref does not reference a real evidence document in this firm", "code": "EVIDENCE_INVALID"}, 422)
                if _ev["client_id"] != parts[2]:
                    return self.send_json({"error": "supporting evidence belongs to a different client", "code": "EVIDENCE_INVALID"}, 422)
                if not _evidence_doc_valid(c, _ev):
                    return self.send_json({"error": "supporting evidence is unverified or its bytes no longer match its hash", "code": "EVIDENCE_INVALID"}, 422)
                if not _ev["substantive_verified_at"]:
                    return self.send_json({"error": "supporting evidence requires separate CA substantive review", "code": "EVIDENCE_INVALID"}, 422)
                _want_purpose = "S16_EXCEPTION" if kind in ("cancellation_order", "cancellation_effective", "revocation_order") else "STATUTORY_DATE"
                if (_ev["purpose"] or "") != _want_purpose:
                    return self.send_json({"error": f"supporting evidence purpose must be {_want_purpose} for kind {kind}", "code": "EVIDENCE_INVALID"}, 422)
                try:
                    _evm = json.loads(_ev["meta_json"] or "{}")
                except Exception:
                    _evm = {}
                if kind in STATUTORY_FY_KINDS:
                    if str(_evm.get("fy_start")) != str(fy_start) or str(_evm.get("date_value") or "") != _date_v:
                        return self.send_json({"error": "supporting evidence metadata (fy_start/date_value) does not match the date being recorded", "code": "EVIDENCE_INVALID"}, 422)
                else:
                    _meta_key = {"cancellation_order": "cancellation_order_date",
                                 "cancellation_effective": "cancellation_effective_date",
                                 "revocation_order": "revocation_order_date"}[kind]
                    if str(_evm.get(_meta_key) or "") != _date_v:
                        return self.send_json({"error": f"supporting evidence metadata ({_meta_key}) does not match the date being recorded", "code": "EVIDENCE_INVALID"}, 422)
                if not _stepup_ok(c, user, data):
                    audit(c, firm, None, actor, "statutory_date_rejected_no_stepup", f"client={parts[2]} kind={kind} fy={fy_start}")
                    c.commit()
                    return self.send_json({"error": "fresh step-up (password + TOTP/recovery) required for statutory-date changes", "code": "STEPUP_REQUIRED"}, 403)
                # Serialize against retention deletions (P0): BEGIN IMMEDIATE before
                # reading the previous value; held through upsert+reruns until commit.
                if not c.in_transaction:
                    c.execute("BEGIN IMMEDIATE")
                _prev = c.execute("SELECT date_value FROM statutory_dates WHERE client_id=? AND fy_start=? AND kind=?",
                                  (parts[2], fy_start, kind)).fetchone()
                _prev_v = _prev["date_value"] if _prev else ""
                _scope = data.get("scope") if isinstance(data.get("scope"), dict) else {}
                c.execute("INSERT INTO statutory_dates(id,firm_id,client_id,fy_start,kind,date_value,scope_json,evidence_ref,reason,created_by,created_at)"
                          " VALUES(?,?,?,?,?,?,?,?,?,?,datetime('now'))"
                          " ON CONFLICT(client_id,fy_start,kind) DO UPDATE SET date_value=excluded.date_value,"
                          " scope_json=excluded.scope_json, evidence_ref=excluded.evidence_ref, reason=excluded.reason,"
                          " created_by=excluded.created_by, created_at=datetime('now')",
                          (str(uuid.uuid4()), firm, parts[2], fy_start, kind, _date_v,
                           json.dumps(_scope), evidence_ref[:200], reason[:300], actor))
                audit(c, firm, None, actor, "statutory_date_recorded",
                      f"client={parts[2]} kind={kind} fy={fy_start} prev={_prev_v or 'none'} new={_date_v} evidence_ref={evidence_ref[:80]} reason={reason[:80]}")
                # Atomic consistency (corrective §3): rerun every affected job and
                # invalidate its approval where one exists — all in THIS transaction.
                # Any recalculation failure rolls back the date change itself.
                _affected, _invalidated = [], []
                try:
                    for _job in [dict(r) for r in c.execute(
                            "SELECT * FROM jobs WHERE client_id=? AND firm_id=? ORDER BY period", (parts[2], firm))]:
                        if kind == "annual_return_filed":
                            # Affects any job CLAIMING invoices of this FY (the claim
                            # period itself may be later) — select by invoice FY.
                            _inv_dates = [r[0] for r in c.execute(
                                "SELECT date FROM invoices WHERE job_id=? AND source='books'", (_job["id"],))]
                            _fys = set()
                            for _d in _inv_dates:
                                try:
                                    _iy, _im = int(str(_d)[:4]), int(str(_d)[5:7])
                                    _fys.add(_iy if _im >= 4 else _iy - 1)
                                except Exception:
                                    pass
                            if fy_start not in _fys:
                                continue
                        elif kind in STATUTORY_FY_KINDS:
                            _jy, _jm = map(int, str(_job["period"]).split("-")[:2])
                            if (_jy if _jm >= 4 else _jy - 1) != fy_start:
                                continue
                        _had_approval = (_job["status"] == "approved" or bool(c.execute(
                            "SELECT 1 FROM approvals WHERE job_id=? AND invalidated_at IS NULL", (_job["id"],)).fetchone()))
                        _run_reconciliation(c, firm, _job["id"], actor)
                        _affected.append(_job["id"])
                        if _had_approval and invalidate_approval(
                                c, firm, _job["id"], actor,
                                f"statutory date {kind} fy={fy_start} changed {_prev_v or 'none'}->{_date_v}"):
                            _invalidated.append(_job["id"])
                except Exception as _rex:
                    c.rollback()
                    return self.send_json({"error": f"statutory date recalculation failed ({_rex}); date was NOT recorded",
                                            "code": "RECALCULATION_FAILED"}, 500)
                audit(c, firm, None, actor, "statutory_date_approvals_invalidated",
                      f"client={parts[2]} kind={kind} fy={fy_start} affected_jobs={len(_affected)} invalidated={_invalidated}")
                c.commit()
                return self.send_json({"recorded": True, "kind": kind, "fy_start": fy_start,
                                       "date": _date_v, "previous": _prev_v or None,
                                       "affected_jobs": _affected, "invalidated_approvals": _invalidated}, 201)

            if parts == ["api", "admin", "destructive-preview"]:
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                if not _stepup_ok(c, user, data):
                    return self.send_json({"error": "fresh step-up (password + TOTP/recovery) required", "code": "STEPUP_REQUIRED"}, 403)
                _action = data.get("action") or ""
                if _action == "purge-closed":
                    _before = data.get("before_period", "0000-00")
                    if _before != "0000-00" and validate_period(_before):
                        return self.send_json({"error": validate_period(_before)}, 422)
                    _cands = [dict(r) for r in c.execute(
                        "SELECT j.* FROM jobs j JOIN clients cl ON cl.id=j.client_id"
                        " WHERE j.firm_id=? AND j.status='closed' AND j.period<? AND cl.legal_hold=0", (firm, _before))]
                    _jobs = sorted(r["id"] for r in _cands if _job_deletable(c, r))
                    _scope = {"action": "purge-closed", "before_period": _before, "job_ids": _jobs}
                    _tok = _issue_confirm_token(c, firm, actor, _scope)
                    return self.send_json({"confirm_token": _tok, "scope": {"action": "purge-closed", "before_period": _before,
                                                                            "jobs": len(_jobs), "clients": len({r['client_id'] for r in _cands if r['id'] in _jobs})},
                                           "expires_in_minutes": 10})
                if _action == "delete-client":
                    _client = c.execute("SELECT * FROM clients WHERE id=? AND firm_id=?", (data.get("client_id"), firm)).fetchone()
                    if not _client:
                        return self.send_json({"error": "client not found"}, 404)
                    _jb = sorted(r["id"] for r in c.execute("SELECT id FROM jobs WHERE client_id=?", (_client["id"],)))
                    _scope = {"action": "delete-client", "client_id": _client["id"], "job_ids": _jb}
                    _tok = _issue_confirm_token(c, firm, actor, _scope)
                    return self.send_json({"confirm_token": _tok, "scope": {"action": "delete-client", "client_id": _client["id"], "jobs": len(_jb)},
                                           "expires_in_minutes": 10})
                return self.send_json({"error": "action must be purge-closed|delete-client"}, 422)

            if parts == ["api", "admin", "purge-closed"]:
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                before = data.get("before_period", "0000-00")
                if before != "0000-00" and validate_period(before):
                    return self.send_json({"error": validate_period(before)}, 422)
                _candidates = [dict(r) for r in c.execute(
                    "SELECT j.* FROM jobs j JOIN clients cl ON cl.id=j.client_id"
                    " WHERE j.firm_id=? AND j.status='closed' AND j.period<? AND cl.legal_hold=0", (firm, before))]
                jobs, _skipped = [], 0
                for _job in _candidates:
                    if _job_deletable(c, _job):
                        jobs.append(_job["id"])
                    else:
                        _skipped += 1  # statutory retention still protects this job (R10 §1)
                # R10 §11: fresh step-up + preview confirmation token (+ dual approval for bulk)
                if not _stepup_ok(c, user, data):
                    return self.send_json({"error": "fresh step-up (password + TOTP/recovery) required for destructive purge", "code": "STEPUP_REQUIRED"}, 403)
                _scope = {"action": "purge-closed", "before_period": before, "job_ids": sorted(jobs)}
                if not _consume_confirm_token(c, firm, actor, data.get("confirm_token") or "", _scope):
                    return self.send_json({"error": "valid destructive-preview confirmation token required (scope must match exactly)", "code": "CONFIRMATION_REQUIRED"}, 403)
                if len(jobs) > 10:
                    _second = c.execute("SELECT * FROM users WHERE email=? AND firm_id=? AND role='ca'",
                                        ((data.get("second_ca_email") or "").strip().lower(), firm)).fetchone()
                    if not _second or _second["id"] == user["id"] or not _stepup_ok(
                            c, _second, {"password": data.get("second_ca_password") or "",
                                         "totp": data.get("second_ca_totp") or "",
                                         "recovery_code": data.get("second_ca_recovery_code") or ""}):
                        return self.send_json({"error": "bulk purge (>10 jobs) requires a distinct second CA approval with step-up", "code": "DUAL_APPROVAL_REQUIRED"}, 403)
                _purged_jobs, _incomplete_jobs = [], []
                for jid in jobs:
                    try:
                        _delete_job_data(c, firm, jid)
                        _purged_jobs.append(jid)
                    except RetentionError:
                        # Gate 1: incomplete file purge (or a statutory extension
                        # landing mid-purge) aborts THIS job only; its metadata
                        # is retained and durable intents retry on the next sweep.
                        _incomplete_jobs.append(jid)
                audit(c, firm, None, actor, "retention_purge_closed_jobs", f"before={before} purged={len(_purged_jobs)} incomplete={len(_incomplete_jobs)} skipped_retention={_skipped}")
                c.commit()
                return self.send_json({"purged": len(_purged_jobs), "skipped_retention": _skipped, "incomplete_jobs": _incomplete_jobs})

            if parts == ["api", "comms", "process-queue"]:
                return self._process_queue(c, user, data)

            if len(parts) >= 3 and parts[0] == "api" and parts[1] == "clients" and len(parts) == 3:
                return self.send_json({"error": "use DELETE /api/clients/{id}"}, 405)

            if len(parts) >= 4 and parts[0] == "api" and parts[1] == "jobs":
                job = job_or_none(c, user, parts[2])
                if not job:
                    return self.send_json({"error": "job not found"}, 404)
                job = dict(job)
                action = parts[3]
                jid = job["id"]
                # --- idempotency (duplicate-event prevention) ---
                idem_key = self.headers.get("Idempotency-Key") or data.get("idempotency_key")
                endpoint = f"job:{jid}:{action}"
                if idem_key:
                    req_hash = sha256_hex(json.dumps(data, sort_keys=True, default=str) + endpoint)
                    try:
                        _idem_kind, _idem_row = _idem_claim(c, firm, idem_key, endpoint, req_hash, data=data)
                    except IdempotencyUnavailable:
                        # Fail BEFORE any side effect; nothing was executed, safe to retry.
                        return self.send_json({"error": "idempotency store unavailable; no side effects were executed, safe to retry",
                                                "code": "IDEMPOTENCY_UNAVAILABLE"}, 503)
                    if _idem_kind == "conflict":
                        return self.send_json({"error": "Idempotency-Key reused with different payload"}, 409)
                    if _idem_kind == "pending":
                        return self.send_json({"error": "request with this Idempotency-Key is already in progress (or crashed after committing); not re-executed",
                                                "code": "IDEMPOTENCY_IN_PROGRESS"}, 409)
                    if _idem_kind == "replay":
                        self._idem_replay = True
                        return self.send_json(json.loads(_idem_row["response_json"]))
                    if _idem_kind == "reconciled":
                        # Original side effect already committed: complete the
                        # placeholder with the reconstructed response and replay it.
                        self._idem_replay = True
                        _idem_complete(c, firm, idem_key, endpoint, req_hash, json.dumps(_idem_row))
                        return self.send_json(_idem_row)
                    self._idem_spec = (firm, idem_key, endpoint, req_hash, _idem_row)
                    self._idem_ctx_token = _IDEM_CTX.set(idem_key)
                    self._idem_hb_stop, self._idem_hb_state = _idem_start_heartbeat(
                        firm, idem_key, endpoint, claim_token=_idem_row)
                    try:
                        c._fence = (firm, idem_key, endpoint, _idem_row)
                    except Exception:
                        pass

                # D-19 terminal-state guard: no endpoint may mutate a closed job,
                # and a filed job may only be closed. (Reads/package unaffected.)
                if job["status"] == "closed":
                    return self.send_json({"error": "Job is closed; no further transitions or mutations permitted", "code": "JOB_CLOSED"}, 409)
                if job["status"] == "filed" and action != "close":
                    return self.send_json({"error": "Job is filed; only close is permitted", "code": "JOB_FILED"}, 409)

                if action == "upload":
                    kind = data.get("kind", "books")
                    text = data.get("content_text", "")
                    filename = data.get("filename", f"{kind}.csv")
                    if len(text.encode()) > MAX_UPLOAD_BYTES:
                        return self.send_json({"error": f"upload exceeds {MAX_UPLOAD_BYTES} bytes"}, 413)
                    if "\x00" in text:
                        return self.send_json({"error": "binary/NUL content rejected"}, 422)
                    if not _safe_upload_filename(filename):
                        return self.send_json({"error": "unsafe filename (control characters or path separators rejected)"}, 422)
                    safe_name = os.path.basename(filename)
                    _fmt = (data.get("format") or "").lower()
                    _source = data.get("source") or ("gstr2bq" if kind.startswith("gstr2bq") else "gstr2b" if kind.startswith("gstr2b") else "books")
                    _is_json = _fmt == "json" or kind.endswith("_json")
                    _is_excel = _fmt == "excel" or kind.startswith("excel")
                    _declared_meta = {"declared_period": data.get("declared_period")} if data.get("declared_period") else None
                    if _is_excel or kind in ("books", "gstr2b", "gstr2bq", "books_json", "gstr2b_json", "gstr2bq_json") or _fmt in ("csv", "json", "excel"):
                        if _source not in ("books", "gstr2b", "gstr2bq"):
                            return self.send_json({"error": "source must be books|gstr2b|gstr2bq"}, 422)
                        # R4 QRMP: no monthly GSTR-2B in M1/M2 - portal data arrives as GSTR-2BQ at quarter end
                        if _source in ("gstr2b", "gstr2bq") and job.get("is_qrmp"):
                            _miq = (int(job["period"].split("-")[1]) - 1) % 3 + 1
                            if _miq in (1, 2):
                                return self.send_json({"error": "QRMP taxpayers have no monthly GSTR-2B in M1/M2; ingest GSTR-2BQ on the quarter-end (M3) job", "code": "QRMP_NO_MONTHLY_PORTAL"}, 409)
                        _staged = []
                        try:
                            if _is_excel:
                                if not safe_name.lower().endswith(".xlsx"):
                                    return self.send_json({"error": "Excel upload must be a .xlsx file"}, 422)
                                try:
                                    _raw = base64.b64decode(data.get("content_base64") or "", validate=True)
                                except Exception:
                                    return self.send_json({"error": "content_base64 invalid"}, 422)
                                if len(_raw) > MAX_UPLOAD_BYTES:
                                    return self.send_json({"error": "upload exceeds limit"}, 413)
                                n = _ingest_excel(c, firm, jid, _source, _raw, safe_name, actor, _declared_meta, _staged=_staged, idem_key=idem_key or "")
                            elif _is_json:
                                if not safe_name.lower().endswith(".json"):
                                    return self.send_json({"error": "JSON upload must be a .json file"}, 422)
                                n = _ingest_json(c, firm, jid, _source, text, safe_name, actor, _staged=_staged, idem_key=idem_key or "")
                            else:
                                if not safe_name.lower().endswith(".csv"):
                                    return self.send_json({"error": "CSV upload must be a .csv file"}, 422)
                                n = _ingest_csv(c, firm, jid, _source, text, safe_name, actor, _declared_meta, _staged=_staged, idem_key=idem_key or "")
                        except PeriodMismatchError as pe:
                            c.rollback(); _discard_staged(_staged)
                            _raw_q = _raw if _is_excel else (text or "").encode()
                            _fmt_q = "excel" if _is_excel else ("json" if _is_json else "csv")
                            _qstaged = []
                            _pfail = []
                            try:
                                _quarantine_upload(c, firm, jid, _source, safe_name, _raw_q, actor, str(pe), _fmt_q, _staged=_qstaged, idem_key=idem_key or "")
                                c.commit(); _pfail = _promote_staged_safe(_qstaged, c, firm, jid); c.commit()
                            except Exception:
                                c.rollback(); _discard_staged(_qstaged)
                            return self.send_json({"error": str(pe), "code": "PERIOD_MISMATCH", "quarantined": True, "original_unavailable": bool(_pfail)}, 409)
                        except ValueError as ve:
                            c.rollback(); _discard_staged(_staged)
                            _raw_q = _raw if _is_excel else (text or "").encode()
                            _fmt_q = "excel" if _is_excel else ("json" if _is_json else "csv")
                            _qstaged = []
                            try:
                                _quarantine_upload(c, firm, jid, _source, safe_name, _raw_q, actor, str(ve), _fmt_q, _staged=_qstaged, idem_key=idem_key or "")
                                c.commit(); _pfail = _promote_staged_safe(_qstaged, c, firm, jid); c.commit()
                                return self.send_json({"error": str(ve), "quarantined": True, "original_unavailable": bool(_pfail)}, 422)
                            except Exception:
                                c.rollback(); _discard_staged(_qstaged)
                                return self.send_json({"error": str(ve), "quarantined": False}, 422)
                        except Exception as ex:
                            # R7 WS5: DB failures mid-ingest roll back fully - no partial
                            # rows, no orphan staged files, JSON 500 (never a dropped connection)
                            c.rollback(); _discard_staged(_staged)
                            audit(c, firm, jid, actor, "import_failed_rollback", str(ex)[:200])
                            c.commit()
                            return self.send_json({"error": "import failed and was rolled back", "detail": str(ex)[:200]}, 500)
                        if job["status"] in ("documents_requested", "awaiting_client"):
                            try_transition(c, firm, jid, "documents_received", actor, "upload")
                        try:
                            summary = _run_reconciliation(c, firm, jid, actor)
                        except Exception as ex:
                            c.rollback(); _discard_staged(_staged)
                            c.execute("UPDATE jobs SET attempt_count=attempt_count+1,last_error=? WHERE id=?", (str(ex)[:500], jid))
                            audit(c, firm, jid, actor, "reconciliation_failed", str(ex)[:300])
                            c.commit()
                            return self.send_json({"error": "reconciliation failed; data retained, use retry-reconciliation", "detail": str(ex)[:200]}, 500)
                        c.commit()
                        _pfail = _promote_staged_safe(_staged, c, firm, jid); c.commit()
                        if _pfail:
                            return self.send_json({"error": "invoices committed but original file promotion failed; document(s) marked original_unavailable",
                                                   "code": "PROMOTION_FAILED_AFTER_COMMIT", "rows": n, "status": self.new_status(c, jid)}, 500)
                        enrich_exceptions(c, firm, jid); c.commit()
                        return self.send_json({"rows": n, "summary": summary, "status": self.new_status(c, jid)})
                    elif kind == "invoice_text":
                        if not safe_name.lower().endswith(".txt"):
                            return self.send_json({"error": "invoice upload must be a .txt file"}, 422)
                        fields, conf = gst_engine.extract_invoice_text(text)
                        h = sha256_hex(text)
                        version = _doc_version(c, firm, jid, kind)
                        doc_id = str(uuid.uuid4())
                        c.execute("INSERT INTO documents(id,firm_id,job_id,filename,kind,content_hash,extracted,confidence,version_no,idem_key,created_at)"
                                  " VALUES(?,?,?,?,?,?,?,?,?,?,datetime('now'))",
                                  (doc_id, firm, jid, safe_name, kind, h, json.dumps(fields), json.dumps(conf), version, idem_key or ""))
                        min_conf = min((conf.get(k, 0) for k in ("invoice_no", "supplier_gstin", "taxable", "total")), default=0)
                        inserted = False
                        if fields.get("invoice_no") and fields.get("supplier_gstin") and min_conf >= 0.8:
                            invalidate_approval(c, firm, jid, actor, "extracted invoice added to books")
                            c.execute("INSERT INTO invoices(id,firm_id,job_id,source,invoice_no,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,document_id,document_version)"
                                      " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                      (str(uuid.uuid4()), firm, jid, "books", fields["invoice_no"], fields["supplier_gstin"],
                                       fields.get("supplier_name", "Extracted from document"), fields.get("taxable") or "0",
                                       fields.get("cgst") or "0", fields.get("sgst") or "0", fields.get("igst") or "0",
                                       fields.get("total") or "", doc_id, version))
                            inserted = True
                            _run_reconciliation(c, firm, jid, actor)
                        audit(c, firm, jid, actor, "invoice_document_extracted",
                              f"{safe_name} v{version} min_conf={min_conf} inserted={inserted}")
                        c.commit()
                        return self.send_json({"extracted": fields, "confidence": conf, "inserted": inserted,
                                               "needs_verification": not inserted})
                    return self.send_json({"error": "unknown upload kind"}, 422)

                if action == "run-reconciliation":
                    try:
                        summary = _run_reconciliation(c, firm, jid, actor)
                    except Exception as ex:
                        c.rollback()
                        c.execute("UPDATE jobs SET attempt_count=attempt_count+1,last_error=? WHERE id=?", (str(ex)[:500], jid))
                        audit(c, firm, jid, actor, "reconciliation_failed", str(ex)[:300]); c.commit()
                        return self.send_json({"error": "reconciliation failed; use retry-reconciliation", "detail": str(ex)[:200]}, 500)
                    c.commit()
                    enrich_exceptions(c, firm, jid); c.commit()
                    return self.send_json({"summary": summary, "status": self.new_status(c, jid)})

                if action == "retry-reconciliation":
                    c.execute("UPDATE jobs SET attempt_count=attempt_count+1 WHERE id=?", (jid,))
                    try:
                        summary = _run_reconciliation(c, firm, jid, actor)
                    except Exception as ex:
                        c.rollback()
                        c.execute("UPDATE jobs SET last_error=? WHERE id=?", (str(ex)[:500], jid))
                        audit(c, firm, jid, actor, "reconciliation_retry_failed", str(ex)[:300]); c.commit()
                        return self.send_json({"error": "retry failed", "detail": str(ex)[:200]}, 500)
                    audit(c, firm, jid, actor, "reconciliation_retry_recovered", "resumed from stored documents")
                    c.commit()
                    enrich_exceptions(c, firm, jid); c.commit()
                    return self.send_json({"summary": summary, "status": self.new_status(c, jid), "recovered": True})

                if action == "request-documents":
                    open_excs = [dict(r) for r in c.execute(f"SELECT * FROM exceptions WHERE job_id=? AND status IN {OPEN_EXC}", (jid,))]
                    body = data.get("message") or followup_message(job, open_excs)
                    channel = data.get("channel", "whatsapp")
                    if channel not in ("whatsapp", "email"):
                        return self.send_json({"error": "channel must be whatsapp|email"}, 422)
                    # Rule 7 consent gate: no WhatsApp without recorded opt-in.
                    if channel == "whatsapp" and not job.get("whatsapp_opt_in"):
                        audit(c, firm, jid, actor, "client_followup_blocked_no_consent", channel)
                        c.commit()
                        return self.send_json({"error": "Client has no recorded WhatsApp opt-in; use email or record consent first", "code": "CONSENT_REQUIRED"}, 409)
                    to_addr = job["contact_phone"] if channel == "whatsapp" else job["contact_email"]
                    if not to_addr:
                        return self.send_json({"error": f"no {channel} contact address for client"}, 422)
                    c.execute("INSERT INTO communications(id,firm_id,job_id,channel,to_addr,subject,body,status,event_id,direction,attempts,created_at)"
                              " VALUES(?,?,?,?,?,?,?,?,?,'out',0,datetime('now'))",
                              (str(uuid.uuid4()), firm, jid, channel, to_addr,
                               f"GST {job['period']} documents needed - {job['client_name']}", body, "queued", idem_key or ""))
                    try_transition(c, firm, jid, "awaiting_client", actor, "request-documents")
                    audit(c, firm, jid, actor, f"client_followup_queued:{channel}", body[:160])
                    c.commit()
                    return self.send_json({"sent": False, "queued": True, "delivered": False, "channel": channel, "to": to_addr, "body": body, "status": self.new_status(c, jid)})

                if action == "client-reply":
                    # A client response NEVER resolves a financial discrepancy by itself.
                    # It records response evidence and moves items to awaiting_verification.
                    event_id = data.get("event_id") or ""
                    if event_id:
                        dup = c.execute("SELECT 1 FROM communications WHERE job_id=? AND event_id=?", (jid, event_id)).fetchone()
                        if dup:
                            return self.send_json({"duplicate_event": True, "resolved": 0, "status": self.new_status(c, jid)})
                    note = data.get("note", "Client provided clarification / documents")
                    evidence_ref = data.get("evidence_ref", "")
                    n = _apply_client_response(c, firm, job, actor, note, evidence_ref, event_id,
                                               "client_reply", job["contact_email"],
                                               exception_ids=data.get("exception_ids"))
                    c.commit()
                    return self.send_json({"awaiting_verification": n, "resolved": 0, "evidence_ref": evidence_ref,
                                           "status": self.new_status(c, jid)})

                if action == "evidence" and len(parts) >= 5:
                    # Job-level evidence bound to an invoice (e.g. RCM payment proof):
                    # POST .../evidence/upload {filename, content_type, content_base64,
                    #   supplier_gstin, invoice_no, doc_type}
                    # POST .../evidence/{docid}/verify {}  (four-eyes: verifier != uploader)
                    if parts[4] == "upload":
                        if not check_permission(user, "upload_evidence"):
                            return self.send_json({"error": "permission denied", "code": "PERMISSION_DENIED"}, 403)
                        filename = data.get("filename") or ""
                        if not _safe_upload_filename(filename):
                            return self.send_json({"error": "unsafe filename (control characters or path separators rejected)"}, 422)
                        ext = os.path.splitext(filename)[1].lower()
                        if ext not in ATTACHMENT_ALLOWLIST:
                            return self.send_json({"error": f"attachment type rejected: {filename}"}, 422)
                        ctype = data.get("content_type") or ATTACHMENT_ALLOWLIST[ext]
                        if ctype != ATTACHMENT_ALLOWLIST[ext]:
                            return self.send_json({"error": "content-type mismatch"}, 422)
                        try:
                            raw = base64.b64decode(data.get("content_base64") or "", validate=True)
                        except Exception:
                            return self.send_json({"error": "content_base64 invalid"}, 422)
                        if len(raw) > ATTACHMENT_MAX_BYTES:
                            return self.send_json({"error": "evidence exceeds 5MB"}, 413)
                        purpose = (data.get("purpose") or "").strip()
                        _client_level = purpose in ("STATUTORY_DATE", "S16_EXCEPTION") and not data.get("invoice_no")
                        if not raw or (not data.get("invoice_no") and not _client_level):
                            return self.send_json({"error": "evidence bytes and invoice_no required"}, 422)
                        ikey = None if _client_level else gst_engine.match_key(
                            {"supplier_gstin": data.get("supplier_gstin", ""),
                             "invoice_no": data.get("invoice_no", ""),
                             "doc_type": data.get("doc_type", "INV")})
                        _meta = None
                        if purpose and purpose not in PURPOSE_SPECIFIC:
                            return self.send_json({"error": f"unsupported evidence purpose: {purpose}", "code": "UNSUPPORTED_PURPOSE"}, 422)
                        if purpose == "RCM_TAX_PAYMENT":
                            if ext != ".pdf" or not _validate_pdf_structure(raw):
                                return self.send_json({"error": "RCM payment evidence must be a structurally valid PDF document", "code": "RCM_EVIDENCE_INVALID"}, 422)
                            _meta, _err = _validate_rcm_payment_meta(c, jid, ikey, data)
                            if _err:
                                return self.send_json({"error": _err, "code": "RCM_EVIDENCE_INVALID"}, 422)
                        elif purpose:
                            if ext not in (".pdf", ".png", ".jpg", ".jpeg") or not _validate_document_structure(filename, raw):
                                return self.send_json({"error": "purpose-specific evidence must be a structurally valid PDF/PNG/JPG document", "code": "EVIDENCE_INVALID"}, 422)
                            _err = _validate_purpose_meta(c, jid, ikey, purpose, data)
                            if _err:
                                return self.send_json({"error": _err, "code": "EVIDENCE_INVALID"}, 422)
                            _meta = {k: data.get(k) for k in ("boe_no", "amount", "document_ref", "challan_ref", "payment_date",
                                                  "cancellation_order_date", "cancellation_effective_date", "revocation_order_date",
                                                  "filing_date", "acknowledgement", "fy_start", "date_value") if data.get(k) is not None}
                        doc = _store_evidence(c, firm, job["client_id"], jid, "", os.path.basename(filename),
                                              ctype, raw, actor, invoice_key=("|".join(ikey) if ikey else ""), purpose=purpose, meta=_meta, idem_key=idem_key or "")
                        invalidate_approval(c, firm, jid, actor, "job evidence uploaded after approval")
                        c.commit()
                        return self.send_json({"evidence_id": doc["id"], "sha256": doc["sha256"], "version": doc["version"]}, 201)
                    if len(parts) >= 6 and parts[5] == "verify":
                        doc = c.execute("SELECT * FROM evidence_documents WHERE id=? AND job_id=? AND firm_id=?",
                                        (parts[4], jid, firm)).fetchone()
                        if not doc:
                            return self.send_json({"error": "evidence document not found"}, 404)
                        if doc["uploaded_by"] == actor:
                            audit(c, firm, jid, actor, "evidence_verify_rejected_same_user", f"doc={doc['id']}")
                            c.commit()
                            return self.send_json({"error": "four-eyes: the uploader cannot verify job-level evidence", "code": "SAME_USER_VERIFICATION"}, 403)
                        path = os.path.join(DATA_DIR, doc["storage_path"])
                        try:
                            actual = hashlib.sha256(_read_bytes(path)).hexdigest()
                        except Exception:
                            return self.send_json({"error": "evidence file missing", "code": "EVIDENCE_MISSING"}, 422)
                        if actual != doc["sha256"]:
                            return self.send_json({"error": "evidence integrity check failed", "code": "EVIDENCE_INTEGRITY_FAILED"}, 422)
                        # integrity stage: any authorised non-uploader may verify bytes;
                        # substantive CA review is the separate substantive-verify action
                        # integrity stage only - substantive CA review is a separate endpoint (R8 WS3)
                        c.execute("UPDATE evidence_documents SET verified_by=?, verified_at=datetime('now') WHERE id=?", (actor, doc["id"]))
                        invalidate_approval(c, firm, jid, actor, "job evidence verified after approval")
                        audit(c, firm, jid, actor, "evidence_verified", f"doc={doc['id']} sha256={doc['sha256'][:16]} job_level=1")
                        c.commit()
                        return self.send_json({"verified": True, "evidence_id": doc["id"]})
                    if len(parts) >= 6 and parts[5] == "substantive-verify":
                        # R8 WS3 stage 3: CA-only substantive review with explicit attestation.
                        # Records WHAT the CA reviewed; never claims government-side authenticity.
                        if user["role"] != "ca":
                            return self.send_json({"error": "RCM substantive review requires a CA", "code": "CA_SUBSTANTIVE_VERIFICATION_REQUIRED"}, 403)
                        doc = c.execute("SELECT * FROM evidence_documents WHERE id=? AND job_id=? AND firm_id=?",
                                        (parts[4], jid, firm)).fetchone()
                        if not doc:
                            return self.send_json({"error": "evidence document not found"}, 404)
                        if doc["purpose"] not in PURPOSE_SPECIFIC:
                            return self.send_json({"error": "substantive review applies only to purpose-specific evidence (RCM/import/ISD)", "code": "WRONG_PURPOSE"}, 422)
                        if doc["uploaded_by"] == actor:
                            return self.send_json({"error": "four-eyes: the uploader cannot substantively review their own evidence", "code": "SAME_USER_VERIFICATION"}, 403)
                        if not doc["verified_at"] or not _evidence_doc_valid(c, doc):
                            return self.send_json({"error": "integrity verification must pass before substantive review", "code": "INTEGRITY_NOT_VERIFIED"}, 422)
                        attestation = str(data.get("attestation") or "").strip()
                        if len(attestation) < 10:
                            return self.send_json({"error": "explicit CA attestation (>=10 chars) recording what was reviewed is required", "code": "ATTESTATION_REQUIRED"}, 422)
                        _meta = json.loads(doc["meta_json"] or "{}")
                        _meta["substantive_review"] = {
                            "attestation": attestation,
                            "review_notes": str(data.get("review_notes") or ""),
                            "scope": "CA substantive review of document contents/metadata against the bound invoice; NOT government-side challan authenticity verification",
                            "reviewed_by": actor,
                            "reviewed_at": utcnow().strftime("%Y-%m-%d %H:%M:%S"),
                        }
                        c.execute("UPDATE evidence_documents SET substantive_verified_by=?, substantive_verified_at=datetime('now'), meta_json=? WHERE id=?",
                                  (actor, json.dumps(_meta), doc["id"]))
                        invalidate_approval(c, firm, jid, actor, "RCM substantive review after approval")
                        audit(c, firm, jid, actor, "rcm_substantive_review_recorded", f"doc={doc['id']} attestation_sha={sha256_hex(attestation)[:12]}")
                        c.commit()
                        return self.send_json({"substantive_verified": True, "evidence_id": doc["id"]})
                    return self.send_json({"error": "unknown evidence sub-action"}, 404)

                if action == "exceptions" and len(parts) >= 6:
                    eid, sub = parts[4], parts[5]
                    ex = c.execute("SELECT * FROM exceptions WHERE id=? AND job_id=? AND firm_id=?", (eid, jid, firm)).fetchone()
                    if not ex:
                        return self.send_json({"error": "exception not found"}, 404)
                    if sub == "upload-evidence":
                        if not check_permission(user, "upload_evidence", dict(ex)):
                            return self.send_json({"error": "permission denied", "code": "PERMISSION_DENIED"}, 403)
                        filename = data.get("filename") or ""
                        if not _safe_upload_filename(filename):
                            return self.send_json({"error": "unsafe filename (control characters or path separators rejected)"}, 422)
                        ext = os.path.splitext(filename)[1].lower()
                        if ext not in ATTACHMENT_ALLOWLIST:
                            return self.send_json({"error": f"attachment type rejected: {filename}"}, 422)
                        ctype = data.get("content_type") or ATTACHMENT_ALLOWLIST[ext]
                        if ctype != ATTACHMENT_ALLOWLIST[ext]:
                            return self.send_json({"error": "content-type mismatch for extension"}, 422)
                        try:
                            raw = base64.b64decode(data.get("content_base64") or "", validate=True)
                        except Exception:
                            return self.send_json({"error": "content_base64 is not valid base64"}, 422)
                        if len(raw) > ATTACHMENT_MAX_BYTES:
                            return self.send_json({"error": "evidence exceeds 5MB"}, 413)
                        if not raw:
                            return self.send_json({"error": "empty evidence"}, 422)
                        purpose = (data.get("purpose") or "").strip()
                        _meta = None
                        _ikey_exc = gst_engine.match_key({"supplier_gstin": ex["supplier_gstin"],
                                                          "invoice_no": ex["invoice_no"], "doc_type": ex["doc_type"]})
                        if purpose and purpose not in PURPOSE_SPECIFIC:
                            return self.send_json({"error": f"unsupported evidence purpose: {purpose}", "code": "UNSUPPORTED_PURPOSE"}, 422)
                        if purpose == "RCM_TAX_PAYMENT":
                            if ext != ".pdf" or not _validate_pdf_structure(raw):
                                return self.send_json({"error": "RCM payment evidence must be a structurally valid PDF document", "code": "RCM_EVIDENCE_INVALID"}, 422)
                            _meta, _err = _validate_rcm_payment_meta(c, jid, _ikey_exc, data)
                            if _err:
                                return self.send_json({"error": _err, "code": "RCM_EVIDENCE_INVALID"}, 422)
                        elif purpose:
                            if ext not in (".pdf", ".png", ".jpg", ".jpeg") or not _validate_document_structure(filename, raw):
                                return self.send_json({"error": "purpose-specific evidence must be a structurally valid PDF/PNG/JPG document", "code": "EVIDENCE_INVALID"}, 422)
                            _err = _validate_purpose_meta(c, jid, _ikey_exc, purpose, data)
                            if _err:
                                return self.send_json({"error": _err, "code": "EVIDENCE_INVALID"}, 422)
                            _meta = {k: data.get(k) for k in ("boe_no", "amount", "document_ref", "challan_ref", "payment_date",
                                                  "cancellation_order_date", "cancellation_effective_date", "revocation_order_date",
                                                  "filing_date", "acknowledgement", "fy_start", "date_value") if data.get(k) is not None}
                        doc = _store_evidence(c, firm, job["client_id"], jid, eid, os.path.basename(filename), ctype, raw, actor,
                                              invoice_key="|".join(_ikey_exc), purpose=purpose, meta=_meta, idem_key=idem_key or "")
                        invalidate_approval(c, firm, jid, actor, "evidence uploaded after approval")
                        c.commit()
                        return self.send_json({"evidence_id": doc["id"], "sha256": doc["sha256"], "version": doc["version"]}, 201)
                    if sub == "verify-evidence":
                        if not check_permission(user, "verify_evidence", dict(ex)):
                            audit(c, firm, jid, actor, "evidence_verify_rejected_permission", f"exception={eid} owner={ex['owner']}")
                            c.commit()
                            return self.send_json({"error": "CA-owned exceptions can only be verified by a CA", "code": "PERMISSION_DENIED"}, 403)
                        doc = c.execute("SELECT * FROM evidence_documents WHERE id=? AND exception_id=? AND firm_id=?",
                                        (data.get("evidence_id"), eid, firm)).fetchone()
                        if not doc:
                            return self.send_json({"error": "evidence document not found for this exception"}, 404)
                        # R5 four-eyes: uploader != verifier for designated high-risk types;
                        # CA-only categories require a CA verifier. Integrity ≠ substantive approval.
                        if ex["type"] in FOUR_EYES_TYPES and doc["uploaded_by"] == actor:
                            audit(c, firm, jid, actor, "evidence_verify_rejected_same_user", f"exception={eid} type={ex['type']}")
                            c.commit()
                            return self.send_json({"error": "four-eyes: the uploader cannot verify high-risk evidence", "code": "SAME_USER_VERIFICATION"}, 403)
                        if ex["type"] in CA_ONLY_VERIFY_TYPES and user["role"] != "ca":
                            return self.send_json({"error": "this evidence category requires CA verification", "code": "PERMISSION_DENIED"}, 403)
                        # integrity stage: any authorised non-uploader may verify bytes;
                        # substantive CA review is the separate substantive-verify action
                        # integrity re-check at verification time
                        path = os.path.join(DATA_DIR, doc["storage_path"])
                        try:
                            actual = hashlib.sha256(_read_bytes(path)).hexdigest()
                        except Exception:
                            return self.send_json({"error": "evidence file missing/unreadable", "code": "EVIDENCE_MISSING"}, 422)
                        if actual != doc["sha256"]:
                            audit(c, firm, jid, actor, "evidence_integrity_failed", f"doc={doc['id']}")
                            c.commit()
                            return self.send_json({"error": "evidence integrity check failed (hash mismatch)", "code": "EVIDENCE_INTEGRITY_FAILED"}, 422)
                        # integrity stage only - substantive CA review is a separate endpoint (R8 WS3)
                        c.execute("UPDATE evidence_documents SET verified_by=?, verified_at=datetime('now') WHERE id=?", (actor, doc["id"]))
                        invalidate_approval(c, firm, jid, actor, "evidence verified after approval")
                        audit(c, firm, jid, actor, "evidence_verified", f"doc={doc['id']} sha256={doc['sha256'][:16]}")
                        c.commit()
                        return self.send_json({"verified": True, "evidence_id": doc["id"]})
                    return self.send_json({"error": "unknown exception sub-action"}, 404)

                if action == "resolve-exception":
                    eid = parts[4] if len(parts) > 4 else data.get("exception_id")
                    ex = c.execute("SELECT * FROM exceptions WHERE id=? AND job_id=?", (eid, jid)).fetchone()
                    if not ex or ex["status"] not in ("open", "awaiting_verification"):
                        return self.send_json({"error": "exception not found/open"}, 404)
                    ex = dict(ex)
                    if not check_permission(user, "resolve_exception", ex):
                        audit(c, firm, jid, actor, "exception_resolve_rejected_permission", f"exception={eid} owner={ex['owner']}")
                        c.commit()
                        return self.send_json({"error": "CA-owned exceptions can only be resolved by a CA", "code": "PERMISSION_DENIED"}, 403)
                    note = data.get("note", "")
                    if not note:
                        return self.send_json({"error": "resolution_note required"}, 422)
                    # R7: collision resolution must identify the EXACT raw invoice authorised
                    resolved_raw = ""
                    if ex["type"] == "INVOICE_NORM_COLLISION":
                        resolved_raw = str(data.get("resolved_raw_invoice") or "").strip()
                        if not resolved_raw:
                            return self.send_json({"error": "resolved_raw_invoice is required to resolve a normalisation collision (exact raw invoice authorised)", "code": "RESOLVED_RAW_INVOICE_REQUIRED"}, 422)
                        _norm = gst_engine.normalize_invoice_no(ex["invoice_no"])
                        _ex_gstin = (ex["supplier_gstin"] or "").strip().upper()
                        _raws = {(r["invoice_no"] or "").strip() for r in c.execute(
                            "SELECT invoice_no,supplier_gstin,doc_type FROM invoices WHERE job_id=? AND source='books'", (jid,))
                            if gst_engine.normalize_invoice_no(r["invoice_no"]) == _norm
                            and (r["supplier_gstin"] or "").strip().upper() == _ex_gstin
                            and (r["doc_type"] or "INV") == ex["doc_type"]}
                        if resolved_raw not in _raws:
                            return self.send_json({"error": f"resolved_raw_invoice {resolved_raw!r} is not in the collision group {_raws}", "code": "RAW_INVOICE_NOT_IN_COLLISION_GROUP"}, 422)
                    # R3 real evidence: blocking resolutions require a VERIFIED evidence
                    # document bound to this exception. A non-empty string is not proof.
                    evidence_id = data.get("evidence_id") or ""
                    evidence_ref = ""
                    if evidence_id:
                        doc = c.execute("SELECT * FROM evidence_documents WHERE id=? AND exception_id=? AND firm_id=?",
                                        (evidence_id, eid, firm)).fetchone()
                        if not doc:
                            return self.send_json({"error": "evidence_id not found for this exception", "code": "EVIDENCE_REQUIRED"}, 422)
                        if not _evidence_doc_valid(c, doc):
                            return self.send_json({"error": "evidence document is not currently valid (unverified, missing or hash mismatch)", "code": "EVIDENCE_UNVERIFIED"}, 422)
                        evidence_ref = f"evidence-doc:{doc['id']} sha256:{doc['sha256']}"
                    elif ex["blocks_filing"]:
                        return self.send_json({"error": "a verified evidence document (evidence_id) is required to resolve a blocking financial exception",
                                               "code": "EVIDENCE_REQUIRED"}, 422)
                    invalidate_approval(c, firm, jid, actor, "exception resolved after approval")
                    c.execute("UPDATE exceptions SET status='resolved', resolution_note=?, evidence_ref=?, evidence_id=?, resolved_by=?,"
                              " resolved_raw_invoice=?, resolved_at=datetime('now'), updated_at=datetime('now') WHERE id=?",
                              (note, evidence_ref, evidence_id, actor, resolved_raw, eid))
                    c.execute("UPDATE jobs SET human_interventions=human_interventions+1 WHERE id=?", (jid,))
                    remaining_block = c.execute(f"SELECT COUNT(*) n FROM exceptions WHERE job_id=? AND status IN {OPEN_EXC} AND blocks_filing=1", (jid,)).fetchone()["n"]
                    if remaining_block == 0 and self.new_status(c, jid) in ("exceptions_open", "awaiting_verification"):
                        try_transition(c, firm, jid, "awaiting_review", actor, "exception_resolved")
                    audit(c, firm, jid, actor, "exception_resolved", f"{note} | evidence={evidence_ref}")
                    c.commit()
                    return self.send_json({"resolved": True, "status": self.new_status(c, jid)})

                if action == "timing":
                    kind = data.get("kind") or "staff_work"
                    event = data.get("event") or ""
                    if kind not in ("staff_work", "ca_review", "client_wait") or event not in ("start", "stop"):
                        return self.send_json({"error": "kind in staff_work|ca_review|client_wait and event in start|stop"}, 422)
                    c.execute("INSERT INTO timing_events VALUES(?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), firm, jid, actor, kind, event,
                               utcnow().strftime("%Y-%m-%d %H:%M:%S.%f")))
                    audit(c, firm, jid, actor, "timing_event", f"{kind}:{event}")
                    c.commit()
                    return self.send_json({"recorded": True, "kind": kind, "event": event})

                if action == "ai":
                    # bounded AI endpoint: explain only - cannot resolve/approve/file (no such tools exist)
                    if not check_permission(user, "investigate"):
                        return self.send_json({"error": "permission denied", "code": "PERMISSION_DENIED"}, 403)
                    sub = parts[4] if len(parts) > 4 else ""
                    if sub != "explain":
                        return self.send_json({"error": "unknown AI action"}, 404)
                    ex = c.execute("SELECT * FROM exceptions WHERE id=? AND job_id=? AND firm_id=?",
                                   (data.get("exception_id"), jid, firm)).fetchone()
                    if not ex:
                        return self.send_json({"error": "exception not found"}, 404)
                    out = AI_WORKER.execute_tool("explain_exception", {"exception": dict(ex)})
                    if out.get("accepted"):
                        bad = _validate_ai_citations(c, firm, job, out.get("citations") or [])
                        if bad:
                            out = {**out, "accepted": False, "needs_human_review": True,
                                   "rejection_reason": f"citation_unresolved:{bad}"}
                    c.execute("INSERT INTO ai_decisions VALUES(?,?,?,?,?,?,?,?,?,datetime('now'))",
                              (str(uuid.uuid4()), firm, jid, "explain_exception", out.get("provider", ""),
                               sha256_hex(f"{ex['fingerprint']}|{ex['evidence']}"), json.dumps(out),
                               float(out.get("confidence") or 0), 1 if out.get("accepted") else 0))
                    audit(c, firm, jid, actor, "ai_explain_requested",
                          f"exception={ex['id']} accepted={out.get('accepted')} conf={out.get('confidence')}")
                    c.commit()
                    return self.send_json({"ai": out})

                if action == "approve":
                    if user["role"] != "ca":
                        audit(c, firm, jid, actor, "approval_rejected_non_ca", "")
                        c.commit()
                        return self.send_json({"error": "Only the CA reviewer can approve a filing package"}, 403)
                    # serialize approvals: concurrent approvers queue on the write lock,
                    # then re-read status so exactly one wins (D-19 concurrency test)
                    if not c.in_transaction:
                        c.execute("BEGIN IMMEDIATE")
                    job = dict(job_or_none(c, user, jid))
                    if job["status"] not in ("awaiting_review", "exceptions_open", "reconciled", "awaiting_verification"):
                        c.rollback()
                        return self.send_json({"error": f"Cannot approve from status {job['status']}", "code": "ILLEGAL_TRANSITION"}, 409)
                    if not c.execute("SELECT summary FROM summaries WHERE job_id=?", (jid,)).fetchone():
                        c.rollback()
                        return self.send_json({"error": "No successful reconciliation exists for this job", "code": "NO_RECONCILIATION"}, 409)
                    # R9 WS1: re-evaluate eligibility + evidence NOW, inside the same
                    # serialized transaction that will create the approval snapshot.
                    try:
                        _run_reconciliation(c, firm, jid, actor)
                    except Exception as ex:
                        c.rollback()
                        audit(c, firm, jid, actor, "approval_rerun_failed", str(ex)[:200]); c.commit()
                        return self.send_json({"error": "reconciliation re-evaluation failed at approval", "detail": str(ex)[:200]}, 500)
                    job = dict(job_or_none(c, user, jid))
                    _invalid_ev = _invalid_verified_evidence(c, firm, jid)
                    if _invalid_ev:
                        audit(c, firm, jid, actor, "approval_rejected_evidence_invalid", f"invalid={_invalid_ev}")
                        c.commit()
                        return self.send_json({"error": "evidence supporting this package is missing/altered/unverified at approval time",
                                               "code": "EVIDENCE_INVALID_AT_APPROVAL", "invalid_evidence": _invalid_ev}, 409)
                    open_excs = [dict(r) for r in c.execute(
                        f"SELECT * FROM exceptions WHERE job_id=? AND status IN {OPEN_EXC}", (jid,))]
                    hard = [e for e in open_excs if e["type"] in HARD_BLOCKERS]
                    soft_blocking = [e for e in open_excs if e["blocks_filing"] and e["type"] not in HARD_BLOCKERS]
                    if hard:
                        audit(c, firm, jid, actor, "approval_rejected_hard_blockers", ",".join(sorted({e['type'] for e in hard})))
                        c.commit()
                        return self.send_json({"error": "Hard compliance blockers are open and can never be overridden; resolve with evidence.",
                                               "code": "HARD_BLOCKERS", "blocking": len(hard),
                                               "hard_blockers": sorted({e['type'] for e in hard})}, 409)
                    if soft_blocking and not data.get("override"):
                        audit(c, firm, jid, actor, "approval_rejected_blocking", f"{len(soft_blocking)} soft blocking")
                        c.commit()
                        return self.send_json({"error": f"{len(soft_blocking)} blocking exception(s) open. Resolve them or approve with override=true and a recorded note.",
                                               "blocking": len(soft_blocking)}, 409)
                    if soft_blocking and data.get("override") and not (data.get("note") or "").strip():
                        return self.send_json({"error": "override requires a recorded note"}, 422)
                    # immutable snapshot bound to the exact package + data version
                    fresh = job
                    detail_s = c.execute("SELECT summary FROM summaries WHERE job_id=?", (jid,)).fetchone()
                    snap_summary = json.loads(detail_s["summary"]) if detail_s else {}
                    data_hash_now = _data_hash(c, jid)
                    c.execute("UPDATE jobs SET data_hash=? WHERE id=?", (data_hash_now, jid))
                    fresh["data_hash"] = data_hash_now
                    pk_hash = compute_package_hash(c, firm, fresh)
                    c.execute("INSERT INTO approvals(id,firm_id,job_id,package_hash,data_hash,summary_snapshot,approved_by,note,override_used,invalidated_at,idem_key,created_at)"
                              " VALUES(?,?,?,?,?,?,?,?,?,NULL,?,datetime('now'))",
                              (str(uuid.uuid4()), firm, jid, pk_hash, data_hash_now,
                               json.dumps(snap_summary), actor, data.get("note", ""), 1 if data.get("override") else 0,
                               _IDEM_CTX.get("")))
                    apply_transition(c, firm, jid, "approved", actor, "approve")
                    c.execute("UPDATE jobs SET approved_by=?, approved_at=datetime('now'),"
                              " human_interventions=human_interventions+1 WHERE id=?", (actor, jid))
                    audit(c, firm, jid, actor, "ca_approved" + ("_WITH_OVERRIDE" if data.get("override") else ""),
                          f"package_hash={pk_hash[:16]} note={data.get('note','')}")
                    c.commit()
                    return self.send_json({"approved": True, "status": "approved", "package_hash": pk_hash,
                                           "blocking_overridden": len(soft_blocking)})

                if action == "record-filing":
                    if user["role"] != "ca":
                        return self.send_json({"error": "Only the CA reviewer may record a filing acknowledgement"}, 403)
                    if job["status"] != "approved":
                        return self.send_json({"error": "Filing can only be recorded after CA approval", "code": "ILLEGAL_TRANSITION"}, 409)
                    ack = (data.get("acknowledgement") or "").strip()
                    if not ack:
                        return self.send_json({"error": "acknowledgement required - record the reference issued after the authorised filing process"}, 422)
                    approval = c.execute("SELECT * FROM approvals WHERE job_id=? AND firm_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1", (jid, firm)).fetchone()
                    if not approval or approval["invalidated_at"]:
                        return self.send_json({"error": "approval snapshot missing/invalidated; re-approval required", "code": "APPROVAL_INVALIDATED"}, 409)
                    _invalid_ev = _invalid_verified_evidence(c, firm, jid)
                    # R10 corrective §2/§3: ALWAYS re-evaluate at the ACTUAL filing date
                    # before committing. A user-entered filing_date is NEVER accepted
                    # at face value: it is used only when bound to a verified filing
                    # receipt (FILING_RECEIPT evidence: integrity-verified AND CA
                    # substantively reviewed, meta filing_date + acknowledgement
                    # matching this filing). Otherwise the system recording date
                    # (today IST) is used and the unverified date is ignored/audited —
                    # a backdated entry cannot move evaluation before a cutoff.
                    # Approval used the intended due date; a filing after a statutory
                    # cutoff must drop affected ITC to ₹0, invalidate approval and
                    # reopen the job — never record the filing on stale amounts.
                    _filing_date = _today_ist().isoformat()
                    _filing_basis = "recorded_today_system_date"
                    _supplied_date = str(data.get("filing_date") or "").strip()
                    if _supplied_date:
                        _receipt_ok = False
                        _rid = str(data.get("filing_receipt_evidence_id") or "")
                        _rdoc = c.execute("SELECT * FROM evidence_documents WHERE id=? AND job_id=? AND firm_id=?",
                                          (_rid, jid, firm)).fetchone() if _rid else None
                        if _rdoc and _rdoc["purpose"] == "FILING_RECEIPT" and _evidence_doc_valid(c, _rdoc) \
                                and _rdoc["substantive_verified_at"]:
                            try:
                                _rmeta = json.loads(_rdoc["meta_json"] or "{}")
                            except Exception:
                                _rmeta = {}
                            if _rmeta.get("filing_date") == _supplied_date and _rmeta.get("acknowledgement") == ack:
                                _receipt_ok = True
                        if _receipt_ok:
                            _filing_date = _supplied_date
                            _filing_basis = "verified_filing_receipt"
                        else:
                            audit(c, firm, jid, actor, "filing_date_unverified_ignored",
                                  f"supplied={_supplied_date} receipt_valid={_receipt_ok}")
                    try:
                        _snap_summary = json.loads(approval["summary_snapshot"] or "{}")
                    except Exception:
                        _snap_summary = {}
                    _before_snap = _eligibility_snapshot(c, jid)
                    try:
                        _run_reconciliation(c, firm, jid, actor, return_filing_date=_filing_date,
                                            filing_date_basis=_filing_basis)
                    except Exception as _rex:
                        c.rollback()
                        audit(c, firm, jid, actor, "filing_reconciliation_rerun_failed", str(_rex)[:200])
                        c.commit()
                        return self.send_json({"error": "reconciliation re-evaluation failed at filing", "detail": str(_rex)[:200]}, 500)
                    _new_srow = c.execute("SELECT summary FROM summaries WHERE job_id=?", (jid,)).fetchone()
                    try:
                        _new_summary = json.loads(_new_srow["summary"]) if _new_srow else {}
                    except Exception:
                        _new_summary = {}
                    # Invoice-level comparison (corrective §4): ANY invoice whose
                    # deadline/basis/exception/blockers/claim-ready changed drifts,
                    # even if the aggregate total coincidentally stays the same.
                    _after_snap = _eligibility_snapshot(c, jid)
                    _changed_keys = sorted(k for k in set(_before_snap) | set(_after_snap)
                                           if _before_snap.get(k) != _after_snap.get(k))
                    _cutoff_drift = bool(_changed_keys)
                    if _invalid_ev or _cutoff_drift:
                        c.execute("UPDATE approvals SET invalidated_at=datetime('now') WHERE id=?", (approval["id"],))
                        try_transition(c, firm, jid, "awaiting_review", actor,
                                       "evidence_invalid_at_filing" if _invalid_ev else "filing_cutoff_evaluation")
                        if _invalid_ev:
                            audit(c, firm, jid, actor, "approval_invalidated", f"evidence invalid at filing: {_invalid_ev}")
                            audit(c, firm, jid, actor, "filing_rejected_evidence_invalid", f"invalid={_invalid_ev}")
                            c.commit()
                            return self.send_json({"error": "evidence supporting the approved package is missing/altered at filing time; approval invalidated and reconciliation refreshed",
                                                "code": "EVIDENCE_INVALID_AT_FILING", "invalid_evidence": _invalid_ev}, 409)
                        audit(c, firm, jid, actor, "approval_invalidated",
                              f"actual filing date {_filing_date} ({_filing_basis}) beyond a Section 16 cutoff: claim_ready {_snap_summary.get('claim_ready_amount')} -> {_new_summary.get('claim_ready_amount')}; changed_invoices={len(_changed_keys)} e.g. {_changed_keys[:3]}")
                        # Persist the actual evaluation date so reapproval evaluates
                        # at the SAME actual date (no intended-date restoration loop):
                        # the CA can then approve the reduced claim and file it.
                        c.execute("UPDATE jobs SET filing_evaluation_date=?, filing_evaluation_basis=? WHERE id=?",
                                  (_filing_date, _filing_basis, jid))
                        audit(c, firm, jid, actor, "filing_rejected_cutoff_passed", f"filing_date={_filing_date} basis={_filing_basis} changed={len(_changed_keys)}")
                        c.commit()
                        return self.send_json({"error": "actual filing date is beyond a Section 16 statutory cutoff for approved ITC; approval invalidated and reconciliation refreshed at the filing date",
                                                "code": "FILING_DATE_CUTOFF_PASSED", "filing_date": _filing_date,
                                                "claim_ready_amount": _new_summary.get("claim_ready_amount")}, 409)
                    current_hash = compute_package_hash(c, firm, dict(job))
                    if current_hash != approval["package_hash"]:
                        return self.send_json({"error": "data changed since approval (package hash mismatch); re-approval required",
                                               "code": "APPROVAL_STALE"}, 409)
                    apply_transition(c, firm, jid, "filed", actor, "record-filing")
                    c.execute("UPDATE jobs SET filing_ack=? WHERE id=?", (ack, jid))
                    audit(c, firm, jid, actor, "filing_acknowledgement_recorded", ack)
                    c.commit()
                    return self.send_json({"filed_recorded": True, "acknowledgement": ack, "status": "filed",
                                           "note": "Acknowledgement recorded; this does not by itself prove portal submission."})

                if action == "close":
                    if job["status"] != "filed":
                        return self.send_json({"error": "Close only after filing is recorded"}, 409)
                    apply_transition(c, firm, jid, "closed", actor, "close")
                    audit(c, firm, jid, actor, "job_closed", "")
                    c.commit()
                    return self.send_json({"closed": True, "status": "closed"})
            return self.send_json({"error": "not found"}, 404)
        except FencingLost:
            # Fenced worker (F-2): side effects were rolled back at commit; the
            # newer claim owner is the only one that may commit. 409 for retry.
            try:
                c.rollback()
            except Exception:
                pass
            return self.send_json({"error": "idempotency lease lost to a newer claim; no side effects committed, safe to retry",
                                    "code": "IDEMPOTENCY_FENCED_OUT"}, 409)
        finally:
            _hb = getattr(self, "_idem_hb_stop", None)
            if _hb is not None:
                _hb.set()
                self._idem_hb_stop = None
            _ctx_tok = getattr(self, "_idem_ctx_token", None)
            if _ctx_tok is not None:
                try:
                    _IDEM_CTX.reset(_ctx_tok)
                except Exception:
                    pass
                self._idem_ctx_token = None
            if getattr(self, "_idem_spec", None) and getattr(self, "_captured", None) and not getattr(self, "_idem_replay", False):
                # The placeholder claim already prevents any re-execution; record the
                # completed response into it (retried on transient locks). Ultimate
                # persistence failure is AUDITED explicitly, never silent (corrective §13).
                # Fenced workers (heartbeat lost ownership) never overwrite receipts (§2).
                firm_id, key, endpoint, req_hash, claim_token = self._idem_spec
                code, obj = self._captured
                _hb_state = getattr(self, "_idem_hb_state", {}) or {}
                if _hb_state.get("lost"):
                    try:
                        audit(c, firm_id, None, "system:idempotency", "idempotency_fenced_out",
                              f"endpoint={endpoint} key={key} heartbeat_lost=1 completion_refused=1")
                        c.commit()
                    except Exception:
                        pass
                elif not _idem_complete(c, firm_id, key, endpoint, req_hash, json.dumps(obj), claim_token=claim_token):
                    try:
                        audit(c, firm_id, None, "system:idempotency", "idempotency_persistence_failed",
                              f"endpoint={endpoint} key={key} placeholder_prevents_reexecution=1")
                        c.commit()
                    except Exception:
                        pass
            c.close()

    def _reset_request(self, c, data):
        """Always returns the same generic response (no account enumeration).
        In production the token is delivered via the firm's email provider;
        RESET_TOKEN_EXPOSED_FOR_TESTS must never be enabled outside tests."""
        email = (data.get("email") or "").strip().lower()
        ip = self.client_address[0] if self.client_address else ""
        u = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        token = None
        if u:
            # R10 §9: bounded rolling-window limits by account and IP; generic response
            # is unchanged either way (no enumeration oracle), throttling is audited.
            # Gate 2/3 regression hardening: BEGIN IMMEDIATE BEFORE the cap counts
            # serializes count-check + issuance/audit across connections — parallel
            # handlers can no longer all read _acct<3 from one snapshot and bypass
            # the cap (observed flake: 20 parallel requests, zero throttle audits).
            if not c.in_transaction:
                c.execute("BEGIN IMMEDIATE")
            _win_start = (utcnow() - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
            _acct = c.execute("SELECT COUNT(*) n FROM password_resets pr JOIN users uu ON uu.id=pr.user_id "
                              "WHERE uu.email=? AND pr.created_at>=?", (email, _win_start)).fetchone()["n"]
            _ipn = c.execute("SELECT COUNT(*) n FROM password_resets WHERE ip=? AND created_at>=?", (ip, _win_start)).fetchone()["n"] if ip else 0
            if _acct >= 3 or _ipn >= 10:
                # One throttle audit row per account per rolling window (F-8):
                # repeated suppressed requests are counted in the detail, not
                # written as one audit row each (log-flood amplification).
                # (already under BEGIN IMMEDIATE from above: check+audit serialized)
                _prior = c.execute("SELECT COUNT(*) n FROM audit_log WHERE action='password_reset_throttled' AND actor=? AND created_at>=?",
                                   (email, _win_start)).fetchone()["n"]
                if _prior == 0:
                    audit(c, u["firm_id"], None, email, "password_reset_throttled",
                          f"account={_acct} ip={_ipn} suppressed_in_window>={_acct + _ipn}")
                c.commit()
            else:
                # R10 corrective §5: decide deliverability BEFORE creating any token.
                # A token is created only when its delivery can be queued in the same
                # transaction (outbox has capacity AND an encryption key is configured,
                # or test exposure is on); otherwise no token exists to supersede an
                # earlier emailed one without being delivered itself (fail closed,
                # generic response unchanged, attempt audited).
                _queued = c.execute("SELECT COUNT(*) n FROM communications WHERE to_addr=? AND status='queued' AND subject LIKE '%password reset%'", (email,)).fetchone()["n"]
                _candidate = secrets.token_urlsafe(32)
                _enc_body = _encrypt_reset_payload(_candidate)
                _test_exposed = bool(RESET_TOKEN_EXPOSED_FOR_TESTS)
                # Genuinely deliverable or no token (corrective §6): encryption key
                # alone is not enough — a usable email provider (URL + secret, and
                # HTTPS in production) must exist before issuing/superseding a token.
                _prov_url = PROVIDER_URLS.get("email", "")
                _provider_ok = bool(_prov_url and PROVIDER_SECRET and _provider_deliverable(_prov_url))
                _can_deliver = (_enc_body is not None and _provider_ok) or _test_exposed
                if _queued >= 3 or not _can_deliver:
                    audit(c, u["firm_id"], None, email, "password_reset_throttled",
                          f"outbox_capacity={_queued} delivery_configured={_enc_body is not None} (no token created)")
                    c.commit()
                else:
                    token = _candidate
                    expires = (utcnow() + timedelta(minutes=RESET_TOKEN_TTL_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
                    # cap active tokens at 3 per user (supersede the oldest beyond the cap)
                    _active = [r["token_hash"] for r in c.execute(
                        "SELECT token_hash FROM password_resets WHERE user_id=? AND used_at='' AND expires_at>=datetime('now') ORDER BY created_at DESC", (u["id"],))]
                    for _old in _active[2:]:
                        c.execute("UPDATE password_resets SET used_at=datetime('now') WHERE token_hash=?", (_old,))
                    c.execute("INSERT INTO password_resets(token_hash,user_id,expires_at,used_at,ip,created_at) VALUES(?,?,?,?,?,datetime('now'))",
                              (sha256_hex(token), u["id"], expires, "", ip))
                    _body = _enc_body or ("A password reset was requested for this account. Use the secure reset link issued through your firm's configured channel within {} minutes. (Raw tokens are never stored in the outbox.)".format(RESET_TOKEN_TTL_MINUTES))
                    c.execute("INSERT INTO communications(id,firm_id,job_id,channel,to_addr,subject,body,status,event_id,direction,attempts,msg_type,created_at)"
                              " VALUES(?,?,?,?,?,?,?,?,?,'out',0,'password_reset',datetime('now'))",
                              (str(uuid.uuid4()), u["firm_id"], "", "email", email, "GST Close Associate password reset",
                               _body, "queued", f"pwreset:{sha256_hex(token)[:16]}"))
                    audit(c, u["firm_id"], None, email, "password_reset_requested", "queued email outbox (token hash only at rest)")
                    c.commit()
        resp = {"sent": True, "message": "If an account exists for that email, a reset link has been issued."}
        if token and RESET_TOKEN_EXPOSED_FOR_TESTS:
            resp["reset_token_demo"] = token
        return self.send_json(resp)

    def _reset_confirm(self, c, data):
        token = data.get("token") or ""
        pw = data.get("password") or ""
        row = c.execute("SELECT * FROM password_resets WHERE token_hash=?", (sha256_hex(token),)).fetchone()
        if not row or row["used_at"] or row["expires_at"] < utcnow().strftime("%Y-%m-%d %H:%M:%S"):
            return self.send_json({"error": "reset token invalid, expired, or already used"}, 400)
        _u = c.execute("SELECT email,firm_id,role FROM users WHERE id=?", (row["user_id"],)).fetchone()
        _min_len = 12 if (_u and _u["role"] == "ca") else 8  # one shared role-aware policy (R10 §9)
        if len(pw) < _min_len:
            return self.send_json({"error": f"password must be at least {_min_len} characters"}, 422)
        c.execute("UPDATE password_resets SET used_at=datetime('now') WHERE token_hash=?", (sha256_hex(token),))
        c.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(pw), row["user_id"]))
        c.execute("DELETE FROM sessions WHERE user_id=?", (row["user_id"],))  # revoke all sessions
        # purge/redact any token-bearing outbox payload for this token
        c.execute("UPDATE communications SET body='[redacted after use]' WHERE event_id=?", (f"pwreset:{sha256_hex(token)[:16]}",))
        u = _u
        audit(c, u["firm_id"] if u else "auth-unknown", None, u["email"] if u else "", "password_reset_completed", "token purged from outbox")
        c.commit()
        return self.send_json({"reset": True})

    def _process_queue(self, c, user, data):
        """API-triggered dispatch (manual path). The scheduler worker calls the
        same process_communications core automatically (corrective §8)."""
        result = process_communications(c, user["firm_id"], f"{user['name']} <{user['email']}>",
                                        limit=min(int(data.get("limit") or 10), 50), access_user=user)
        return self.send_json(result)

    def _resolve_webhook_secret(self, c, firm_id):
        """Credential resolution (R10 corrective §6):
        - Firm row present & active  -> that firm's secret (only credential).
        - Firm row present & REVOKED -> tombstone: NO credential at all; the
          global secret must never resurrect a revoked firm.
        - No firm row (legacy, never migrated) -> global env secret in
          non-production only; in production there is NO fallback (firms must
          be migrated to per-firm credentials first)."""
        if firm_id:
            row = c.execute("SELECT secret_text, revoked_at FROM firm_webhook_secrets WHERE firm_id=?", (firm_id,)).fetchone()
            if row:
                return "" if row["revoked_at"] else _decrypt_webhook_secret(row["secret_text"])
        if _is_production_mode():
            return ""
        return WEBHOOK_SECRET

    def _webhook_signature_ok(self, c, firm_id=""):
        secret = self._resolve_webhook_secret(c, firm_id)
        if not secret:
            return False
        sig = self.headers.get("X-Webhook-Signature", "")
        expected = hmac.new(secret.encode(), self._raw_body or b"", hashlib.sha256).hexdigest()
        return bool(sig) and secrets.compare_digest(sig, expected)

    def _webhook_claim(self, c, provider, firm_id, event_id, callback_type):
        """R10 §14 + corrective §9: atomic exact-equality dedupe claim. ONLY a
        unique-constraint conflict means 'duplicate' (False). Transient DB locks
        are retried briefly; any other failure raises WebhookClaimUnavailable so
        the caller returns 503 and the provider can safely retry — a genuine
        event is never silently dropped as a false duplicate."""
        for _attempt in range(5):
            try:
                c.execute("INSERT INTO webhook_events(provider,firm_id,event_id,callback_type,created_at)"
                          " VALUES(?,?,?,?,datetime('now'))", (provider or "webhook", firm_id or "", str(event_id), callback_type))
                return True
            except sqlite3.IntegrityError as ex:
                if "UNIQUE" in str(ex).upper():
                    return False
                raise WebhookClaimUnavailable(str(ex))
            except sqlite3.OperationalError:
                try:
                    c.rollback()
                except Exception:
                    pass
                if _attempt < 4:
                    time.sleep(0.1 * (_attempt + 1))
        raise WebhookClaimUnavailable("dedupe store busy after retries")

    def _webhook_delivery(self, c, data):
        """Provider delivery-status callback (HMAC-verified against the
        per-firm secret resolved from the communication itself - the body
        firm_id is never trusted as the tenant selector; R10 §13/§14)."""
        event_id = str(data.get("event_id") or "")
        comm_id = data.get("comm_id") or ""
        status = str(data.get("status") or "").lower()
        if not event_id or not comm_id or status not in ("delivered", "failed"):
            return self.send_json({"error": "event_id, comm_id, status(delivered|failed) required"}, 422)
        comm = c.execute("SELECT * FROM communications WHERE id=?", (comm_id,)).fetchone()
        if not comm:
            return self.send_json({"error": "communication not found"}, 404)
        firm_id = comm["firm_id"]  # tenant derived from the stored record, not the body
        if data.get("firm_id") and data["firm_id"] != firm_id:
            audit(c, firm_id, comm["job_id"], "provider-webhook", "webhook_tenant_mismatch", "delivery body firm_id != comm firm")
            c.commit()
            return self.send_json({"error": "firm_id does not match the communication's firm"}, 422)
        if not self._resolve_webhook_secret(c, firm_id):
            return self.send_json({"error": "webhook not configured"}, 503)
        if not self._webhook_signature_ok(c, firm_id):
            audit(c, "webhook", None, "provider-webhook", "webhook_signature_failed", "delivery")
            c.commit()
            return self.send_json({"error": "invalid webhook signature"}, 401)
        try:
            _claimed = self._webhook_claim(c, str(data.get("provider") or "delivery"), firm_id, event_id, "delivery_callback")
        except WebhookClaimUnavailable as _ex:
            try:
                audit(c, firm_id, comm["job_id"], "provider-webhook", "webhook_claim_unavailable", f"delivery {_ex}")
                c.commit()
            except Exception:
                pass  # store is locked/busy by definition here; the 503 below is the signal
            return self.send_json({"error": "temporary dedupe-store failure; safe to retry", "code": "WEBHOOK_CLAIM_UNAVAILABLE"}, 503)
        if not _claimed:
            return self.send_json({"duplicate_event": True})
        if status == "delivered":
            c.execute("UPDATE communications SET status='delivered', last_error='' WHERE id=?", (comm_id,))
            if comm["job_id"]:
                try_transition(c, firm_id, comm["job_id"], "awaiting_client", "system:comms", "comm_delivered_callback")
        else:
            attempts = (comm["attempts"] or 0) + 1
            new_status = "dead_letter" if attempts >= COMMS_MAX_ATTEMPTS else "failed"
            c.execute("UPDATE communications SET status=?, attempts=?, last_error=? WHERE id=?",
                      (new_status, attempts, "provider reported failure", comm_id))
        audit(c, firm_id, comm["job_id"], "provider-webhook", "comm_delivery_callback",
              f"cb:{event_id} comm={comm_id} status={status}")
        c.commit()
        return self.send_json({"processed": True, "status": status})

    def _webhook_inbound(self, c, data):
        """Provider inbound webhook: HMAC-verified with the secret of the firm
        that OWNS the job (looked up server-side; body firm_id must agree but
        never selects the tenant), deduplicated atomically, attachments
        structurally validated before any workflow effect. A valid reply still
        only moves items to awaiting_verification (never resolves)."""
        event_id = str(data.get("event_id") or "")
        job_id = data.get("job_id") or ""
        if not event_id or not job_id:
            return self.send_json({"error": "event_id and job_id required"}, 422)
        _job_owner = c.execute("SELECT firm_id FROM jobs WHERE id=?", (job_id,)).fetchone()
        if not _job_owner:
            return self.send_json({"error": "job not found"}, 404)
        firm_id = _job_owner["firm_id"]
        if data.get("firm_id") and data["firm_id"] != firm_id:
            audit(c, firm_id, job_id, "provider-webhook", "webhook_tenant_mismatch", "inbound body firm_id != job firm")
            c.commit()
            return self.send_json({"error": "firm_id does not match the job's firm"}, 422)
        if not self._resolve_webhook_secret(c, firm_id):
            return self.send_json({"error": "inbound webhook not configured"}, 503)
        if not self._webhook_signature_ok(c, firm_id):
            audit(c, firm_id, job_id, "provider-webhook", "webhook_signature_failed", "")
            c.commit()
            return self.send_json({"error": "invalid webhook signature"}, 401)
        for att in data.get("attachments") or []:
            fname = att.get("filename") or ""
            if not _safe_upload_filename(fname):
                audit(c, firm_id or "webhook", None, "provider-webhook", "webhook_attachment_rejected", "unsafe filename")
                c.commit()
                return self.send_json({"error": "attachment filename rejected (control characters or path separators)"}, 422)
            ext = os.path.splitext(fname)[1].lower()
            if ext not in ATTACHMENT_ALLOWLIST:
                audit(c, firm_id or "webhook", None, "provider-webhook", "webhook_attachment_rejected", fname)
                c.commit()
                return self.send_json({"error": f"attachment type rejected: {fname}"}, 422)
            if att.get("content_type") and att["content_type"] != ATTACHMENT_ALLOWLIST[ext]:
                return self.send_json({"error": f"attachment content-type mismatch: {fname}"}, 422)
            if int(att.get("size_bytes") or 0) > ATTACHMENT_MAX_BYTES:
                return self.send_json({"error": f"attachment too large: {fname}"}, 422)
        job_row = c.execute("SELECT j.*, cl.name client_name, cl.id client_id, cl.contact_email, cl.contact_phone"
                            " FROM jobs j JOIN clients cl ON cl.id=j.client_id"
                            " WHERE j.id=? AND j.firm_id=?", (job_id, firm_id)).fetchone()
        if not job_row:
            return self.send_json({"error": "job not found for firm"}, 404)
        job = dict(job_row)
        # bind inbound response to the verified client contact on file:
        # a missing sender is NEVER replaced by the known contact (R4 s.7)
        from_addr = data.get("from_addr") or ""
        if not from_addr:
            audit(c, firm_id, job_id, "provider-webhook", "webhook_sender_missing", "")
            c.commit()
            return self.send_json({"error": "from_addr (verified sender identity) is required", "code": "SENDER_IDENTITY_REQUIRED"}, 422)
        if from_addr not in (job["contact_email"], job["contact_phone"]):
            audit(c, firm_id, job_id, "provider-webhook", "webhook_contact_mismatch", from_addr)
            c.commit()
            return self.send_json({"error": "sender does not match the verified client contact", "code": "CONTACT_MISMATCH"}, 422)
        dedupe_key = f"{data.get('provider', 'webhook')}:{event_id}"
        if c.execute("SELECT 1 FROM communications WHERE job_id=? AND event_id=?", (job_id, dedupe_key)).fetchone():
            return self.send_json({"duplicate_event": True, "resolved": 0})
        evidence_ref = data.get("evidence_ref") or ""
        # decode + structurally validate ALL attachments before claiming the
        # event or storing anything (R10 §13): malformed bytes have no effect.
        _decoded = []
        for att in data.get("attachments") or []:
            if att.get("content_base64"):
                att_ext = os.path.splitext(att.get("filename") or "")[1].lower()
                try:
                    raw = base64.b64decode(att["content_base64"], validate=True)
                except Exception:
                    return self.send_json({"error": "attachment content_base64 invalid"}, 422)
                if len(raw) > ATTACHMENT_MAX_BYTES:
                    return self.send_json({"error": "attachment too large"}, 413)
                if att_ext in (".pdf", ".png", ".jpg", ".jpeg") and not _validate_document_structure(att.get("filename") or "", raw):
                    return self.send_json({"error": "attachment content is not a structurally valid document for its type"}, 422)
                actual_sha = hashlib.sha256(raw).hexdigest()
                if att.get("sha256") and att["sha256"] != actual_sha:
                    return self.send_json({"error": "attachment sha256 mismatch", "code": "ATTACHMENT_HASH_MISMATCH"}, 422)
                _decoded.append((att, raw, att_ext))
        try:
            _claimed = self._webhook_claim(c, str(data.get("provider") or "webhook"), firm_id, event_id, "inbound")
        except WebhookClaimUnavailable as _ex:
            try:
                audit(c, firm_id, job_id, "provider-webhook", "webhook_claim_unavailable", f"inbound {_ex}")
                c.commit()
            except Exception:
                pass
            return self.send_json({"error": "temporary dedupe-store failure; safe to retry", "code": "WEBHOOK_CLAIM_UNAVAILABLE"}, 503)
        if not _claimed:
            return self.send_json({"duplicate_event": True, "resolved": 0})
        # store actual attachment bytes when supplied (server-side hash); metadata-only otherwise
        stored_ids = []
        for att, raw, ext in _decoded:
            doc = _store_evidence(c, firm_id, job["client_id"], job_id, "", os.path.basename(att.get("filename") or "attachment"),
                                  att.get("content_type") or ATTACHMENT_ALLOWLIST.get(ext, "application/octet-stream"),
                                  raw, "provider-webhook")
            stored_ids.append(doc["id"])
        if stored_ids:
            evidence_ref = ",".join(stored_ids)
        elif not evidence_ref and data.get("attachments"):
            evidence_ref = "attachments:" + ",".join(str(a.get("sha256", "")) for a in data["attachments"])
        note = data.get("note") or data.get("body") or "Client response via provider webhook"
        n = _apply_client_response(c, firm_id, job, "provider-webhook", note, evidence_ref,
                                   dedupe_key, f"webhook:{data.get('provider', 'unknown')}",
                                   data.get("from_addr") or job["contact_email"])
        c.commit()
        return self.send_json({"processed": True, "awaiting_verification": n, "resolved": 0,
                               "status": self.new_status(c, job_id)})

    def _record_attempt(self, c, email, success, ip=""):
        try:
            c.execute("INSERT INTO login_attempts(email,success,ip,created_at) VALUES(?,?,?,datetime('now'))", (email, success, ip))
        except Exception:
            c.execute("INSERT INTO login_attempts(email,success,created_at) VALUES(?,?,datetime('now'))", (email, success))

    def _login(self, c, data):
        email = (data.get("email") or "").strip().lower()
        pw = data.get("password") or ""
        now = utcnow()
        # persistent (DB-backed) throttling: survives restarts, counts failures in window
        window_start = (now - timedelta(minutes=LOGIN_WINDOW_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
        ip = self.client_address[0] if self.client_address else ""
        try:
            recent_fails = c.execute("SELECT COUNT(*) n FROM login_attempts WHERE email=? AND success=0 AND created_at>=?",
                                     (email, window_start)).fetchone()["n"]
            ip_fails = c.execute("SELECT COUNT(*) n FROM login_attempts WHERE ip=? AND success=0 AND created_at>=?",
                                 (ip, window_start)).fetchone()["n"]
        except Exception:
            recent_fails = ip_fails = 0
        if recent_fails >= LOGIN_MAX_FAILS_PER_WINDOW or ip_fails >= LOGIN_MAX_FAILS_PER_WINDOW * 3:
            self._record_attempt(c, email, 0, ip)
            audit(c, "auth-unknown", None, email, "login_throttled", f"email_fails={recent_fails} ip_fails={ip_fails}")
            c.commit()
            return self.send_json({"error": "too many failed attempts; try again later"}, 429)
        u = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        # R10 §10 + corrective §10: EVERY failure path performs ~600k KDF work —
        # dummy hash for unknown/empty-hash accounts, stored-hash verify for real
        # accounts, topped up to 600k for legacy/sub-current hashes.
        _has_hash = bool(u and u["password_hash"])
        _check_hash = u["password_hash"] if _has_hash else DUMMY_HASH
        _performed = _kdf_iterations(_check_hash)
        _verified = verify_password(pw, _check_hash)
        pw_ok = bool(_has_hash and _verified)
        if not pw_ok:
            _equalise_failed_login_kdf(pw, _performed)
            self._record_attempt(c, email, 0, ip)
            audit(c, u["firm_id"] if u else "auth-unknown", None, email, "login_failed", f"ip={ip}")
            c.commit()
            return self.send_json({"error": "invalid credentials"}, 401)  # identical for unknown user (no enumeration)
        # MFA second factor (only after password verified; no session issued yet)
        mfa_enabled = bool(u["mfa_enabled"]) if "mfa_enabled" in u.keys() else False
        scope = "full"
        if mfa_enabled:
            accepted = totp_verify(u["mfa_secret"], data.get("totp") or data.get("mfa_code") or "",
                                   int(u["mfa_last_counter"] or 0))
            recovery = (data.get("recovery_code") or "").strip()
            if accepted is None and recovery:
                rh = c.execute("SELECT * FROM mfa_recovery_codes WHERE user_id=? AND code_hash=? AND used_at=''",
                               (u["id"], sha256_hex(recovery.upper()))).fetchone()
                if rh:
                    c.execute("UPDATE mfa_recovery_codes SET used_at=datetime('now') WHERE id=?", (rh["id"],))
                    accepted = -1  # recovery-code login (single use consumed above)
                    audit(c, u["firm_id"], None, email, "login_mfa_recovery_code_used", "")
            if not data.get("totp") and not data.get("mfa_code") and not recovery:
                self._record_attempt(c, email, 1, ip)
                audit(c, u["firm_id"], None, email, "login_mfa_challenge", "")
                c.commit()
                return self.send_json({"mfa_required": True, "error": "MFA code required"}, 200)
            if accepted is None:
                self._record_attempt(c, email, 0, ip)
                audit(c, u["firm_id"], None, email, "login_mfa_failed", "")
                c.commit()
                return self.send_json({"mfa_required": True, "error": "invalid MFA code"}, 401)
            if accepted > 0:
                c.execute("UPDATE users SET mfa_last_counter=? WHERE id=?", (accepted, u["id"]))
        elif u["role"] == "ca":
            # R3: MFA is mandatory for CA accounts - issue an enrollment-only session
            scope = "enroll_only"
        self._record_attempt(c, email, 1, ip)
        if needs_rehash(u["password_hash"] or ""):
            c.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(pw), u["id"]))
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        expires = (now + timedelta(hours=SESSION_TTL_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
        c.execute("INSERT INTO sessions(token_hash,user_id,firm_id,csrf_token,created_at,expires_at,last_seen_at,scope)"
                  " VALUES(?,?,?,?,datetime('now'),?,datetime('now'),?)",
                  (sha256_hex(token), u["id"], u["firm_id"], csrf, expires, scope))
        audit(c, u["firm_id"], None, f"{u['name']} <{email}>", "login_success",
              ("mfa" if mfa_enabled else "") + (" enroll_only" if scope == "enroll_only" else ""))
        c.commit()
        f = c.execute("SELECT * FROM firms WHERE id=?", (u["firm_id"],)).fetchone()
        body = json.dumps({"user": {k: u[k] for k in ("id", "firm_id", "email", "name", "role")},
                           "firm": dict(f), "csrf_token": csrf, "scope": scope,
                           "mfa_enrollment_required": scope == "enroll_only",
                           "must_change_password": bool(u["must_change_password"]) if "must_change_password" in u.keys() else False}).encode()
        self._captured = (200, json.loads(body))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Set-Cookie", f"gst_session={token}; {self.cookie_flags()}")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_DELETE(self):
        p = urlparse(self.path)
        parts = [x for x in p.path.split("/") if x]
        # R10 corrective §11: bound DELETE bodies exactly like POST — reject an
        # oversized declared length BEFORE reading/authenticating, close safely.
        try:
            _n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            self.close_connection = True
            return self.send_json({"error": "invalid Content-Length"}, 400)
        if _n < 0 or _n > MAX_BODY_BYTES:
            self.close_connection = True
            return self.send_json({"error": f"request body exceeds {MAX_BODY_BYTES} bytes"}, 413)
        _raw = self.rfile.read(_n) if _n else b"{}"
        try:
            data = json.loads(_raw or b"{}")
        except Exception:
            data = {}
        c = conn()
        try:
            user, sess = self.session_user(c)
            if not user:
                return self.send_json({"error": "authentication required"}, 401)
            if not self.require_csrf(sess):
                return self.send_json({"error": "CSRF token missing/invalid"}, 403)
            gate = self.authz_gate(user, sess, p.path)  # R4: universal gate incl. DELETE
            if gate:
                return self.send_json(gate[1], gate[0])
            if len(parts) == 3 and parts[0] == "api" and parts[1] == "clients":
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                cid = parts[2]
                client = c.execute("SELECT * FROM clients WHERE id=? AND firm_id=?", (cid, user["firm_id"])).fetchone()
                if not client:
                    return self.send_json({"error": "client not found"}, 404)
                if client["legal_hold"]:
                    return self.send_json({"error": "client is under legal hold; deletion refused", "code": "LEGAL_HOLD"}, 409)
                if not _stepup_ok(c, user, data):
                    return self.send_json({"error": "fresh step-up (password + TOTP/recovery) required for client deletion", "code": "STEPUP_REQUIRED"}, 403)
                _job_rows = [dict(r) for r in c.execute("SELECT * FROM jobs WHERE client_id=?", (cid,))]
                _scope = {"action": "delete-client", "client_id": cid, "job_ids": sorted(r["id"] for r in _job_rows)}
                if not _consume_confirm_token(c, user["firm_id"], f"{user['name']} <{user['email']}>", data.get("confirm_token") or "", _scope):
                    return self.send_json({"error": "valid destructive-preview confirmation token required for this exact client scope", "code": "CONFIRMATION_REQUIRED"}, 403)
                # R10 corrective §13: bulk client deletion (>10 jobs, same threshold
                # as purge-closed) additionally requires a DISTINCT second CA with
                # fresh step-up, bound to this exact client/job scope by the audit.
                if len(_job_rows) > 10:
                    _second = c.execute("SELECT * FROM users WHERE email=? AND firm_id=? AND role='ca'",
                                        ((data.get("second_ca_email") or "").strip().lower(), user["firm_id"])).fetchone()
                    if not _second or _second["id"] == user["id"] or not _stepup_ok(
                            c, _second, {"password": data.get("second_ca_password") or "",
                                         "totp": data.get("second_ca_totp") or "",
                                         "recovery_code": data.get("second_ca_recovery_code") or ""}):
                        audit(c, user["firm_id"], None, f"{user['name']} <{user['email']}>", "client_delete_rejected_no_second_ca",
                              f"client={cid} jobs={len(_job_rows)}")
                        c.commit()
                        return self.send_json({"error": "bulk client deletion (>10 jobs) requires a distinct second CA approval with step-up",
                                                "code": "DUAL_APPROVAL_REQUIRED"}, 403)
                    audit(c, user["firm_id"], None, f"{user['name']} <{user['email']}>", "client_delete_second_ca_approved",
                          f"client={cid} jobs={len(_job_rows)} second={_second['email']}")
                if any(not _job_deletable(c, _j) for _j in _job_rows):
                    # R10 §1: statutory records remain protected -> archive, never hard-delete
                    c.execute("UPDATE clients SET active=0, deleted_at=datetime('now') WHERE id=?", (cid,))
                    audit(c, user["firm_id"], None, f"{user['name']} <{user['email']}>", "client_soft_deleted_statutory_retention",
                          f"client={cid} retained_jobs={len(_job_rows)}")
                    c.commit()
                    return self.send_json({"archived": True, "deleted": False, "client_id": cid,
                                           "retained_jobs": len(_job_rows),
                                           "reason": "statutory retention still protects records; client archived not destroyed"})
                jobs = [r["id"] for r in _job_rows]
                for jid in jobs:
                    try:
                        _delete_job_data(c, user["firm_id"], jid)
                    except RetentionError as _rex:
                        # Gate 1: never delete the client (or further jobs) when a
                        # file purge is incomplete or retention re-protects a job;
                        # client + all remaining records are retained for retry.
                        audit(c, user["firm_id"], None, f"{user['name']} <{user['email']}>", "client_delete_incomplete_file_purge",
                              f"client={cid} aborted_job={jid} detail={str(_rex)[:160]}")
                        c.commit()
                        return self.send_json({"error": f"client deletion aborted: {str(_rex)[:220]} Client and records retained; deletion intents retry automatically.",
                                               "code": "CLIENT_DELETE_INCOMPLETE", "job_id": jid}, 409)
                c.execute("DELETE FROM user_clients WHERE client_id=?", (cid,))
                c.execute("DELETE FROM clients WHERE id=?", (cid,))
                audit(c, user["firm_id"], None, f"{user['name']} <{user['email']}>", "client_deleted", cid)
                c.commit()
                return self.send_json({"deleted": True, "client_id": cid})
            return self.send_json({"error": "not found"}, 404)
        finally:
            c.close()


def new_status(c, jid):
    r = c.execute("SELECT status FROM jobs WHERE id=?", (jid,)).fetchone()
    return r["status"] if r else None


def dispatch_communications_once(c, limit_per_firm=50):
    """Automated worker dispatch (R10 corrective §8): process queued/failed
    communications for EVERY firm without any manual API trigger. This is the
    exact entry the scheduler loop calls each tick; the manual
    /api/comms/process-queue route shares the same core."""
    firms = [r["firm_id"] for r in c.execute(
        "SELECT DISTINCT firm_id FROM communications WHERE status IN ('queued','failed','processing')")]
    totals = {"processed": 0, "delivered": 0, "provider_accepted": 0, "dead_lettered": 0, "skipped_no_provider": 0}
    for _firm in firms:
        _res = process_communications(c, _firm, "system:scheduler", limit=limit_per_firm, access_user=None)
        for _k in totals:
            totals[_k] += int(_res.get(_k) or 0)
    return totals


def _export_checkpoint_row(c, cp):
    """Attempt ONE external export of a checkpoint row; update its export state.
    Returns (status, error). Status is 'exported' ONLY when the external file
    was actually written; in-DB checkpoints alone never count as exported."""
    _cp_dir = os.environ.get("GST_CHECKPOINT_DIR", "")
    if not _cp_dir:
        return "not_configured", "GST_CHECKPOINT_DIR not configured"
    try:
        _resolved = os.path.realpath(_cp_dir)
        _db_dir = os.path.dirname(os.path.realpath(DB_PATH))
        if _resolved == _db_dir or _resolved.startswith(_db_dir + os.sep):
            return "failed", "checkpoint dir inside DB directory refused"
        os.makedirs(_resolved, exist_ok=True)
        _created = cp["created_at"] or ""
        _cp_file = os.path.join(_resolved, f"checkpoint-{_created.replace(':', '').replace(' ', 'T')}-{cp['id']}.json")
        _tmp_file = _cp_file + f".tmp-{uuid.uuid4().hex}"
        with open(_tmp_file, "w") as _f:
            json.dump({"upto_id": cp["upto_audit_id"], "head_hash": cp["head_hash"],
                       "count": cp["entry_count"], "checkpoint_hash": cp["checkpoint_hash"],
                       "created_at": _created}, _f, indent=2)
            _f.flush()
            os.fsync(_f.fileno())
        os.replace(_tmp_file, _cp_file)  # atomic publish: readers never see partial files
        return "exported", ""
    except Exception as ex:
        return "failed", str(ex)[:200]


def _apply_checkpoint_export(c, cp):
    """Export one checkpoint and persist its export state + audit the outcome."""
    _status, _err = _export_checkpoint_row(c, dict(cp))
    c.execute("UPDATE audit_checkpoints SET export_status=?, export_error=?, exported_at="
              "CASE WHEN ?='exported' THEN datetime('now') ELSE exported_at END WHERE id=?",
              (_status, _err, _status, cp["id"]))
    if _status == "exported":
        audit(c, "system", None, "system:scheduler", "audit_checkpoint_exported", f"checkpoint={cp['id']}")
    elif _status == "failed":
        audit(c, "system", None, "system:scheduler", "audit_checkpoint_export_failed",
              f"checkpoint={cp['id']} error={_err[:160]} (will retry next tick)")
    return _status, _err


def retry_checkpoint_exports(c, limit=5):
    """Retry pending/failed external exports (R10 corrective §12). Runs every
    scheduler tick independent of the 24h new-checkpoint throttle, so an
    internal checkpoint can never suppress retry of its external export."""
    rows = [dict(r) for r in c.execute(
        "SELECT * FROM audit_checkpoints WHERE export_status IN ('pending','failed','not_configured') ORDER BY created_at LIMIT ?", (limit,))]
    done = 0
    for _cp in rows:
        _apply_checkpoint_export(c, _cp)
        done += 1
    if rows:
        c.commit()
    return done


def _scheduler_tick(c):
    """One automated scheduler pass (R10 corrective §8/§12): period jobs,
    recovery, retention, orphan sweep, AUTOMATED communication dispatch
    (jobless account-security messages included), checkpoint export retry,
    then daily checkpoint creation + immediate export attempt."""
    migrate(c)
    ensure_period_jobs(c, current_period())
    recover_interrupted(c, actor="system:scheduler")
    retention_sweep(c)
    sweep_orphan_imports(c)
    c.commit()
    dispatch_communications_once(c)
    retry_checkpoint_exports(c)
    for _job in c.execute("SELECT DISTINCT firm_id,job_id FROM exceptions WHERE status='open' AND (ai_explanation='' OR ai_explanation IS NULL) LIMIT 20"):
        enrich_exceptions(c, _job["firm_id"], _job["job_id"], actor="system:scheduler")
    c.commit()
    last = c.execute("SELECT created_at FROM audit_checkpoints ORDER BY created_at DESC LIMIT 1").fetchone()
    if not last or last["created_at"] < (utcnow() - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S"):
        det = verify_chain_detailed(c)
        created = utcnow().strftime("%Y-%m-%d %H:%M:%S")
        cp_hash = checkpoint_hash_for(det["upto_id"], det["head_hash"], det["count"])
        _cp_id = str(uuid.uuid4())
        c.execute("INSERT INTO audit_checkpoints(id,upto_audit_id,head_hash,entry_count,checkpoint_hash,created_by,firm_id,created_at,firm_count,export_status)"
                  " VALUES(?,?,?,?,?,?,?,?,0,'pending')",
                  (_cp_id, det["upto_id"], det["head_hash"], det["count"], cp_hash, "system:scheduler", "system", created))
        audit(c, "system", None, "system:scheduler", "audit_checkpoint_created", f"upto={det['upto_id']}")
        c.commit()
        _cp_row = c.execute("SELECT * FROM audit_checkpoints WHERE id=?", (_cp_id,)).fetchone()
        _apply_checkpoint_export(c, _cp_row)
        c.commit()


def _scheduler_loop(interval_seconds=300):
    """Recurring automation (R3 s.11 + R10 corrective §8): each tick runs
    _scheduler_tick — including automated outbox dispatch so password/MFA-reset
    messages are delivered without any manual queue trigger."""
    import threading as _t
    def run():
        while True:
            _t.Event().wait(interval_seconds)
            c = conn()
            try:
                _scheduler_tick(c)
            except Exception:
                try:
                    c.rollback()
                except Exception:
                    pass
            finally:
                c.close()
    t = _t.Thread(target=run, daemon=True)
    t.start()
    return t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--demo-mode", action="store_true", help="explicitly seed/run demo accounts (never in production)")
    ap.add_argument("--seed", action="store_true", help="alias: seed demo data (requires --demo-mode)")
    ap.add_argument("--production", action="store_true", help="fail-closed production gate (TLS + attestation required)")
    ap.add_argument("--tls-cert", default=None)
    ap.add_argument("--tls-key", default=None)
    ap.add_argument("--no-scheduler", action="store_true")
    args = ap.parse_args()
    production = args.production or os.environ.get("GST_ENV") == "production"
    globals()["PRODUCTION_MODE"] = bool(production)  # single source for webhook/provider gates (§5)
    demo_mode = args.demo_mode or args.seed
    c = conn()
    migrate(c)
    has_demo_users = c.execute("SELECT COUNT(*) n FROM users WHERE email IN (%s)" % ",".join("?" * len(DEMO_PASSWORDS)),
                               tuple(DEMO_PASSWORDS)).fetchone()["n"] > 0
    _migrate_webhook_secrets(c)  # encrypt any legacy plaintext credentials at startup (P1 §3)
    _wh_ok = _webhook_encryption_ready(c) if production else True
    errs = production_gate_errors(production, demo_mode, bool(args.tls_cert and args.tls_key),
                                  os.environ.get("GST_ENCRYPTION_ATTESTED") == "1", has_demo_users,
                                  checkpoint_dir_ok=_checkpoint_dir_probe()[0] if production else True,
                                  webhook_encryption_ok=_wh_ok)
    if errs:
        print("PRODUCTION STARTUP REFUSED:")
        for e in errs:
            print(" -", e)
        c.close()
        raise SystemExit(2)
    if c.execute("SELECT COUNT(*) FROM firms").fetchone()[0] == 0:
        if production and not demo_mode:
            # secure first-CA bootstrap only
            bootstrap_ca(c)
            print("Bootstrapped first CA from GST_BOOTSTRAP_* environment. First login must change password and enrol MFA.")
        elif demo_mode:
            seed_demo(c, demo_mode=True)
            print("Seeded DEMO data (explicit --demo-mode). Demo logins are documented in README; never use in production.")
        else:
            print("No firms exist. Refusing unsafe initialisation: run with --demo-mode (demo only) "
                  "or set GST_BOOTSTRAP_CA_EMAIL/GST_BOOTSTRAP_CA_PASSWORD for a secure first-CA bootstrap.")
            c.close()
            raise SystemExit(2)
    if not production:
        ensure_period_jobs(c, current_period())
        n = recover_interrupted(c)
        if n:
            print(f"startup recovery: re-ran {n} interrupted reconciliation(s)")
    c.close()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    srv.daemon_threads = True
    if args.tls_cert and args.tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        print("TLS enabled.")
    if not args.no_scheduler:
        _scheduler_loop()
    print(f"GST Close Associate running at http{'s' if args.tls_cert else ''}://127.0.0.1:{args.port}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
