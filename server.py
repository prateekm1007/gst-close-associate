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
import argparse, base64, csv, hashlib, hmac, io, json, os, re, secrets, sqlite3, ssl, struct, sys, time, urllib.error, urllib.request, uuid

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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gst_engine
from gst_engine import D, q, validate_gstin, gstin_checksum_digit

ROOT = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(ROOT, "gst.db")
PERIOD = "2026-11"
MAX_UPLOAD_BYTES = 2_000_000
SESSION_TTL_HOURS = 12
SESSION_IDLE_HOURS = 4
RESET_TOKEN_TTL_MINUTES = 30
LOGIN_MAX_FAILS_PER_WINDOW = 10
LOGIN_WINDOW_MINUTES = 15
RESET_TOKEN_EXPOSED_FOR_TESTS = False  # demo/test harness only; NEVER enable in production
RULE_SET_NOTE = "see deploy/ENCRYPTION.md for at-rest strategy"
HARD_BLOCKERS = {"INVALID_GSTIN", "INVALID_RECIPIENT_GSTIN", "RECIPIENT_MISMATCH",
                 "DUPLICATE_INVOICE", "DUPLICATE_CROSS_PERIOD", "IMS_REJECTED"}
DEMO_PASSWORDS = {"ca@sharmaca.in": "SharmaCA@123", "staff@sharmaca.in": "Staff@12345",
                  "ca@patelassociates.in": "PatelCA@123"}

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


def legal_gstin(base14):
    return base14 + gstin_checksum_digit(base14)


def hash_password(pw):
    salt = secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 120_000)
    return f"{salt.hex()}${h.hex()}"


def verify_password(pw, stored):
    try:
        salt_hex, hash_hex = stored.split("$")
        h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt_hex), 120_000)
        return secrets.compare_digest(h.hex(), hash_hex)
    except Exception:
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


def verify_chain_detailed(c):
    """Recompute the audit hash chain. Detects altered rows (entry_hash),
    deletion/reordering (prev_hash links). Returns dict with head/count."""
    prev, count, last_id = "", 0, 0
    for r in c.execute("SELECT * FROM audit_log ORDER BY id ASC"):
        expect = sha256_hex(f"{prev}|{r['firm_id']}|{r['job_id']}|{r['actor']}|{r['action']}|{r['detail']}|{r['created_at']}")
        if r["entry_hash"] and expect != r["entry_hash"]:
            return {"ok": False, "reason": f"entry {r['id']} hash mismatch (altered?)", "upto_id": last_id, "head_hash": prev, "count": count}
        if (r["prev_hash"] or "") != prev:
            return {"ok": False, "reason": f"entry {r['id']} prev_hash mismatch (deleted/reordered?)", "upto_id": last_id, "head_hash": prev, "count": count}
        prev = r["entry_hash"] or expect
        count += 1
        last_id = r["id"]
    return {"ok": True, "reason": "", "upto_id": last_id, "head_hash": prev, "count": count}


SCHEMA = """
CREATE TABLE IF NOT EXISTS firms(id TEXT PRIMARY KEY, name TEXT, plan TEXT, client_limit INT);
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, firm_id TEXT, email TEXT UNIQUE, name TEXT, role TEXT, password_hash TEXT);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id TEXT, firm_id TEXT, csrf_token TEXT, created_at TEXT, expires_at TEXT, last_seen_at TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS login_attempts(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT, success INT, created_at TEXT);
CREATE TABLE IF NOT EXISTS password_resets(token_hash TEXT PRIMARY KEY, user_id TEXT, expires_at TEXT, used_at TEXT DEFAULT '', created_at TEXT);
CREATE TABLE IF NOT EXISTS audit_checkpoints(id TEXT PRIMARY KEY, upto_audit_id INT, head_hash TEXT, entry_count INT, checkpoint_hash TEXT, created_by TEXT, created_at TEXT);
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
  original_invoice_no TEXT DEFAULT '', document_id TEXT DEFAULT '', document_version INT DEFAULT 1);
CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, filename TEXT, kind TEXT,
  content_hash TEXT, extracted TEXT, confidence TEXT, version_no INT DEFAULT 1, created_at TEXT);
CREATE TABLE IF NOT EXISTS exceptions(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, fingerprint TEXT, type TEXT,
  severity TEXT, invoice_no TEXT, supplier_gstin TEXT, supplier_name TEXT, doc_type TEXT DEFAULT 'INV',
  explanation TEXT, recommended_action TEXT, owner TEXT, blocks_filing INT, evidence TEXT, amount TEXT,
  evidence_ref TEXT DEFAULT '', status TEXT DEFAULT 'open', resolution_note TEXT, resolved_by TEXT, resolved_at TEXT, created_at TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS communications(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, channel TEXT,
  to_addr TEXT, subject TEXT, body TEXT, status TEXT, event_id TEXT DEFAULT '', created_at TEXT);
CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, firm_id TEXT, job_id TEXT,
  actor TEXT, action TEXT, detail TEXT, prev_hash TEXT DEFAULT '', entry_hash TEXT DEFAULT '', created_at TEXT);
CREATE TABLE IF NOT EXISTS recon_results(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, source TEXT, status TEXT,
  invoice_no TEXT, supplier_gstin TEXT, supplier_name TEXT, doc_type TEXT DEFAULT 'INV', taxable TEXT, tax TEXT, total TEXT, evidence TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS summaries(job_id TEXT PRIMARY KEY, firm_id TEXT, summary TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS recon_runs(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, seq INT, summary TEXT,
  data_hash TEXT, created_by TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, package_hash TEXT, data_hash TEXT,
  summary_snapshot TEXT, approved_by TEXT, note TEXT, override_used INT DEFAULT 0, invalidated_at TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS idempotency_keys(firm_id TEXT, idem_key TEXT, endpoint TEXT, request_hash TEXT, response_json TEXT,
  created_at TEXT, PRIMARY KEY(firm_id, idem_key, endpoint));
"""

# columns added by R1 to pre-existing demo DBs (fresh DBs get them from SCHEMA)
MIGRATIONS = {
    "users": [("password_hash", "TEXT"), ("mfa_secret", "TEXT DEFAULT ''"), ("mfa_enabled", "INT DEFAULT 0"),
              ("mfa_pending_secret", "TEXT DEFAULT ''"), ("mfa_last_counter", "INT DEFAULT 0")],
    "sessions": [("last_seen_at", "TEXT DEFAULT ''")],
    "clients": [("is_qrmp", "INT DEFAULT 0"), ("whatsapp_opt_in", "INT DEFAULT 0"), ("contact_verified", "INT DEFAULT 0")],
    "jobs": [("data_hash", "TEXT"), ("attempt_count", "INT DEFAULT 0"), ("last_error", "TEXT")],
    "documents": [("version_no", "INT DEFAULT 1")],
    "exceptions": [("doc_type", "TEXT DEFAULT 'INV'"), ("evidence_ref", "TEXT DEFAULT ''"), ("updated_at", "TEXT")],
    "communications": [("event_id", "TEXT DEFAULT ''"), ("attempts", "INT DEFAULT 0"), ("last_error", "TEXT DEFAULT ''"),
                       ("provider_message_id", "TEXT DEFAULT ''"), ("direction", "TEXT DEFAULT 'out'")],
    "audit_log": [("prev_hash", "TEXT DEFAULT ''"), ("entry_hash", "TEXT DEFAULT ''")],
    "invoices": [("cess", "TEXT DEFAULT '0'"), ("doc_type", "TEXT DEFAULT 'INV'"), ("ims_status", "TEXT DEFAULT ''"),
                 ("itc_category", "TEXT DEFAULT ''"), ("place_of_supply", "TEXT DEFAULT ''"),
                 ("recipient_gstin", "TEXT DEFAULT ''"), ("rcm_flag", "TEXT DEFAULT ''"),
                 ("rcm_tax_paid", "TEXT DEFAULT ''"), ("import_flag", "TEXT DEFAULT ''"),
                 ("isd_flag", "TEXT DEFAULT ''"), ("is_amendment", "TEXT DEFAULT ''"),
                 ("amends_invoice_no", "TEXT DEFAULT ''"), ("original_invoice_no", "TEXT DEFAULT ''"),
                 ("document_id", "TEXT DEFAULT ''"), ("document_version", "INT DEFAULT 1")],
    "recon_results": [("doc_type", "TEXT DEFAULT 'INV'"), ("evidence", "TEXT DEFAULT ''")],
}


def conn():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=5000")
    c.execute("PRAGMA foreign_keys=ON")
    return c


def migrate(c):
    c.executescript(SCHEMA)
    for table, cols in MIGRATIONS.items():
        existing = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
        for name, decl in cols:
            if name not in existing:
                c.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
    # demo-DB migration: any pre-R1 user without a password gets the documented demo password
    for u in c.execute("SELECT id,email,password_hash FROM users WHERE password_hash IS NULL"):
        pw = DEMO_PASSWORDS.get(u["email"])
        if pw:
            c.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(pw), u["id"]))
    c.commit()


def audit(c, firm_id, job_id, actor, action, detail=""):
    """Append-only with a SHA-256 hash chain: each entry commits to the previous
    entry's hash, so silent tampering with history breaks the chain (verify_chain)."""
    prev = c.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = prev["entry_hash"] if prev and prev["entry_hash"] else ""
    created = utcnow().strftime("%Y-%m-%d %H:%M:%S")
    entry_hash = sha256_hex(f"{prev_hash}|{firm_id}|{job_id}|{actor}|{action}|{detail}|{created}")
    c.execute("INSERT INTO audit_log(firm_id,job_id,actor,action,detail,prev_hash,entry_hash,created_at)"
              " VALUES(?,?,?,?,?,?,?,?)", (firm_id, job_id, actor, action, detail, prev_hash, entry_hash, created))


def verify_chain(c):
    return verify_chain_detailed(c)["ok"]


def due_date_for(period, is_qrmp=False):
    return gst_engine.filing_schedule(period, bool(is_qrmp))["gstr3b_due"]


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


def seed_demo(c):
    if c.execute("SELECT COUNT(*) FROM firms").fetchone()[0]:
        return
    c.executescript(SCHEMA)
    c.executemany("INSERT INTO firms VALUES(?,?,?,?)",
                  [("firm-sharma", "Sharma & Co. Chartered Accountants", "Growth", 75),
                   ("firm-patel", "Patel Associates", "Solo", 20)])
    users = [("u-sharma-ca", "firm-sharma", "ca@sharmaca.in", "R. Sharma, FCA (Reviewer)", "ca"),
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
    for cid, fid, *_rest, is_qrmp in [(x[0], x[1], x[8]) for x in clients]:
        c.execute("INSERT INTO jobs(id,firm_id,client_id,period,status,due_date,created_at) VALUES(?,?,?,?,?,?,datetime('now'))",
                  (f"job-{cid}-{PERIOD}", fid, cid, PERIOD, "documents_requested", due_date_for(PERIOD, is_qrmp)))
    c.commit()
    with open(os.path.join(ROOT, "sample_data", "purchase_register.csv")) as f:
        _ingest_csv(c, "firm-sharma", "job-cl-acme-2026-11", "books", f.read(), "purchase_register.csv", "system:seed")
    with open(os.path.join(ROOT, "sample_data", "gstr2b.csv")) as f:
        _ingest_csv(c, "firm-sharma", "job-cl-acme-2026-11", "gstr2b", f.read(), "gstr2b.csv", "system:seed")
    _run_reconciliation(c, "firm-sharma", "job-cl-acme-2026-11", "system:seed")
    c.commit()


INV_FIELDS = ["invoice_no", "date", "supplier_gstin", "supplier_name", "taxable", "cgst", "sgst", "igst", "total",
              "gst_rate", "cess", "doc_type", "ims_status", "itc_category", "place_of_supply", "recipient_gstin",
              "rcm_flag", "rcm_tax_paid", "import_flag", "isd_flag", "is_amendment", "amends_invoice_no", "original_invoice_no"]


def _doc_version(c, firm_id, job_id, kind):
    n = c.execute("SELECT COUNT(*) n FROM documents WHERE job_id=? AND kind=?", (job_id, kind)).fetchone()["n"]
    return n + 1


def _ingest_csv(c, firm_id, job_id, source, text, filename, actor):
    rows = parse_csv_rows(text)
    invalidate_approval(c, firm_id, job_id, actor, "financial records changed (re-upload)")
    version = _doc_version(c, firm_id, job_id, source)
    doc_id = str(uuid.uuid4())
    h = sha256_hex(text)
    c.execute("INSERT INTO documents(id,firm_id,job_id,filename,kind,content_hash,extracted,confidence,version_no,created_at)"
              " VALUES(?,?,?,?,?,?,?,?,?,datetime('now'))",
              (doc_id, firm_id, job_id, filename, source, h,
               json.dumps({"rows": len(rows)}), json.dumps({"rows": 1.0}), version))
    c.execute("DELETE FROM invoices WHERE job_id=? AND source=?", (job_id, source))  # idempotent re-upload
    cols = ",".join(INV_FIELDS)
    ph = ",".join("?" * len(INV_FIELDS))
    for r in rows:
        vals = [r.get(f, "") for f in INV_FIELDS]
        c.execute(f"INSERT INTO invoices(id,firm_id,job_id,source,{cols},document_id,document_version) VALUES(?,?,?,?,{ph},?,?)",
                  [str(uuid.uuid4()), firm_id, job_id, source, *vals, doc_id, version])
    audit(c, firm_id, job_id, actor, f"document_ingested:{source}", f"{filename} v{version} ({len(rows)} rows) sha256={h[:12]}")
    return len(rows)


def fingerprint(exc):
    return sha256_hex(f"{exc['type']}|{exc.get('doc_type','INV')}|{exc['invoice_no']}|{exc['supplier_gstin']}|{exc.get('amount','')}")[:24]


def _data_hash(c, job_id):
    rows = c.execute("SELECT source,invoice_no,supplier_gstin,doc_type,taxable,cgst,sgst,igst,cess,total,ims_status,itc_category,"
                     "rcm_flag,import_flag,isd_flag,amends_invoice_no,original_invoice_no FROM invoices WHERE job_id=?"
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


def _run_reconciliation(c, firm_id, job_id, actor):
    """Idempotent, resumable: safe to re-run any number of times. Open exceptions
    keep their identity/age/evidence across runs (merge by fingerprint); vanished
    ones are marked cleared, never silently deleted. Writes a versioned run row."""
    if not c.in_transaction:
        c.execute("BEGIN IMMEDIATE")
    job = c.execute("SELECT * FROM jobs WHERE id=? AND firm_id=?", (job_id, firm_id)).fetchone()
    client = c.execute("SELECT state_code,gstin FROM clients WHERE id=?", (job["client_id"],)).fetchone()

    def load(source):
        return [{k: r[k] for k in r.keys() if k not in ("id", "firm_id", "job_id", "source", "document_id", "document_version")}
                for r in c.execute("SELECT * FROM invoices WHERE job_id=? AND source=?", (job_id, source))]

    # cross-period duplicate keys: same client's other-period invoices
    prior = set()
    for r in c.execute("SELECT i.* FROM invoices i JOIN jobs j ON j.id=i.job_id WHERE i.firm_id=? AND j.client_id=? AND j.id!=?",
                       (firm_id, job["client_id"], job_id)):
        prior.add(gst_engine.match_key({k: r[k] for k in r.keys()}))

    results, exceptions, summary = gst_engine.reconcile(
        load("books"), load("gstr2b"), client["state_code"], client["gstin"], prior_period_keys=prior)
    data_hash = _data_hash(c, job_id)

    c.execute("DELETE FROM recon_results WHERE job_id=?", (job_id,))
    for r in results:
        c.execute("INSERT INTO recon_results VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (str(uuid.uuid4()), firm_id, job_id, r["source"], r["status"], r["invoice_no"],
                   r["supplier_gstin"], r["supplier_name"], r.get("doc_type", "INV"), r["taxable"], r["tax"], r["total"],
                   r.get("evidence", "")))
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
    c.execute("DELETE FROM summaries WHERE job_id=?", (job_id,))
    c.execute("INSERT INTO summaries VALUES(?,?,?,datetime('now'))", (job_id, firm_id, json.dumps(summary)))
    seq = c.execute("SELECT COALESCE(MAX(seq),0)+1 s FROM recon_runs WHERE job_id=?", (job_id,)).fetchone()["s"]
    c.execute("INSERT INTO recon_runs VALUES(?,?,?,?,?,?,?,datetime('now'))",
              (str(uuid.uuid4()), firm_id, job_id, seq, json.dumps(summary), data_hash, actor))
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
        "schedule": gst_engine.filing_schedule(job["period"], bool(job.get("is_qrmp"))),
        "human_interventions": job["human_interventions"], "reviewer_minutes": job["reviewer_minutes"],
        "approved_by": job["approved_by"], "filing_ack": job["filing_ack"], "data_hash": job.get("data_hash"),
        "attempt_count": job.get("attempt_count", 0), "last_error": job.get("last_error"),
        "contact": {"name": job["contact_name"], "email": job["contact_email"], "phone": job["contact_phone"]},
        "summary": summary, "results": [dict(r) for r in c.execute("SELECT * FROM recon_results WHERE job_id=? ORDER BY invoice_no", (jid,))],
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


def csv_cell(v):
    """Neutralise spreadsheet formula injection in exports (D-29)."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


class Handler(BaseHTTPRequestHandler):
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
        c.execute("UPDATE sessions SET last_seen_at=? WHERE token_hash=?", (now_s, sess["token_hash"]))
        user = c.execute("SELECT * FROM users WHERE id=?", (sess["user_id"],)).fetchone()
        return user, sess

    def cookie_flags(self):
        secure = "; Secure" if isinstance(self.connection, ssl.SSLSocket) else ""
        return f"HttpOnly; SameSite=Strict; Path=/{secure}"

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
        data = open(fp, "rb").read()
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
            firm = user["firm_id"]
            if parts == ["api", "auth", "me"]:
                f = c.execute("SELECT * FROM firms WHERE id=?", (firm,)).fetchone()
                return self.send_json({"user": {k: user[k] for k in ("id", "firm_id", "email", "name", "role")},
                                       "firm": dict(f), "csrf_token": sess["csrf_token"]})
            if parts == ["api", "clients"]:
                if user["role"] == "ca":
                    rows = [dict(r) for r in c.execute("SELECT * FROM clients WHERE firm_id=? ORDER BY name", (firm,))]
                else:
                    rows = [dict(r) for r in c.execute(
                        "SELECT cl.* FROM clients cl JOIN user_clients uc ON uc.client_id=cl.id"
                        " WHERE cl.firm_id=? AND uc.user_id=? ORDER BY cl.name", (firm, user["id"]))]
                return self.send_json({"clients": rows})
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
                return self.send_json({
                    "jobs": jobs["n"], "open_exceptions": exc["n"] or 0, "blocking": int(exc["b"] or 0),
                    "human_interventions_total": jobs["hi"], "reviewer_minutes_total": jobs["mins"],
                    "books_invoices": total_inv, "matched": matched,
                    "match_rate": round(100.0 * matched / total_inv, 1) if total_inv else None,
                    "interventions_per_client": round((jobs["hi"] or 0) / jobs["n"], 2) if jobs["n"] else 0,
                })
            if parts == ["api", "admin", "audit-checkpoints"]:
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                rows = [dict(r) for r in c.execute("SELECT * FROM audit_checkpoints ORDER BY created_at DESC LIMIT 20")]
                return self.send_json({"checkpoints": rows, "chain": verify_chain_detailed(c)})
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
            user, sess = self.session_user(c)
            if not user:
                return self.send_json({"error": "authentication required"}, 401)
            if not self.require_csrf(sess):
                audit(c, user["firm_id"], None, user["email"], "csrf_rejected", self.path)
                c.commit()
                return self.send_json({"error": "CSRF token missing/invalid"}, 403)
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
                audit(c, firm, None, actor, "mfa_enabled", "")
                c.commit()
                return self.send_json({"enabled": True})

            if parts == ["api", "auth", "mfa", "disable"]:
                if not verify_password(data.get("password") or "", user["password_hash"] or ""):
                    return self.send_json({"error": "password confirmation required"}, 401)
                c.execute("UPDATE users SET mfa_enabled=0, mfa_secret='', mfa_pending_secret='' WHERE id=?", (user["id"],))
                audit(c, firm, None, actor, "mfa_disabled", "")
                c.commit()
                return self.send_json({"enabled": False})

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
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                target = c.execute("SELECT * FROM users WHERE id=? AND firm_id=?", (data.get("user_id"), firm)).fetchone()
                if not target:
                    return self.send_json({"error": "user not found in firm"}, 404)
                c.execute("UPDATE users SET mfa_enabled=0, mfa_secret='', mfa_pending_secret='', mfa_last_counter=0 WHERE id=?", (target["id"],))
                c.execute("DELETE FROM sessions WHERE user_id=?", (target["id"],))
                audit(c, firm, None, actor, "mfa_reset_by_ca", f"user={target['email']}")
                c.commit()
                return self.send_json({"mfa_reset": True, "sessions_revoked": True})

            if parts == ["api", "admin", "audit-checkpoint"]:
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                det = verify_chain_detailed(c)
                created = utcnow().strftime("%Y-%m-%d %H:%M:%S")
                cp_hash = sha256_hex(f"{det['upto_id']}|{det['head_hash']}|{det['count']}|{created}")
                cid = str(uuid.uuid4())
                c.execute("INSERT INTO audit_checkpoints VALUES(?,?,?,?,?,?,?)",
                          (cid, det["upto_id"], det["head_hash"], det["count"], cp_hash, actor, created))
                audit(c, firm, None, actor, "audit_checkpoint_created", f"upto={det['upto_id']} count={det['count']}")
                c.commit()
                return self.send_json({"checkpoint_id": cid, "upto_audit_id": det["upto_id"],
                                       "head_hash": det["head_hash"], "entry_count": det["count"],
                                       "checkpoint_hash": cp_hash, "chain_ok": det["ok"]}, 201)

            if parts == ["api", "clients"]:
                gstin = (data.get("gstin") or "").upper().strip()
                if gstin and not validate_gstin(gstin)[0]:
                    return self.send_json({"error": "client GSTIN invalid: " + validate_gstin(gstin)[1]}, 422)
                is_qrmp = 1 if str(data.get("is_qrmp", "")).lower() in ("1", "true", "y", "yes") or data.get("is_qrmp") is True else 0
                cid = "cl-" + uuid.uuid4().hex[:8]
                c.execute("INSERT INTO clients(id,firm_id,name,gstin,state_code,contact_name,contact_email,contact_phone,is_qrmp,created_at)"
                          " VALUES(?,?,?,?,?,?,?,?,?,datetime('now'))",
                          (cid, firm, data.get("name", "Untitled"), gstin, (data.get("state_code") or gstin[:2]),
                           data.get("contact_name", ""), data.get("contact_email", ""), data.get("contact_phone", ""), is_qrmp))
                if user["role"] != "ca":
                    c.execute("INSERT OR IGNORE INTO user_clients VALUES(?,?)", (user["id"], cid))
                c.execute("INSERT OR IGNORE INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                          " VALUES(?,?,?,?,?,?,datetime('now'))",
                          (f"job-{cid}-{PERIOD}", firm, cid, PERIOD, "documents_requested", due_date_for(PERIOD, is_qrmp)))
                audit(c, firm, None, actor, "client_onboarded", data.get("name", ""))
                c.commit()
                return self.send_json({"client_id": cid}, 201)

            if parts == ["api", "jobs"]:
                client = c.execute("SELECT * FROM clients WHERE id=? AND firm_id=?", (data.get("client_id"), firm)).fetchone()
                if not client or not can_access_client(c, user, client["id"]):
                    return self.send_json({"error": "client not found"}, 404)
                period = data.get("period", PERIOD)
                jid = f"job-{client['id']}-{period}"
                c.execute("INSERT OR IGNORE INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                          " VALUES(?,?,?,?,?,?,datetime('now'))",
                          (jid, firm, client["id"], period, "documents_requested", due_date_for(period, client["is_qrmp"])))
                audit(c, firm, jid, actor, "job_created", period)
                c.commit()
                return self.send_json({"job_id": jid}, 201)

            if parts == ["api", "admin", "purge-closed"]:
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                before = data.get("before_period", "0000-00")
                jobs = [r["id"] for r in c.execute("SELECT id FROM jobs WHERE firm_id=? AND status='closed' AND period<?", (firm, before))]
                for jid in jobs:
                    for t in ("invoices", "documents", "exceptions", "communications", "recon_results", "summaries", "recon_runs", "approvals"):
                        c.execute(f"DELETE FROM {t} WHERE job_id=?", (jid,))
                    c.execute("DELETE FROM jobs WHERE id=?", (jid,))
                audit(c, firm, None, actor, "retention_purge_closed_jobs", f"before={before} purged={len(jobs)}")
                c.commit()
                return self.send_json({"purged": len(jobs)})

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
                    hit = c.execute("SELECT * FROM idempotency_keys WHERE firm_id=? AND idem_key=? AND endpoint=?",
                                    (firm, idem_key, endpoint)).fetchone()
                    if hit:
                        if hit["request_hash"] != req_hash:
                            return self.send_json({"error": "Idempotency-Key reused with different payload"}, 409)
                        self._idem_replay = True
                        return self.send_json(json.loads(hit["response_json"]))
                    self._idem_spec = (firm, idem_key, endpoint, req_hash)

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
                    if "/" in filename or "\\" in filename or ".." in filename:
                        return self.send_json({"error": "unsafe filename (path components rejected)"}, 422)
                    safe_name = os.path.basename(filename)
                    if not re.fullmatch(r"[A-Za-z0-9_.\- ]+", safe_name or ""):
                        return self.send_json({"error": "unsafe filename"}, 422)
                    if kind in ("books", "gstr2b"):
                        if not safe_name.lower().endswith(".csv"):
                            return self.send_json({"error": "CSV upload must be a .csv file"}, 422)
                        try:
                            n = _ingest_csv(c, firm, jid, kind, text, safe_name, actor)
                        except ValueError as ve:
                            c.rollback()
                            return self.send_json({"error": str(ve)}, 422)
                        if job["status"] in ("documents_requested", "awaiting_client"):
                            try_transition(c, firm, jid, "documents_received", actor, "upload")
                        try:
                            summary = _run_reconciliation(c, firm, jid, actor)
                        except Exception as ex:
                            c.rollback()
                            c.execute("UPDATE jobs SET attempt_count=attempt_count+1,last_error=? WHERE id=?", (str(ex)[:500], jid))
                            audit(c, firm, jid, actor, "reconciliation_failed", str(ex)[:300])
                            c.commit()
                            return self.send_json({"error": "reconciliation failed; data retained, use retry-reconciliation", "detail": str(ex)[:200]}, 500)
                        c.commit()
                        return self.send_json({"rows": n, "summary": summary, "status": self.new_status(c, jid)})
                    elif kind == "invoice_text":
                        if not safe_name.lower().endswith(".txt"):
                            return self.send_json({"error": "invoice upload must be a .txt file"}, 422)
                        fields, conf = gst_engine.extract_invoice_text(text)
                        h = sha256_hex(text)
                        version = _doc_version(c, firm, jid, kind)
                        doc_id = str(uuid.uuid4())
                        c.execute("INSERT INTO documents(id,firm_id,job_id,filename,kind,content_hash,extracted,confidence,version_no,created_at)"
                                  " VALUES(?,?,?,?,?,?,?,?,?,datetime('now'))",
                                  (doc_id, firm, jid, safe_name, kind, h, json.dumps(fields), json.dumps(conf), version))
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

                if action == "resolve-exception":
                    eid = parts[4] if len(parts) > 4 else data.get("exception_id")
                    ex = c.execute("SELECT * FROM exceptions WHERE id=? AND job_id=?", (eid, jid)).fetchone()
                    if not ex or ex["status"] not in ("open", "awaiting_verification"):
                        return self.send_json({"error": "exception not found/open"}, 404)
                    note = data.get("note", "")
                    # R2 tightening: the resolver must explicitly supply evidence_ref at
                    # resolution time; evidence stored by a client reply alone is not
                    # a resolution attestation.
                    evidence_ref = data.get("evidence_ref") or ""
                    if ex["blocks_filing"] and not evidence_ref:
                        return self.send_json({"error": "evidence_ref required to resolve a blocking financial exception",
                                               "code": "EVIDENCE_REQUIRED"}, 422)
                    if not note:
                        return self.send_json({"error": "resolution_note required"}, 422)
                    invalidate_approval(c, firm, jid, actor, "exception resolved after approval")
                    c.execute("UPDATE exceptions SET status='resolved', resolution_note=?, evidence_ref=?, resolved_by=?,"
                              " resolved_at=datetime('now'), updated_at=datetime('now') WHERE id=?",
                              (note, evidence_ref, actor, eid))
                    c.execute("UPDATE jobs SET human_interventions=human_interventions+1, reviewer_minutes=reviewer_minutes+10 WHERE id=?", (jid,))
                    remaining_block = c.execute(f"SELECT COUNT(*) n FROM exceptions WHERE job_id=? AND status IN {OPEN_EXC} AND blocks_filing=1", (jid,)).fetchone()["n"]
                    if remaining_block == 0 and self.new_status(c, jid) in ("exceptions_open", "awaiting_verification"):
                        try_transition(c, firm, jid, "awaiting_review", actor, "exception_resolved")
                    audit(c, firm, jid, actor, "exception_resolved", f"{note} | evidence={evidence_ref}")
                    c.commit()
                    return self.send_json({"resolved": True, "status": self.new_status(c, jid)})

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
                    c.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?,NULL,datetime('now'))",
                              (str(uuid.uuid4()), firm, jid, pk_hash, data_hash_now,
                               json.dumps(snap_summary), actor, data.get("note", ""), 1 if data.get("override") else 0))
                    apply_transition(c, firm, jid, "approved", actor, "approve")
                    c.execute("UPDATE jobs SET approved_by=?, approved_at=datetime('now'),"
                              " human_interventions=human_interventions+1, reviewer_minutes=reviewer_minutes+15 WHERE id=?", (actor, jid))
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
        finally:
            if getattr(self, "_idem_spec", None) and getattr(self, "_captured", None) and not getattr(self, "_idem_replay", False):
                try:
                    firm_id, key, endpoint, req_hash = self._idem_spec
                    code, obj = self._captured
                    c.execute("INSERT OR IGNORE INTO idempotency_keys VALUES(?,?,?,?,?,datetime('now'))",
                              (firm_id, key, endpoint, req_hash, json.dumps(obj)))
                    c.commit()
                except Exception:
                    pass
            c.close()

    def _reset_request(self, c, data):
        """Always returns the same generic response (no account enumeration).
        In production the token is delivered via the firm's email provider;
        RESET_TOKEN_EXPOSED_FOR_TESTS must never be enabled outside tests."""
        email = (data.get("email") or "").strip().lower()
        u = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        token = None
        if u:
            token = secrets.token_urlsafe(32)
            expires = (utcnow() + timedelta(minutes=RESET_TOKEN_TTL_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
            c.execute("INSERT INTO password_resets VALUES(?,?,?,?,datetime('now'))",
                      (sha256_hex(token), u["id"], expires, ""))
            audit(c, u["firm_id"], None, email, "password_reset_requested", "")
            c.commit()
        resp = {"sent": True, "message": "If an account exists for that email, a reset link has been issued."}
        if token and RESET_TOKEN_EXPOSED_FOR_TESTS:
            resp["reset_token_demo"] = token
        return self.send_json(resp)

    def _reset_confirm(self, c, data):
        token = data.get("token") or ""
        pw = data.get("password") or ""
        if len(pw) < 8:
            return self.send_json({"error": "password must be at least 8 characters"}, 422)
        row = c.execute("SELECT * FROM password_resets WHERE token_hash=?", (sha256_hex(token),)).fetchone()
        if not row or row["used_at"] or row["expires_at"] < utcnow().strftime("%Y-%m-%d %H:%M:%S"):
            return self.send_json({"error": "reset token invalid, expired, or already used"}, 400)
        c.execute("UPDATE password_resets SET used_at=datetime('now') WHERE token_hash=?", (sha256_hex(token),))
        c.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(pw), row["user_id"]))
        c.execute("DELETE FROM sessions WHERE user_id=?", (row["user_id"],))  # revoke all sessions
        u = c.execute("SELECT email,firm_id FROM users WHERE id=?", (row["user_id"],)).fetchone()
        audit(c, u["firm_id"] if u else "auth-unknown", None, u["email"] if u else "", "password_reset_completed", "")
        c.commit()
        return self.send_json({"reset": True})

    def _process_queue(self, c, user, data):
        """Outbound delivery via provider-independent adapters. A configured
        provider URL receives a signed POST; no provider configured means the
        message honestly stays queued (not marked sent/delivered)."""
        firm, actor = user["firm_id"], f"{user['name']} <{user['email']}>"
        limit = min(int(data.get("limit") or 10), 50)
        rows = [dict(r) for r in c.execute(
            "SELECT cm.*, j.client_id FROM communications cm JOIN jobs j ON j.id=cm.job_id"
            " WHERE cm.firm_id=? AND cm.status='queued' ORDER BY cm.created_at LIMIT ?", (firm, limit))]
        delivered = dead = skipped = 0
        for m in rows:
            if not can_access_client(c, user, m["client_id"]):
                continue
            url = PROVIDER_URLS.get(m["channel"], "")
            if not url or not PROVIDER_SECRET:
                skipped += 1
                continue
            payload = json.dumps({"comm_id": m["id"], "channel": m["channel"], "to": m["to_addr"],
                                  "subject": m["subject"], "body": m["body"]}).encode()
            sig = hmac.new(PROVIDER_SECRET.encode(), payload, hashlib.sha256).hexdigest()
            req = urllib.request.Request(url, data=payload, method="POST",
                                         headers={"Content-Type": "application/json", "X-Signature": sig})
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    resp_body = resp.read().decode(errors="ignore")
                    try:
                        provider_id = json.loads(resp_body or "{}").get("id", "")
                    except Exception:
                        provider_id = ""
                    c.execute("UPDATE communications SET status='delivered', attempts=attempts+1, provider_message_id=?, last_error='' WHERE id=?",
                              (str(provider_id), m["id"]))
                    audit(c, firm, m["job_id"], actor, "comm_delivered", f"{m['channel']} provider_id={provider_id}")
                    delivered += 1
            except Exception as ex:
                attempts = (m["attempts"] or 0) + 1
                new_status = "dead_letter" if attempts >= COMMS_MAX_ATTEMPTS else "queued"
                c.execute("UPDATE communications SET status=?, attempts=?, last_error=? WHERE id=?",
                          (new_status, attempts, str(ex)[:300], m["id"]))
                audit(c, firm, m["job_id"], actor, "comm_delivery_failed" + ("_dead_letter" if new_status == "dead_letter" else ""),
                      str(ex)[:200])
                if new_status == "dead_letter":
                    dead += 1
            c.commit()
        return self.send_json({"processed": len(rows), "delivered": delivered, "dead_lettered": dead,
                               "skipped_no_provider": skipped})

    def _webhook_inbound(self, c, data):
        """Provider inbound webhook: HMAC-verified, deduplicated by event_id,
        attachments validated before any workflow effect. A valid reply still
        only moves items to awaiting_verification (never resolves)."""
        if not WEBHOOK_SECRET:
            return self.send_json({"error": "inbound webhook not configured"}, 503)
        sig = self.headers.get("X-Webhook-Signature", "")
        expected = hmac.new(WEBHOOK_SECRET.encode(), self._raw_body or b"", hashlib.sha256).hexdigest()
        if not sig or not secrets.compare_digest(sig, expected):
            audit(c, data.get("firm_id") or "webhook", None, "provider-webhook", "webhook_signature_failed", "")
            c.commit()
            return self.send_json({"error": "invalid webhook signature"}, 401)
        event_id = str(data.get("event_id") or "")
        firm_id = data.get("firm_id") or ""
        job_id = data.get("job_id") or ""
        if not event_id or not job_id:
            return self.send_json({"error": "event_id and job_id required"}, 422)
        for att in data.get("attachments") or []:
            fname = att.get("filename") or ""
            ext = os.path.splitext(fname)[1].lower()
            if ext not in ATTACHMENT_ALLOWLIST:
                audit(c, firm_id or "webhook", None, "provider-webhook", "webhook_attachment_rejected", fname)
                c.commit()
                return self.send_json({"error": f"attachment type rejected: {fname}"}, 422)
            if att.get("content_type") and att["content_type"] != ATTACHMENT_ALLOWLIST[ext]:
                return self.send_json({"error": f"attachment content-type mismatch: {fname}"}, 422)
            if int(att.get("size_bytes") or 0) > ATTACHMENT_MAX_BYTES:
                return self.send_json({"error": f"attachment too large: {fname}"}, 422)
        job_row = c.execute("SELECT j.*, cl.name client_name, cl.contact_email FROM jobs j JOIN clients cl ON cl.id=j.client_id"
                            " WHERE j.id=? AND j.firm_id=?", (job_id, firm_id)).fetchone()
        if not job_row:
            return self.send_json({"error": "job not found for firm"}, 404)
        job = dict(job_row)
        dedupe_key = f"{data.get('provider', 'webhook')}:{event_id}"
        if c.execute("SELECT 1 FROM communications WHERE job_id=? AND event_id=?", (job_id, dedupe_key)).fetchone():
            return self.send_json({"duplicate_event": True, "resolved": 0})
        evidence_ref = data.get("evidence_ref") or ""
        if not evidence_ref and data.get("attachments"):
            evidence_ref = "attachments:" + ",".join(str(a.get("sha256", "")) for a in data["attachments"])
        note = data.get("note") or data.get("body") or "Client response via provider webhook"
        n = _apply_client_response(c, firm_id, job, "provider-webhook", note, evidence_ref,
                                   dedupe_key, f"webhook:{data.get('provider', 'unknown')}",
                                   data.get("from_addr") or job["contact_email"])
        c.commit()
        return self.send_json({"processed": True, "awaiting_verification": n, "resolved": 0,
                               "status": self.new_status(c, job_id)})

    def _record_attempt(self, c, email, success):
        c.execute("INSERT INTO login_attempts(email,success,created_at) VALUES(?,?,datetime('now'))", (email, success))

    def _login(self, c, data):
        email = (data.get("email") or "").strip().lower()
        pw = data.get("password") or ""
        now = utcnow()
        # persistent (DB-backed) throttling: survives restarts, counts failures in window
        window_start = (now - timedelta(minutes=LOGIN_WINDOW_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
        try:
            recent_fails = c.execute("SELECT COUNT(*) n FROM login_attempts WHERE email=? AND success=0 AND created_at>=?",
                                     (email, window_start)).fetchone()["n"]
        except Exception:
            recent_fails = 0
        if recent_fails >= LOGIN_MAX_FAILS_PER_WINDOW:
            self._record_attempt(c, email, 0)
            audit(c, "auth-unknown", None, email, "login_throttled", f"fails={recent_fails}")
            c.commit()
            return self.send_json({"error": "too many failed attempts; try again later"}, 429)
        u = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        pw_ok = bool(u and u["password_hash"] and verify_password(pw, u["password_hash"]))
        if not pw_ok:
            self._record_attempt(c, email, 0)
            audit(c, u["firm_id"] if u else "auth-unknown", None, email, "login_failed", "")
            c.commit()
            return self.send_json({"error": "invalid credentials"}, 401)  # identical for unknown user (no enumeration)
        # MFA second factor (only after password verified; no session issued yet)
        mfa_enabled = bool(u["mfa_enabled"]) if "mfa_enabled" in u.keys() else False
        if mfa_enabled:
            accepted = totp_verify(u["mfa_secret"], data.get("totp") or data.get("mfa_code") or "",
                                   int(u["mfa_last_counter"] or 0))
            if not data.get("totp") and not data.get("mfa_code"):
                audit(c, u["firm_id"], None, email, "login_mfa_challenge", "")
                c.commit()
                return self.send_json({"mfa_required": True, "error": "MFA code required"}, 200)
            if accepted is None:
                self._record_attempt(c, email, 0)
                audit(c, u["firm_id"], None, email, "login_mfa_failed", "")
                c.commit()
                return self.send_json({"mfa_required": True, "error": "invalid MFA code"}, 401)
            c.execute("UPDATE users SET mfa_last_counter=? WHERE id=?", (accepted, u["id"]))
        self._record_attempt(c, email, 1)
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        expires = (now + timedelta(hours=SESSION_TTL_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
        c.execute("INSERT INTO sessions(token_hash,user_id,firm_id,csrf_token,created_at,expires_at,last_seen_at)"
                  " VALUES(?,?,?,?,datetime('now'),?,datetime('now'))",
                  (sha256_hex(token), u["id"], u["firm_id"], csrf, expires))
        audit(c, u["firm_id"], None, f"{u['name']} <{email}>", "login_success", "mfa" if mfa_enabled else "")
        c.commit()
        f = c.execute("SELECT * FROM firms WHERE id=?", (u["firm_id"],)).fetchone()
        body = json.dumps({"user": {k: u[k] for k in ("id", "firm_id", "email", "name", "role")},
                           "firm": dict(f), "csrf_token": csrf}).encode()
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
        c = conn()
        try:
            user, sess = self.session_user(c)
            if not user:
                return self.send_json({"error": "authentication required"}, 401)
            if not self.require_csrf(sess):
                return self.send_json({"error": "CSRF token missing/invalid"}, 403)
            if len(parts) == 3 and parts[0] == "api" and parts[1] == "clients":
                if user["role"] != "ca":
                    return self.send_json({"error": "CA only"}, 403)
                cid = parts[2]
                client = c.execute("SELECT * FROM clients WHERE id=? AND firm_id=?", (cid, user["firm_id"])).fetchone()
                if not client:
                    return self.send_json({"error": "client not found"}, 404)
                jobs = [r["id"] for r in c.execute("SELECT id FROM jobs WHERE client_id=?", (cid,))]
                for jid in jobs:
                    for t in ("invoices", "documents", "exceptions", "communications", "recon_results", "summaries", "recon_runs", "approvals"):
                        c.execute(f"DELETE FROM {t} WHERE job_id=?", (jid,))
                    c.execute("DELETE FROM jobs WHERE id=?", (jid,))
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--seed", action="store_true")
    ap.add_argument("--tls-cert", default=None)
    ap.add_argument("--tls-key", default=None)
    args = ap.parse_args()
    c = conn()
    migrate(c)
    if args.seed or c.execute("SELECT COUNT(*) FROM firms").fetchone()[0] == 0:
        seed_demo(c)
        print("Seeded demo data. Demo logins: ca@sharmaca.in/SharmaCA@123, staff@sharmaca.in/Staff@12345, ca@patelassociates.in/PatelCA@123")
    c.close()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    srv.daemon_threads = True
    if args.tls_cert and args.tls_key:
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        print("TLS enabled. Prefer HTTPS in production; cookies should also get Secure behind a TLS terminator.")
    print(f"GST Close Associate running at http{'s' if args.tls_cert else ''}://127.0.0.1:{args.port}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
