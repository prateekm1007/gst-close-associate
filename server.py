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
import argparse, csv, hashlib, io, json, os, re, secrets, sqlite3, sys, uuid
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
HARD_BLOCKERS = {"INVALID_GSTIN", "INVALID_RECIPIENT_GSTIN", "RECIPIENT_MISMATCH",
                 "DUPLICATE_INVOICE", "DUPLICATE_CROSS_PERIOD", "IMS_REJECTED"}
DEMO_PASSWORDS = {"ca@sharmaca.in": "SharmaCA@123", "staff@sharmaca.in": "Staff@12345",
                  "ca@patelassociates.in": "PatelCA@123"}

# legal workflow transitions
TRANSITIONS = {
    "documents_requested": {"documents_received", "awaiting_client"},
    "documents_received": {"reconciled", "exceptions_open", "awaiting_client", "awaiting_review"},
    "reconciled": {"exceptions_open", "awaiting_review"},
    "exceptions_open": {"awaiting_client", "awaiting_review", "reconciled"},
    "awaiting_client": {"documents_received", "reconciled", "exceptions_open", "awaiting_review", "awaiting_verification"},
    "awaiting_verification": {"exceptions_open", "awaiting_review", "reconciled"},
    "awaiting_review": {"approved", "exceptions_open"},
    "approved": {"filed", "awaiting_review", "exceptions_open"},
    "filed": {"closed"},
    "closed": set(),
}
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


SCHEMA = """
CREATE TABLE IF NOT EXISTS firms(id TEXT PRIMARY KEY, name TEXT, plan TEXT, client_limit INT);
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, firm_id TEXT, email TEXT UNIQUE, name TEXT, role TEXT, password_hash TEXT);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id TEXT, firm_id TEXT, csrf_token TEXT, created_at TEXT, expires_at TEXT);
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
    "users": [("password_hash", "TEXT")],
    "clients": [("is_qrmp", "INT DEFAULT 0")],
    "jobs": [("data_hash", "TEXT"), ("attempt_count", "INT DEFAULT 0"), ("last_error", "TEXT")],
    "documents": [("version_no", "INT DEFAULT 1")],
    "exceptions": [("doc_type", "TEXT DEFAULT 'INV'"), ("evidence_ref", "TEXT DEFAULT ''"), ("updated_at", "TEXT")],
    "communications": [("event_id", "TEXT DEFAULT ''")],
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
    prev, ok = "", True
    for r in c.execute("SELECT * FROM audit_log ORDER BY id ASC"):
        expect = sha256_hex(f"{prev}|{r['firm_id']}|{r['job_id']}|{r['actor']}|{r['action']}|{r['detail']}|{r['created_at']}")
        if r["entry_hash"] and expect != r["entry_hash"]:
            ok = False
        prev = r["entry_hash"] or prev
    return ok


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
        c.execute("INSERT INTO users VALUES(?,?,?,?,?,?)", (uid, fid, email, name, role, hash_password(DEMO_PASSWORDS[email])))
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
    c.executemany("INSERT INTO clients(id,firm_id,name,gstin,state_code,contact_name,contact_email,contact_phone,is_qrmp,created_at)"
                  " VALUES(?,?,?,?,?,?,?,?,?,datetime('now'))", clients)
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
    c.execute("UPDATE jobs SET status='awaiting_review' WHERE id=?", (job_id,))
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
    c.execute("UPDATE jobs SET status=?, data_hash=?, last_error=NULL WHERE id=?", (new_status, data_hash, job_id))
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
    approval = c.execute("SELECT * FROM approvals WHERE job_id=? ORDER BY created_at DESC LIMIT 1", (jid,)).fetchone()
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


def csv_cell(v):
    """Neutralise spreadsheet formula injection in exports (D-29)."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


_login_failures = {}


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
        if sess["expires_at"] < utcnow().strftime("%Y-%m-%d %H:%M:%S"):
            c.execute("DELETE FROM sessions WHERE token_hash=?", (sess["token_hash"],))
            c.commit()
            return None, None
        user = c.execute("SELECT * FROM users WHERE id=?", (sess["user_id"],)).fetchone()
        return user, sess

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
        data = self.body_json()
        self._captured, self._idem_spec, self._idem_replay = None, None, False
        c = conn()
        try:
            # --- login (only unauthenticated mutation) ---
            if parts == ["api", "auth", "login"]:
                return self._login(c, data)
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
                            c.execute("UPDATE jobs SET status='documents_received' WHERE id=?", (jid,))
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
                    to_addr = job["contact_phone"] if channel == "whatsapp" else job["contact_email"]
                    c.execute("INSERT INTO communications VALUES(?,?,?,?,?,?,?,?,?,datetime('now'))",
                              (str(uuid.uuid4()), firm, jid, channel, to_addr,
                               f"GST {job['period']} documents needed - {job['client_name']}", body, "queued_draft", idem_key or ""))
                    if job["status"] in TRANSITIONS and "awaiting_client" in TRANSITIONS[job["status"]]:
                        c.execute("UPDATE jobs SET status='awaiting_client' WHERE id=?", (jid,))
                    audit(c, firm, jid, actor, f"client_followup_queued:{channel}", body[:160])
                    c.commit()
                    return self.send_json({"sent": False, "queued_draft": True, "channel": channel, "to": to_addr, "body": body, "status": self.new_status(c, jid)})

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
                    invalidate_approval(c, firm, jid, actor, "client response changed exception states")
                    ids = data.get("exception_ids") or [r["id"] for r in c.execute(
                        f"SELECT id FROM exceptions WHERE job_id=? AND status IN {OPEN_EXC} AND owner='client'", (jid,))]
                    n = 0
                    for eid in ids:
                        cur = c.execute("UPDATE exceptions SET status='awaiting_verification', evidence_ref=?, resolution_note=?,"
                                        " updated_at=datetime('now') WHERE id=? AND job_id=? AND status='open'",
                                        (evidence_ref, note, eid, jid))
                        n += cur.rowcount
                    c.execute("INSERT INTO communications VALUES(?,?,?,?,?,?,?,?,?,datetime('now'))",
                              (str(uuid.uuid4()), firm, jid, "client_reply", job["contact_email"],
                               f"Client reply {job['period']}", note, "recorded", event_id))
                    blocking = c.execute(f"SELECT COUNT(*) n FROM exceptions WHERE job_id=? AND status IN {OPEN_EXC} AND blocks_filing=1", (jid,)).fetchone()["n"]
                    newst = "exceptions_open" if blocking else "awaiting_review"
                    if job["status"] in TRANSITIONS and newst in TRANSITIONS.get(job["status"], {"awaiting_review", "exceptions_open"}):
                        c.execute("UPDATE jobs SET status=? WHERE id=?", (newst, jid))
                    audit(c, firm, jid, "client-coordinator", "client_reply_recorded_awaiting_verification",
                          f"evidence_ref={evidence_ref or 'NONE'} items={n}")
                    c.commit()
                    return self.send_json({"awaiting_verification": n, "resolved": 0, "evidence_ref": evidence_ref,
                                           "status": self.new_status(c, jid)})

                if action == "resolve-exception":
                    eid = parts[4] if len(parts) > 4 else data.get("exception_id")
                    ex = c.execute("SELECT * FROM exceptions WHERE id=? AND job_id=?", (eid, jid)).fetchone()
                    if not ex or ex["status"] not in ("open", "awaiting_verification"):
                        return self.send_json({"error": "exception not found/open"}, 404)
                    note = data.get("note", "")
                    evidence_ref = data.get("evidence_ref") or ex["evidence_ref"] or ""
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
                        c.execute("UPDATE jobs SET status='awaiting_review' WHERE id=?", (jid,))
                    audit(c, firm, jid, actor, "exception_resolved", f"{note} | evidence={evidence_ref}")
                    c.commit()
                    return self.send_json({"resolved": True, "status": self.new_status(c, jid)})

                if action == "approve":
                    if user["role"] != "ca":
                        audit(c, firm, jid, actor, "approval_rejected_non_ca", "")
                        c.commit()
                        return self.send_json({"error": "Only the CA reviewer can approve a filing package"}, 403)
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
                    if job["status"] not in ("awaiting_review", "exceptions_open", "reconciled", "awaiting_verification"):
                        return self.send_json({"error": f"Cannot approve from status {job['status']}"}, 409)
                    # immutable snapshot bound to the exact package + data version
                    fresh = dict(job_or_none(c, user, jid))
                    summary = _run_reconciliation(c, firm, jid, actor) if not c.execute("SELECT summary FROM summaries WHERE job_id=?", (jid,)).fetchone() else None
                    detail_s = c.execute("SELECT summary FROM summaries WHERE job_id=?", (jid,)).fetchone()
                    snap_summary = json.loads(detail_s["summary"]) if detail_s else (summary or {})
                    data_hash_now = _data_hash(c, jid)
                    c.execute("UPDATE jobs SET data_hash=? WHERE id=?", (data_hash_now, jid))
                    fresh["data_hash"] = data_hash_now
                    pk_hash = compute_package_hash(c, firm, fresh)
                    c.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?,NULL,datetime('now'))",
                              (str(uuid.uuid4()), firm, jid, pk_hash, data_hash_now,
                               json.dumps(snap_summary), actor, data.get("note", ""), 1 if data.get("override") else 0))
                    c.execute("UPDATE jobs SET status='approved', approved_by=?, approved_at=datetime('now'),"
                              " human_interventions=human_interventions+1, reviewer_minutes=reviewer_minutes+15 WHERE id=?", (actor, jid))
                    audit(c, firm, jid, actor, "ca_approved" + ("_WITH_OVERRIDE" if data.get("override") else ""),
                          f"package_hash={pk_hash[:16]} note={data.get('note','')}")
                    c.commit()
                    return self.send_json({"approved": True, "status": "approved", "package_hash": pk_hash,
                                           "blocking_overridden": len(soft_blocking)})

                if action == "record-filing":
                    if job["status"] != "approved":
                        return self.send_json({"error": "Filing can only be recorded after CA approval"}, 409)
                    ack = (data.get("acknowledgement") or "").strip()
                    if not ack:
                        return self.send_json({"error": "acknowledgement required - record the reference issued after the authorised filing process"}, 422)
                    approval = c.execute("SELECT * FROM approvals WHERE job_id=? AND firm_id=? ORDER BY created_at DESC LIMIT 1", (jid, firm)).fetchone()
                    if not approval or approval["invalidated_at"]:
                        return self.send_json({"error": "approval snapshot missing/invalidated; re-approval required", "code": "APPROVAL_INVALIDATED"}, 409)
                    current_hash = compute_package_hash(c, firm, dict(job))
                    if current_hash != approval["package_hash"]:
                        return self.send_json({"error": "data changed since approval (package hash mismatch); re-approval required",
                                               "code": "APPROVAL_STALE"}, 409)
                    c.execute("UPDATE jobs SET status='filed', filing_ack=? WHERE id=?", (ack, jid))
                    audit(c, firm, jid, actor, "filing_acknowledgement_recorded", ack)
                    c.commit()
                    return self.send_json({"filed_recorded": True, "acknowledgement": ack, "status": "filed",
                                           "note": "Acknowledgement recorded; this does not by itself prove portal submission."})

                if action == "close":
                    if job["status"] != "filed":
                        return self.send_json({"error": "Close only after filing is recorded"}, 409)
                    c.execute("UPDATE jobs SET status='closed' WHERE id=?", (jid,))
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

    def _login(self, c, data):
        email = (data.get("email") or "").strip().lower()
        pw = data.get("password") or ""
        now = utcnow()
        fails = [t for t in _login_failures.get(email, []) if (now - t).total_seconds() < 60]
        _login_failures[email] = fails
        if len(fails) >= 10:
            return self.send_json({"error": "too many failed attempts; try again later"}, 429)
        u = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if not u or not u["password_hash"] or not verify_password(pw, u["password_hash"]):
            fails.append(now)
            audit(c, u["firm_id"] if u else "auth-unknown", None, email, "login_failed", "")
            c.commit()
            return self.send_json({"error": "invalid credentials"}, 401)
        _login_failures.pop(email, None)
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        expires = (now + timedelta(hours=SESSION_TTL_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
        c.execute("INSERT INTO sessions VALUES(?,?,?,?,datetime('now'),?)",
                  (sha256_hex(token), u["id"], u["firm_id"], csrf, expires))
        audit(c, u["firm_id"], None, f"{u['name']} <{email}>", "login_success", "")
        c.commit()
        f = c.execute("SELECT * FROM firms WHERE id=?", (u["firm_id"],)).fetchone()
        body = json.dumps({"user": {k: u[k] for k in ("id", "firm_id", "email", "name", "role")},
                           "firm": dict(f), "csrf_token": csrf}).encode()
        self._captured = (200, json.loads(body))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Set-Cookie", f"gst_session={token}; HttpOnly; SameSite=Strict; Path=/")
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
