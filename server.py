"""GST Close Associate - vertical AI employee for Indian CA firms (MVP).

Single-file stdlib server: SQLite, tenant isolation, workflow state machine,
deterministic GST reconciliation (gst_engine.py), client follow-up loop,
CA approval gate, audit trail, filing-package export.

Run:  python server.py [--port 8000] [--seed]
Demo login (no password in MVP): ca@sharmaca.in / staff@sharmaca.in /
ca@patelassociates.in  (chosen via X-User-Email header by the UI picker)
"""
import argparse, csv, hashlib, io, json, os, sqlite3, sys, uuid
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gst_engine
from gst_engine import D, q, validate_gstin, gstin_checksum_digit

ROOT = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(ROOT, "gst.db")
PERIOD = "2026-11"  # Nov 2026 return month; GSTR-3B due 20 Dec 2026

# workflow states: documents_requested -> documents_received -> reconciled
#   -> exceptions_open -> awaiting_client -> awaiting_review -> approved -> filed -> closed
TRANSITIONS = {
    "documents_requested": {"documents_received", "awaiting_client"},
    "documents_received": {"reconciled", "exceptions_open", "awaiting_client"},
    "reconciled": {"exceptions_open", "awaiting_review"},
    "exceptions_open": {"awaiting_client", "awaiting_review", "reconciled"},
    "awaiting_client": {"documents_received", "reconciled", "exceptions_open", "awaiting_review"},
    "awaiting_review": {"approved", "exceptions_open"},
    "approved": {"filed"},
    "filed": {"closed"},
    "closed": set(),
}


def legal_gstin(base14):
    return base14 + gstin_checksum_digit(base14)


SCHEMA = """
CREATE TABLE IF NOT EXISTS firms(id TEXT PRIMARY KEY, name TEXT, plan TEXT, client_limit INT);
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, firm_id TEXT, email TEXT UNIQUE, name TEXT, role TEXT);
CREATE TABLE IF NOT EXISTS clients(id TEXT PRIMARY KEY, firm_id TEXT, name TEXT, gstin TEXT, state_code TEXT,
  contact_name TEXT, contact_email TEXT, contact_phone TEXT, active INT DEFAULT 1, created_at TEXT);
CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, firm_id TEXT, client_id TEXT, period TEXT, status TEXT,
  due_date TEXT, human_interventions INT DEFAULT 0, reviewer_minutes INT DEFAULT 0,
  approved_by TEXT, approved_at TEXT, filing_ack TEXT, created_at TEXT, UNIQUE(client_id, period));
CREATE TABLE IF NOT EXISTS invoices(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, source TEXT, invoice_no TEXT,
  date TEXT, supplier_gstin TEXT, supplier_name TEXT, taxable TEXT, cgst TEXT, sgst TEXT, igst TEXT, total TEXT, gst_rate TEXT);
CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, filename TEXT, kind TEXT,
  content_hash TEXT, extracted TEXT, confidence TEXT, created_at TEXT, UNIQUE(job_id, content_hash));
CREATE TABLE IF NOT EXISTS exceptions(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, fingerprint TEXT, type TEXT,
  severity TEXT, invoice_no TEXT, supplier_gstin TEXT, supplier_name TEXT, explanation TEXT,
  recommended_action TEXT, owner TEXT, blocks_filing INT, evidence TEXT, amount TEXT,
  status TEXT DEFAULT 'open', resolution_note TEXT, resolved_by TEXT, resolved_at TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS communications(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, channel TEXT,
  to_addr TEXT, subject TEXT, body TEXT, status TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, firm_id TEXT, job_id TEXT,
  actor TEXT, action TEXT, detail TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS recon_results(id TEXT PRIMARY KEY, firm_id TEXT, job_id TEXT, source TEXT, status TEXT,
  invoice_no TEXT, supplier_gstin TEXT, supplier_name TEXT, taxable TEXT, tax TEXT, total TEXT);
CREATE TABLE IF NOT EXISTS summaries(job_id TEXT PRIMARY KEY, firm_id TEXT, summary TEXT, created_at TEXT);
"""


def conn():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c


def audit(c, firm_id, job_id, actor, action, detail=""):
    c.execute("INSERT INTO audit_log(firm_id,job_id,actor,action,detail,created_at) VALUES(?,?,?,?,?,datetime('now'))",
              (firm_id, job_id, actor, action, detail))
    # audit rows are append-only by convention: no route mutates them


def due_date_for(period):
    y, m = map(int, period.split("-"))
    m2 = m + 1
    y2 = y + (m2 - 1) // 12
    m2 = (m2 - 1) % 12 + 1
    return date(y2, m2, 20).isoformat()  # GSTR-3B due 20th of following month


def parse_csv_rows(text):
    rows = []
    rdr = csv.DictReader(io.StringIO(text))
    for r in rdr:
        if not r.get("invoice_no"):
            continue
        rows.append({(k or "").strip().lower(): (v or "").strip() for k, v in r.items()})
    return rows


def seed_demo(c):
    if c.execute("SELECT COUNT(*) FROM firms").fetchone()[0]:
        return
    c.executescript(SCHEMA)
    firms = [("firm-sharma", "Sharma & Co. Chartered Accountants", "Growth", 75),
             ("firm-patel", "Patel Associates", "Solo", 20)]
    c.executemany("INSERT INTO firms VALUES(?,?,?,?)", firms)
    users = [("u-sharma-ca", "firm-sharma", "ca@sharmaca.in", "R. Sharma, FCA (Reviewer)", "ca"),
             ("u-sharma-staff", "firm-sharma", "staff@sharmaca.in", "Priya Nair (Staff)", "staff"),
             ("u-patel-ca", "firm-patel", "ca@patelassociates.in", "A. Patel, FCA (Reviewer)", "ca")]
    c.executemany("INSERT INTO users VALUES(?,?,?,?,?)", users)
    clients = [
        ("cl-acme", "firm-sharma", "Acme Retail Pvt Ltd", legal_gstin("27AABCA7788B1Z"), "27",
         "Rohan Mehta", "accounts@acmeretail.example", "+91 98200 11111"),
        ("cl-verde", "firm-sharma", "Verde Foods LLP", legal_gstin("29AAKCV3344C1Z"), "29",
         "Kavya Rao", "finance@verdefoods.example", "+91 98450 22222"),
        ("cl-northwind", "firm-sharma", "Northwind Textiles", legal_gstin("24AAKCN5566D1Z"), "24",
         "Dev Shah", "accounts@northwind.example", "+91 98980 33333"),
        ("cl-patel1", "firm-patel", "Patel Client Traders", legal_gstin("27AABCP9900E1Z"), "27",
         "Imran Sheikh", "imran@patelclient.example", "+91 98111 44444"),
    ]
    c.executemany("INSERT INTO clients(id,firm_id,name,gstin,state_code,contact_name,contact_email,contact_phone,created_at)"
                  " VALUES(?,?,?,?,?,?,?,?,datetime('now'))", [x[:8] for x in clients])
    for cid, fid, *_ in clients:
        jid = f"job-{cid}-{PERIOD}"
        c.execute("INSERT INTO jobs(id,firm_id,client_id,period,status,due_date,created_at) VALUES(?,?,?,?,?,?,datetime('now'))",
                  (jid, fid, cid, PERIOD, "documents_requested", due_date_for(PERIOD)))
    c.commit()
    # Acme: load sample books + 2B and run reconciliation (the demo storyline)
    with open(os.path.join(ROOT, "sample_data", "purchase_register.csv")) as f:
        _ingest_csv(c, "firm-sharma", "job-cl-acme-2026-11", "books", f.read(), "purchase_register.csv", "system:seed")
    with open(os.path.join(ROOT, "sample_data", "gstr2b.csv")) as f:
        _ingest_csv(c, "firm-sharma", "job-cl-acme-2026-11", "gstr2b", f.read(), "gstr2b.csv", "system:seed")
    _run_reconciliation(c, "firm-sharma", "job-cl-acme-2026-11", "system:seed")
    c.commit()


def _ingest_csv(c, firm_id, job_id, source, text, filename, actor):
    rows = parse_csv_rows(text)
    c.execute("DELETE FROM invoices WHERE job_id=? AND source=?", (job_id, source))  # idempotent re-upload
    for r in rows:
        c.execute("INSERT INTO invoices VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (str(uuid.uuid4()), firm_id, job_id, source, r.get("invoice_no", ""), r.get("date", ""),
                   r.get("supplier_gstin", ""), r.get("supplier_name", ""), r.get("taxable", "0"),
                   r.get("cgst", "0"), r.get("sgst", "0"), r.get("igst", "0"), r.get("total", ""), r.get("gst_rate", "")))
    h = hashlib.sha256(text.encode()).hexdigest()
    c.execute("INSERT OR IGNORE INTO documents(id,firm_id,job_id,filename,kind,content_hash,extracted,confidence,created_at)"
              " VALUES(?,?,?,?,?,?,?,?,datetime('now'))",
              (str(uuid.uuid4()), firm_id, job_id, filename, source, h,
               json.dumps({"rows": len(rows)}), json.dumps({"rows": 1.0})))
    audit(c, firm_id, job_id, actor, f"document_ingested:{source}", f"{filename} ({len(rows)} rows)")
    return len(rows)


def fingerprint(exc):
    return hashlib.sha256(f"{exc['type']}|{exc['invoice_no']}|{exc['supplier_gstin']}|{exc.get('amount','')}".encode()).hexdigest()[:24]


def _run_reconciliation(c, firm_id, job_id, actor):
    job = c.execute("SELECT * FROM jobs WHERE id=? AND firm_id=?", (job_id, firm_id)).fetchone()
    client = c.execute("SELECT state_code FROM clients WHERE id=?", (job["client_id"],)).fetchone()
    buyer_state = client["state_code"] if client else ""

    def load(source):
        out = []
        for r in c.execute("SELECT * FROM invoices WHERE job_id=? AND source=?", (job_id, source)):
            out.append({k: r[k] for k in r.keys() if k not in ("id", "firm_id", "job_id", "source")})
        return out

    books, portal = load("books"), load("gstr2b")
    results, exceptions, summary = gst_engine.reconcile(books, portal, buyer_state)
    # preserve prior resolutions by fingerprint (client replies / staff actions survive re-runs)
    prior = {r["fingerprint"]: dict(r) for r in
             c.execute("SELECT * FROM exceptions WHERE job_id=? AND status='resolved'", (job_id,))}
    c.execute("DELETE FROM recon_results WHERE job_id=?", (job_id,))
    c.execute("DELETE FROM exceptions WHERE job_id=? AND status='open'", (job_id,))
    c.execute("DELETE FROM summaries WHERE job_id=?", (job_id,))
    for r in results:
        c.execute("INSERT INTO recon_results VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                  (str(uuid.uuid4()), firm_id, job_id, r["source"], r["status"], r["invoice_no"],
                   r["supplier_gstin"], r["supplier_name"], r["taxable"], r["tax"], r["total"]))
    for e in exceptions:
        fp = fingerprint(e)
        if fp in prior:
            continue  # already resolved with evidence; do not resurrect
        c.execute("INSERT INTO exceptions(id,firm_id,job_id,fingerprint,type,severity,invoice_no,supplier_gstin,"
                  "supplier_name,explanation,recommended_action,owner,blocks_filing,evidence,amount,status,created_at)"
                  " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'))",
                  (str(uuid.uuid4()), firm_id, job_id, fp, e["type"], e["severity"], e["invoice_no"],
                   e["supplier_gstin"], e["supplier_name"], e["explanation"], e["recommended_action"],
                   e["owner"], 1 if e["blocks_filing"] else 0, e["evidence"], e["amount"], "open"))
    c.execute("INSERT INTO summaries VALUES(?,?,?,datetime('now'))", (job_id, firm_id, json.dumps(summary)))
    open_blocking = c.execute("SELECT COUNT(*) FROM exceptions WHERE job_id=? AND status='open' AND blocks_filing=1",
                              (job_id,)).fetchone()[0]
    new_status = "exceptions_open" if open_blocking else "awaiting_review"
    if job["status"] in TRANSITIONS and new_status not in TRANSITIONS.get(job["status"], set()):
        # allow direct move from early states after first upload
        if job["status"] in ("documents_requested", "documents_received", "awaiting_client"):
            pass
        else:
            new_status = job["status"]
    c.execute("UPDATE jobs SET status=? WHERE id=?", (new_status, job_id))
    audit(c, firm_id, job_id, actor, "reconciliation_run",
          f"matched={summary['matched']}/{summary['books_count']} exceptions={summary['exceptions']} blocking={summary['blocking']} status={new_status}")
    return summary


def job_or_none(c, firm_id, job_id):
    return c.execute("SELECT j.*, cl.name client_name, cl.state_code, cl.contact_email, cl.contact_phone, cl.contact_name"
                     " FROM jobs j JOIN clients cl ON cl.id=j.client_id WHERE j.id=? AND j.firm_id=?",
                     (job_id, firm_id)).fetchone()


def job_detail(c, firm_id, job):
    jid = job["id"]
    s = c.execute("SELECT summary FROM summaries WHERE job_id=?", (jid,)).fetchone()
    return {
        "id": jid, "client_id": job["client_id"], "client_name": job["client_name"], "period": job["period"],
        "status": job["status"], "due_date": job["due_date"], "human_interventions": job["human_interventions"],
        "reviewer_minutes": job["reviewer_minutes"], "approved_by": job["approved_by"], "filing_ack": job["filing_ack"],
        "contact": {"name": job["contact_name"], "email": job["contact_email"], "phone": job["contact_phone"]},
        "summary": json.loads(s["summary"]) if s else None,
        "results": [dict(r) for r in c.execute("SELECT * FROM recon_results WHERE job_id=? ORDER BY invoice_no", (jid,))],
        "exceptions": [dict(r) for r in c.execute("SELECT * FROM exceptions WHERE job_id=? ORDER BY blocks_filing DESC, created_at", (jid,))],
        "documents": [dict(r) for r in c.execute("SELECT id,filename,kind,extracted,confidence,created_at FROM documents WHERE job_id=? ORDER BY created_at DESC", (jid,))],
        "communications": [dict(r) for r in c.execute("SELECT * FROM communications WHERE job_id=? ORDER BY created_at DESC", (jid,))],
        "audit": [dict(r) for r in c.execute("SELECT * FROM audit_log WHERE job_id=? ORDER BY id DESC LIMIT 60", (jid,))],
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


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    # ---------- helpers ----------
    def user(self, c):
        email = self.headers.get("X-User-Email", "ca@sharmaca.in")
        u = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        return u

    def send_json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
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

    def serve_static(self, path):
        name = {" /": "index.html"}.get(path, path.lstrip("/")) or "index.html"
        if name not in ("index.html", "app.js", "styles.css"):
            name = "index.html"
        fp = os.path.join(ROOT, "static", name)
        if not os.path.exists(fp):
            self.send_response(404); self.end_headers(); return
        data = open(fp, "rb").read()
        ctype = {"index.html": "text/html; charset=utf-8", "app.js": "text/javascript",
                 "styles.css": "text/css"}[name]
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    # ---------- routing ----------
    def do_GET(self):
        p = urlparse(self.path)
        parts = [x for x in p.path.split("/") if x]
        c = conn()
        try:
            u = self.user(c)
            if not u:
                return self.send_json({"error": "unknown user"}, 401)
            firm = u["firm_id"]
            if not parts:
                return self.serve_static("/")
            if parts[0] != "api":
                return self.serve_static(p.path)
            if parts == ["api", "health"]:
                return self.send_json({"ok": True, "firm": firm})
            if parts == ["api", "me"]:
                f = c.execute("SELECT * FROM firms WHERE id=?", (firm,)).fetchone()
                return self.send_json({"user": dict(u), "firm": dict(f)})
            if parts == ["api", "clients"]:
                rows = [dict(r) for r in c.execute("SELECT * FROM clients WHERE firm_id=? ORDER BY name", (firm,))]
                return self.send_json({"clients": rows})
            if parts == ["api", "jobs"]:
                q = parse_qs(p.query)
                period = q.get("period", [None])[0]
                sql = ("SELECT j.*, cl.name client_name FROM jobs j JOIN clients cl ON cl.id=j.client_id"
                       " WHERE j.firm_id=?")
                args = [firm]
                if period:
                    sql += " AND j.period=?"; args.append(period)
                rows = [dict(r) for r in c.execute(sql + " ORDER BY j.due_date, cl.name", args)]
                for r in rows:
                    s = c.execute("SELECT summary FROM summaries WHERE job_id=?", (r["id"],)).fetchone()
                    r["summary"] = json.loads(s["summary"]) if s else None
                    r["open_exceptions"] = c.execute("SELECT COUNT(*) FROM exceptions WHERE job_id=? AND status='open'", (r["id"],)).fetchone()[0]
                    r["blocking"] = c.execute("SELECT COUNT(*) FROM exceptions WHERE job_id=? AND status='open' AND blocks_filing=1", (r["id"],)).fetchone()[0]
                return self.send_json({"jobs": rows})
            if parts == ["api", "metrics"]:
                jobs = c.execute("SELECT COUNT(*) n, COALESCE(SUM(human_interventions),0) hi,"
                                 " COALESCE(SUM(reviewer_minutes),0) mins FROM jobs WHERE firm_id=?", (firm,)).fetchone()
                exc = c.execute("SELECT COUNT(*) n, SUM(blocks_filing) b FROM exceptions WHERE firm_id=? AND status='open'", (firm,)).fetchone()
                total_inv = c.execute("SELECT COUNT(*) n FROM invoices WHERE firm_id=? AND source='books'", (firm,)).fetchone()["n"]
                matched = c.execute("SELECT COUNT(*) n FROM recon_results WHERE firm_id=? AND status='MATCHED'", (firm,)).fetchone()["n"]
                return self.send_json({
                    "jobs": jobs["n"], "clients": c.execute("SELECT COUNT(*) n FROM clients WHERE firm_id=? AND active=1", (firm,)).fetchone()["n"],
                    "open_exceptions": exc["n"] or 0, "blocking": int(exc["b"] or 0),
                    "human_interventions_total": jobs["hi"], "reviewer_minutes_total": jobs["mins"],
                    "books_invoices": total_inv, "matched": matched,
                    "match_rate": round(100.0 * matched / total_inv, 1) if total_inv else None,
                    "interventions_per_client": round((jobs["hi"] or 0) / jobs["n"], 2) if jobs["n"] else 0,
                })
            if len(parts) >= 3 and parts[0] == "api" and parts[1] == "jobs":
                job = job_or_none(c, firm, parts[2])
                if not job:
                    return self.send_json({"error": "job not found (tenant isolation)"}, 404)
                if len(parts) == 3:
                    return self.send_json(job_detail(c, firm, job))
                if parts[3] == "package":
                    return self.package(c, firm, dict(job), p.query)
            return self.send_json({"error": "not found"}, 404)
        finally:
            c.close()

    def package(self, c, firm, job, query):
        detail = job_detail(c, firm, job)
        fmt = parse_qs(query).get("format", ["json"])[0]
        pkg = {
            "package": "GST Close Associate - review-ready filing package",
            "client": job["client_name"], "period": job["period"], "due_date": job["due_date"],
            "status": job["status"], "summary": detail["summary"],
            "exceptions_open": [e for e in detail["exceptions"] if e["status"] == "open"],
            "exceptions_resolved": [e for e in detail["exceptions"] if e["status"] == "resolved"],
            "approval": {"approved_by": job["approved_by"], "filing_ack": job["filing_ack"]},
            "audit_trail": detail["audit"],
            "generated_at": date.today().isoformat(),
            "note": "ITC recommended = tax on MATCHED invoices only. Blocking exceptions must be resolved or explicitly overridden by the CA before filing.",
        }
        if fmt == "csv":
            out = io.StringIO()
            w = csv.writer(out)
            w.writerow(["source", "status", "invoice_no", "supplier", "gstin", "taxable", "tax", "total"])
            for r in detail["results"]:
                w.writerow([r["source"], r["status"], r["invoice_no"], r["supplier_name"], r["supplier_gstin"], r["taxable"], r["tax"], r["total"]])
            body = out.getvalue().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Disposition", f'attachment; filename="workpaper-{job["client_id"]}-{job["period"]}.csv"')
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        if fmt == "html":
            rows = "".join(f"<tr><td>{r['invoice_no']}</td><td>{r['supplier_name']}</td><td>{r['status']}</td><td>{r['tax']}</td></tr>" for r in detail["results"])
            excs = "".join(f"<li><b>{e['type']}</b> {e['invoice_no']}: {e['explanation']} <i>Action: {e['recommended_action']}</i> [{e['status']}]</li>" for e in detail["exceptions"])
            html = (f"<html><head><title>Workpaper</title></head><body><h1>GST Workpaper - {job['client_name']}</h1>"
                    f"<p>Period {job['period']} · Due {job['due_date']} · Status {job['status']}</p>"
                    f"<pre>{json.dumps(detail['summary'], indent=2)}</pre><h2>Reconciliation</h2><table border=1>{rows}</table>"
                    f"<h2>Exceptions</h2><ul>{excs}</ul><h2>Approval</h2><p>Approved by: {job['approved_by']} · Ack: {job['filing_ack']}</p></body></html>")
            body = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        self.send_json(pkg)

    def do_POST(self):
        p = urlparse(self.path)
        parts = [x for x in p.path.split("/") if x]
        data = self.body_json()
        c = conn()
        try:
            u = self.user(c)
            if not u:
                return self.send_json({"error": "unknown user"}, 401)
            firm, actor = u["firm_id"], f"{u['name']} <{u['email']}>"

            if parts == ["api", "clients"]:
                gstin = (data.get("gstin") or "").upper().strip()
                if gstin and not validate_gstin(gstin)[0]:
                    return self.send_json({"error": "client GSTIN invalid: " + validate_gstin(gstin)[1]}, 422)
                cid = "cl-" + uuid.uuid4().hex[:8]
                c.execute("INSERT INTO clients(id,firm_id,name,gstin,state_code,contact_name,contact_email,contact_phone,created_at)"
                          " VALUES(?,?,?,?,?,?,?,?,datetime('now'))",
                          (cid, firm, data.get("name", "Untitled"), gstin, (data.get("state_code") or gstin[:2]),
                           data.get("contact_name", ""), data.get("contact_email", ""), data.get("contact_phone", "")))
                # auto-create this period's recurring job
                c.execute("INSERT OR IGNORE INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                          " VALUES(?,?,?,?,?,?,datetime('now'))",
                          (f"job-{cid}-{PERIOD}", firm, cid, PERIOD, "documents_requested", due_date_for(PERIOD)))
                audit(c, firm, None, actor, "client_onboarded", data.get("name", ""))
                c.commit()
                return self.send_json({"client_id": cid}, 201)

            if parts == ["api", "jobs"]:
                client = c.execute("SELECT * FROM clients WHERE id=? AND firm_id=?", (data.get("client_id"), firm)).fetchone()
                if not client:
                    return self.send_json({"error": "client not found"}, 404)
                period = data.get("period", PERIOD)
                jid = f"job-{client['id']}-{period}"
                c.execute("INSERT OR IGNORE INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                          " VALUES(?,?,?,?,?,?,datetime('now'))",
                          (jid, firm, client["id"], period, "documents_requested", due_date_for(period)))
                audit(c, firm, jid, actor, "job_created", period)
                c.commit()
                return self.send_json({"job_id": jid}, 201)

            if len(parts) >= 4 and parts[0] == "api" and parts[1] == "jobs":
                job = job_or_none(c, firm, parts[2])
                if not job:
                    return self.send_json({"error": "job not found (tenant isolation)"}, 404)
                job = dict(job)
                action = parts[3]
                jid = job["id"]

                if action == "upload":
                    kind = data.get("kind", "books")
                    text = data.get("content_text", "")
                    filename = data.get("filename", f"{kind}.csv")
                    if kind in ("books", "gstr2b"):
                        n = _ingest_csv(c, firm, jid, kind, text, filename, actor)
                        if job["status"] in ("documents_requested", "awaiting_client"):
                            c.execute("UPDATE jobs SET status='documents_received' WHERE id=?", (jid,))
                        summary = _run_reconciliation(c, firm, jid, actor)
                        c.commit()
                        return self.send_json({"rows": n, "summary": summary, "status": new_status(c, jid)})
                    elif kind == "invoice_text":
                        fields, conf = gst_engine.extract_invoice_text(text)
                        h = hashlib.sha256(text.encode()).hexdigest()
                        cur = c.execute("INSERT OR IGNORE INTO documents(id,firm_id,job_id,filename,kind,content_hash,extracted,confidence,created_at)"
                                        " VALUES(?,?,?,?,?,?,?,?,datetime('now'))",
                                        (str(uuid.uuid4()), firm, jid, filename, kind, h, json.dumps(fields), json.dumps(conf)))
                        if fields.get("invoice_no") and fields.get("supplier_gstin"):
                            c.execute("INSERT INTO invoices VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                      (str(uuid.uuid4()), firm, jid, "books", fields["invoice_no"], "",
                                       fields["supplier_gstin"], fields.get("supplier_name", "Extracted from document"),
                                       fields.get("taxable") or "0", fields.get("cgst") or "0", fields.get("sgst") or "0",
                                       fields.get("igst") or "0", fields.get("total") or "", "18"))
                        audit(c, firm, jid, actor, "invoice_document_extracted", filename)
                        c.commit()
                        return self.send_json({"extracted": fields, "confidence": conf, "inserted": bool(cur.rowcount)})
                    return self.send_json({"error": "unknown upload kind"}, 422)

                if action == "run-reconciliation":
                    summary = _run_reconciliation(c, firm, jid, actor)
                    c.commit()
                    return self.send_json({"summary": summary, "status": new_status(c, jid)})

                if action == "request-documents":
                    open_excs = [dict(r) for r in c.execute("SELECT * FROM exceptions WHERE job_id=? AND status='open'", (jid,))]
                    body = data.get("message") or followup_message(job, open_excs)
                    channel = data.get("channel", "whatsapp")
                    to_addr = job["contact_phone"] if channel == "whatsapp" else job["contact_email"]
                    c.execute("INSERT INTO communications VALUES(?,?,?,?,?,?,?,?,datetime('now'))",
                              (str(uuid.uuid4()), firm, jid, channel, to_addr,
                               f"GST {job['period']} documents needed - {job['client_name']}", body, "sent"))
                    if job["status"] in TRANSITIONS and "awaiting_client" in TRANSITIONS[job["status"]]:
                        c.execute("UPDATE jobs SET status='awaiting_client' WHERE id=?", (jid,))
                    audit(c, firm, jid, actor, f"client_followup_sent:{channel}", body[:160])
                    c.commit()
                    return self.send_json({"sent": True, "channel": channel, "to": to_addr, "body": body, "status": new_status(c, jid)})

                if action == "client-reply":
                    note = data.get("note", "Client provided clarification / documents")
                    ids = data.get("exception_ids") or [r["id"] for r in c.execute(
                        "SELECT id FROM exceptions WHERE job_id=? AND status='open' AND owner='client'", (jid,))]
                    n = 0
                    for eid in ids:
                        cur = c.execute("UPDATE exceptions SET status='resolved', resolution_note=?, resolved_by='client via follow-up loop',"
                                        " resolved_at=datetime('now') WHERE id=? AND job_id=? AND status='open'", (note, eid, jid))
                        n += cur.rowcount
                    # FEEDBACK LOOP: resume the interrupted workflow automatically
                    summary = _run_reconciliation(c, firm, jid, actor)
                    audit(c, firm, jid, "client-coordinator", "client_reply_received_workflow_resumed", f"{note} (resolved {n})")
                    c.commit()
                    return self.send_json({"resolved": n, "summary": summary, "status": new_status(c, jid)})

                if action == "resolve-exception":
                    eid = parts[4] if len(parts) > 4 else data.get("exception_id")
                    cur = c.execute("UPDATE exceptions SET status='resolved', resolution_note=?, resolved_by=?, resolved_at=datetime('now')"
                                    " WHERE id=? AND job_id=? AND status='open'", (data.get("note", ""), actor, eid, jid))
                    if not cur.rowcount:
                        return self.send_json({"error": "exception not found/open"}, 404)
                    c.execute("UPDATE jobs SET human_interventions=human_interventions+1, reviewer_minutes=reviewer_minutes+10 WHERE id=?", (jid,))
                    remaining_block = c.execute("SELECT COUNT(*) FROM exceptions WHERE job_id=? AND status='open' AND blocks_filing=1", (jid,)).fetchone()[0]
                    if remaining_block == 0 and new_status(c, jid) == "exceptions_open":
                        c.execute("UPDATE jobs SET status='awaiting_review' WHERE id=?", (jid,))
                    audit(c, firm, jid, actor, "exception_resolved", data.get("note", "")[:160])
                    c.commit()
                    return self.send_json({"resolved": True, "status": new_status(c, jid)})

                if action == "approve":
                    if u["role"] != "ca":
                        return self.send_json({"error": "Only the CA reviewer can approve a filing package"}, 403)
                    blocking = c.execute("SELECT COUNT(*) FROM exceptions WHERE job_id=? AND status='open' AND blocks_filing=1", (jid,)).fetchone()[0]
                    if blocking and not data.get("override"):
                        return self.send_json({"error": f"{blocking} blocking exception(s) open. Resolve them or approve with override=true and a recorded note.", "blocking": blocking}, 409)
                    if job["status"] not in ("awaiting_review", "exceptions_open", "reconciled"):
                        return self.send_json({"error": f"Cannot approve from status {job['status']}"}, 409)
                    c.execute("UPDATE jobs SET status='approved', approved_by=?, human_interventions=human_interventions+1,"
                              " reviewer_minutes=reviewer_minutes+15 WHERE id=?", (actor, jid))
                    audit(c, firm, jid, actor, "ca_approved" + ("_WITH_OVERRIDE" if data.get("override") else ""),
                          data.get("note", "") or ("override of blocking exceptions" if data.get("override") else ""))
                    c.commit()
                    return self.send_json({"approved": True, "status": "approved", "blocking_overridden": blocking})

                if action == "record-filing":
                    if job["status"] != "approved":
                        return self.send_json({"error": "Filing can only be recorded after CA approval"}, 409)
                    ack = data.get("acknowledgement") or ("ACK-" + uuid.uuid4().hex[:10].upper())
                    c.execute("UPDATE jobs SET status='filed', filing_ack=? WHERE id=?", (ack, jid))
                    audit(c, firm, jid, actor, "filing_recorded", ack)
                    c.commit()
                    return self.send_json({"filed": True, "acknowledgement": ack, "status": "filed"})

                if action == "close":
                    if job["status"] != "filed":
                        return self.send_json({"error": "Close only after filing is recorded"}, 409)
                    c.execute("UPDATE jobs SET status='closed' WHERE id=?", (jid,))
                    audit(c, firm, jid, actor, "job_closed", "")
                    c.commit()
                    return self.send_json({"closed": True, "status": "closed"})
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
    args = ap.parse_args()
    c = conn()
    c.executescript(SCHEMA)
    c.commit()
    if args.seed or c.execute("SELECT COUNT(*) FROM firms").fetchone()[0] == 0:
        seed_demo(c)
        print("Seeded demo data (Sharma & Co + Patel Associates).")
    c.close()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"GST Close Associate running at http://127.0.0.1:{args.port}")
    print("Demo users: ca@sharmaca.in (CA) | staff@sharmaca.in (staff) | ca@patelassociates.in (other firm)")
    srv.serve_forever()


if __name__ == "__main__":
    main()
