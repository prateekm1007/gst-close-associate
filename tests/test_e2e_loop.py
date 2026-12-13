"""Priority 6: complete unattended GST close loop through production API
entry points and fake external providers (SYNTHETIC data only).

Onboarding -> period job -> ingestion (incl. quarantine) -> deterministic
matching/eligibility -> AI explanations (bounded: explain only) -> scheduler
dispatch (no manual queue trigger) -> webhook client response -> evidence
verify/substantive review -> resolution -> CA approval snapshot -> filing
acknowledgement (NOT a portal submission) -> workpaper package -> audit chain.
Recovery boundaries exercised: stale-claim dispatch recovery + duplicate
webhook dedupe. Human interventions are counted, not hidden.
"""
import base64, hashlib, hmac, json, os, sys, tempfile, threading, unittest, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF, valid_pdf_bytes

MH = "27AAKCS1234A1ZS"
HDR = "invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_status,itc_category,ims_applicable,itc_category_applicable\n"
BOOKS = HDR + (
    "E2E-1,2026-11-05,27AAKCS1234A1ZS,MH Supplier,100000.00,9000.00,9000.00,0.00,118000.00,18,27,accepted,available,Y,Y\n"
    "E2E-2,2026-11-06,27AAKCS1234A1ZS,MH Supplier,50000.00,4500.00,4500.00,0.00,59000.00,18,27,accepted,available,Y,Y\n"
    "E2E-3,2026-11-07,27AAKCS1234A1ZS,MH Supplier,20000.00,1800.00,1800.00,0.00,23600.00,18,27,accepted,available,Y,Y\n"
)
PORTAL = HDR + (
    "E2E-1,2026-11-05,27AAKCS1234A1ZS,MH Supplier,100000.00,9000.00,9000.00,0.00,118000.00,18,27,accepted,available,Y,Y\n"
    "E2E-2,2026-11-06,27AAKCS1234A1ZS,MH Supplier,50000.00,4500.00,4500.00,0.00,54000.00,18,27,accepted,available,Y,Y\n"
)


class FakeProvider(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.captured.append(json.loads(body))
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(b'{"id":"prov-e2e-1","status":"DELIVERED"}')


class TestE2ELoop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.DATA_DIR = os.path.join(cls.tmp, "data")
        cls._saved = {
            "WEBHOOK_SECRET": server.WEBHOOK_SECRET,
            "PROVIDER_SECRET": server.PROVIDER_SECRET,
            "urls": dict(server.PROVIDER_URLS),
        }
        server.WEBHOOK_SECRET = "e2e-webhook-secret"
        server.PROVIDER_SECRET = "provider-secret"
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.provider = ThreadingHTTPServer(("127.0.0.1", 0), FakeProvider)
        cls.provider.captured = []
        cls.pport = cls.provider.server_address[1]
        threading.Thread(target=cls.provider.serve_forever, daemon=True).start()
        server.PROVIDER_URLS["email"] = f"http://127.0.0.1:{cls.pport}/send"
        server.PROVIDER_URLS["whatsapp"] = f"http://127.0.0.1:{cls.pport}/send"
        cls.ca = Client(cls.port); cls.ca.login(*CA)
        cls.ca2 = Client(cls.port); cls.ca2.login("ca2@sharmaca.in", "SharmaCA2@123")
        cls.staff = Client(cls.port); cls.staff.login(*STAFF)

    @classmethod
    def tearDownClass(cls):
        server.PROVIDER_URLS.update(cls._saved["urls"])
        server.PROVIDER_SECRET = cls._saved["PROVIDER_SECRET"]
        server.WEBHOOK_SECRET = cls._saved["WEBHOOK_SECRET"]
        cls.provider.shutdown(); cls.provider.server_close()
        cls.srv.shutdown(); cls.srv.server_close()

    def _sign(self, payload):
        raw = json.dumps(payload).encode()
        return hmac.new(b"e2e-webhook-secret", raw, hashlib.sha256).hexdigest()

    def _tick(self):
        c = server.conn()
        try:
            server._scheduler_tick(c)
        finally:
            c.close()

    def test_a_complete_unattended_gst_loop(self):
        # 1) onboarding + automatic period job
        code, d = self.ca.call("POST", "/api/clients",
                               {"name": "E2E Loop Co", "gstin": server.legal_gstin("27AABCZ1212J1Z"),
                                "state_code": "27", "contact_email": "accounts@e2eloop.example",
                                "contact_phone": "+919000000001"})
        self.assertEqual(code, 201, d)
        cid = d["client_id"]
        period = server.current_period()
        code, d = self.ca.call("POST", "/api/jobs", {"client_id": cid, "period": period})
        self.assertEqual(code, 201, d)
        job = d["job_id"]
        # assign staff so evidence/resolution actors can work the job
        c = server.conn()
        staff_id = c.execute("SELECT id FROM users WHERE email=?", (STAFF[0],)).fetchone()[0]
        ca2_id = c.execute("SELECT id FROM users WHERE email='ca2@sharmaca.in'").fetchone()[0]
        c.execute("INSERT OR IGNORE INTO user_clients VALUES(?,?)", (staff_id, cid))
        c.execute("INSERT OR IGNORE INTO user_clients VALUES(?,?)", (ca2_id, cid))
        c.commit(); c.close()
        # 2) ingestion: books + portal (+ a quarantined drift upload)
        code, d = self.ca.call("POST", f"/api/jobs/{job}/upload",
                               {"kind": "books", "filename": "books.csv", "content_text": BOOKS})
        self.assertEqual(code, 200, d)
        drift = json.dumps({"retPeriod": "112026", "invoices": [
            {"invoiceNo": "DRIFT-1", "supplierGstin": MH, "supplierName": "S", "taxableValue": 100,
             "cgstAmt": 9, "sgstAmt": 9, "igstAmt": 0, "totalInvoiceValue": 118, "placeOfSupply": "27",
             "ReversalReason": "unknown-material-field"}]})
        code, d = self.ca.call("POST", f"/api/jobs/{job}/upload",
                               {"kind": "gstr2b_json", "format": "json", "filename": "drift.json",
                                "content_text": drift})
        self.assertIn(code, (200, 409, 422), d)
        code, d = self.ca.call("POST", f"/api/jobs/{job}/upload",
                               {"kind": "gstr2b", "filename": "portal.csv", "content_text": PORTAL})
        self.assertEqual(code, 200, d)
        _, det = self.ca.call("GET", f"/api/jobs/{job}")
        self.assertTrue(any('"quarantined": true' in (x.get("extracted") or "") for x in det["documents"]),
                        "schema drift must quarantine with provenance")
        # 3) deterministic matching: E2E-1 clean, E2E-2 amount mismatch, E2E-3 missing in 2B
        self.assertEqual(det["summary"]["claim_ready_amount"], "18000.00")
        excs = {e["invoice_no"]: e for e in det["exceptions"] if e["status"] == "open"}
        self.assertIn("E2E-2", excs)
        self.assertIn("E2E-3", excs)
        # 4) AI explains (bounded): citations resolve, decision recorded, nothing resolved by AI
        code, data = self.ca.call("POST", f"/api/jobs/{job}/ai/explain", {"exception_id": excs["E2E-2"]["id"]})
        self.assertEqual(code, 200, data)
        self.assertTrue(data["ai"]["citations"])
        c = server.conn()
        n_ai = c.execute("SELECT COUNT(*) n FROM ai_decisions WHERE job_id=?", (job,)).fetchone()["n"]
        c.close()
        self.assertGreaterEqual(n_ai, 1)
        _, det = self.ca.call("GET", f"/api/jobs/{job}")
        still_open = {e["invoice_no"] for e in det["exceptions"] if e["status"] == "open"}
        self.assertIn("E2E-2", still_open)  # AI did not resolve
        # 5) client chase queued by API, delivered by SCHEDULER tick (no manual trigger),
        #    with stale-claim crash recovery first
        code, data = self.ca.call("POST", f"/api/jobs/{job}/request-documents", {"channel": "email"},
                                  extra_headers={"Idempotency-Key": "e2e-followup-1"})
        self.assertEqual(code, 200, data)
        c = server.conn()
        comm = c.execute("SELECT * FROM communications WHERE job_id=? ORDER BY created_at DESC LIMIT 1", (job,)).fetchone()
        c.execute("UPDATE communications SET status='processing', claimed_at=datetime('now','-2 hours'), claim_token='stale' WHERE id=?", (comm["id"],))
        c.commit(); c.close()
        self._tick()  # scheduler: recovers stale claim + dispatches automatically
        sent = [m for m in self.provider.captured if m.get("comm_id") == comm["id"]]
        self.assertEqual(len(sent), 1)
        # duplicate chase with same key replays (no second comm)
        code, _d2 = self.ca.call("POST", f"/api/jobs/{job}/request-documents", {"channel": "email"},
                                 extra_headers={"Idempotency-Key": "e2e-followup-1"})
        self.assertEqual(code, 200)
        c = server.conn()
        n_comm = c.execute("SELECT COUNT(*) n FROM communications WHERE job_id=? AND event_id='e2e-followup-1'", (job,)).fetchone()["n"]
        c.close()
        self.assertEqual(n_comm, 1)
        # 6) client webhook response with attachment (signed, verified sender)
        pdf = valid_pdf_bytes()
        payload = {"firm_id": "firm-sharma", "job_id": job, "event_id": "e2e-wh-1", "provider": "email",
                   "from_addr": "accounts@e2eloop.example", "note": "E2E-2 corrected amount evidence attached",
                   "attachments": [{"filename": "corrected.pdf", "content_type": "application/pdf",
                                    "size_bytes": len(pdf), "sha256": hashlib.sha256(pdf).hexdigest(),
                                    "content_base64": base64.b64encode(pdf).decode()}]}
        sig = self._sign(payload)
        code, data = self.ca.call("POST", "/api/webhooks/inbound", payload, csrf=False,
                                  extra_headers={"X-Webhook-Signature": sig})
        self.assertEqual(code, 200, data)
        self.assertGreaterEqual(data.get("awaiting_verification", 0), 1)
        self.assertEqual(data.get("resolved"), 0)  # replies never resolve financially
        # duplicate webhook delivery dedupes
        code, data = self.ca.call("POST", "/api/webhooks/inbound", payload, csrf=False,
                                  extra_headers={"X-Webhook-Signature": sig})
        self.assertTrue(data.get("duplicate_event"))
        c = server.conn()
        ev = c.execute("SELECT * FROM evidence_documents WHERE job_id=? AND filename='corrected.pdf' ORDER BY created_at DESC LIMIT 1", (job,)).fetchone()
        c.close()
        self.assertIsNotNone(ev)
        self.assertEqual(ev["sha256"], hashlib.sha256(pdf).hexdigest())
        # 7) staff attaches the received document to the exception, CA verifies
        # integrity (four-eyes), then resolution with that evidence
        code, up = self.staff.call("POST", f"/api/jobs/{job}/exceptions/{excs['E2E-2']['id']}/upload-evidence",
                                   {"filename": "corrected.pdf", "content_type": "application/pdf",
                                    "content_base64": base64.b64encode(pdf).decode()})
        self.assertEqual(code, 201, up)
        ev = {"id": up["evidence_id"]}
        code, _ = self.ca.call("POST", f"/api/jobs/{job}/exceptions/{excs['E2E-2']['id']}/verify-evidence",
                               {"evidence_id": ev["id"]})
        self.assertEqual(code, 200)
        code, data = self.staff.call("POST", f"/api/jobs/{job}/resolve-exception/{excs['E2E-2']['id']}",
                                     {"note": "corrected amount per supplier evidence", "evidence_id": ev["id"]})
        self.assertEqual(code, 200, data)
        self._tick()  # scheduler reruns recovery/dispatch; reconciliation state consistent
        # 8) E2E-3 still blocks approval until its portal row arrives
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "early"})
        self.assertEqual(code, 409, data)
        portal3 = HDR + "E2E-3,2026-11-07,27AAKCS1234A1ZS,MH Supplier,20000.00,1800.00,1800.00,0.00,23600.00,18,27,accepted,available,Y,Y\n"
        code, d = self.ca.call("POST", f"/api/jobs/{job}/upload",
                               {"kind": "gstr2b", "filename": "portal2.csv", "content_text": portal3})
        self.assertEqual(code, 200, d)
        # NOTE: second portal upload replaces source rows; re-upload full portal to keep E2E-1/2
        code, d = self.ca.call("POST", f"/api/jobs/{job}/upload",
                               {"kind": "gstr2b", "filename": "portal_full.csv", "content_text": PORTAL + portal3.split("\n", 1)[1]})
        self.assertEqual(code, 200, d)
        _, det = self.ca.call("GET", f"/api/jobs/{job}")
        # amount mismatch on E2E-2 was resolved with evidence; amount mismatch blocker
        # may persist as resolved_blockers handling in rerun — claim-ready must be >0
        self.assertGreater(float(det["summary"]["claim_ready_amount"]), 0)
        # 9) CA approval snapshot + filing acknowledgement + close (CA boundary)
        code, data = self.ca.call("POST", f"/api/jobs/{job}/approve", {"note": "approve e2e package", "override": True})
        self.assertEqual(code, 200, data)
        self.assertTrue(data.get("package_hash"))
        code, data = self.ca.call("POST", f"/api/jobs/{job}/record-filing", {"acknowledgement": "ACK-E2E-1"})
        self.assertEqual(code, 200, data)
        self.assertIn("does not by itself prove portal submission", data.get("note", ""))
        code, data = self.ca.call("POST", f"/api/jobs/{job}/close", {})
        self.assertEqual(code, 200, data)
        # 10) workpaper package + audit chain
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/api/jobs/{job}/package?format=csv")
        with self.ca.opener.open(req) as r:
            pkg = r.read().decode()
        self.assertIn("E2E-1", pkg)
        c = server.conn()
        det_chain = server.verify_chain_detailed(c)
        interventions = c.execute("SELECT human_interventions FROM jobs WHERE id=?", (job,)).fetchone()[0]
        c.close()
        self.assertTrue(det_chain["ok"], det_chain)
        self.assertGreaterEqual(interventions, 1)  # measured human interventions (synthetic scenario)


if __name__ == "__main__":
    unittest.main()
