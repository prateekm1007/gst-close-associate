"""R10 final corrective round (§§1-6): provider URL authority + redirect
refusal, lease fencing, concurrent-claim race, claim-bound receipts
(invoice_text included), doc_type filing snapshots, canonical claim periods.
"""
import base64, json, os, sqlite3, sys, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import gst_engine as e
import server
from test_api import Client, CA, STAFF, valid_pdf_bytes

MH = "27AAKCS1234A1ZS"
HDR = "invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply,ims_status,itc_category,ims_applicable,itc_category_applicable,doc_type,original_invoice_no,original_invoice_date\n"


class TestProviderUrlUnit(unittest.TestCase):
    def test_authority_validation(self):
        saved = server.PRODUCTION_MODE
        try:
            server.PRODUCTION_MODE = True
            self.assertFalse(server._provider_deliverable("https:relative/path"))
            self.assertFalse(server._provider_deliverable("https:///no-host"))
            self.assertFalse(server._provider_deliverable("https://user:pass@127.0.0.1/send"))
            self.assertFalse(server._provider_deliverable("https://127.0.0.1:notaport/send"))
            self.assertFalse(server._provider_deliverable("https://"))
            self.assertFalse(server._provider_deliverable(""))
            self.assertTrue(server._provider_deliverable("https://127.0.0.1:8443/send"))
            self.assertTrue(server._provider_deliverable("HTTPS://Example.TEST/send"))
            server.PRODUCTION_MODE = False
            self.assertFalse(server._provider_deliverable("https:relative"))
            self.assertTrue(server._provider_deliverable("http://127.0.0.1/send"))
        finally:
            server.PRODUCTION_MODE = saved

    def test_all_redirects_rejected(self):
        h = server._NoDowngradeRedirectHandler()
        from urllib.request import Request
        https_req = Request("https://example.test/send", data=b"{}")
        self.assertIsNone(h.redirect_request(https_req, None, 307, "Temporary Redirect", {}, "https://other.test/steal"))
        self.assertIsNone(h.redirect_request(https_req, None, 308, "Permanent Redirect", {}, "https://example.test/same-host"))
        self.assertIsNone(h.redirect_request(https_req, None, 302, "Found", {}, "http://127.0.0.1:9/x"))


class TestCanonicalPeriodUnit(unittest.TestCase):
    """§6: claim_period must be exactly YYYY-MM; suffixes/padding rejected."""

    def _row(self):
        return {"invoice_no": "CP-1", "date": "2026-04-10", "supplier_gstin": MH, "supplier_name": "S",
                "taxable": "10000.00", "cgst": "900.00", "sgst": "900.00", "igst": "0.00",
                "total": "11800.00", "gst_rate": "18", "place_of_supply": "27",
                "ims_status": "accepted", "itc_category": "available"}

    def test_malformed_periods_fail_closed(self):
        b = self._row()
        for bad in ("2026-11junk", "2026-11 ", "2026-1", "2026-13", "2026-00", "26-11", "2026/11"):
            _r, _x, s = e.reconcile([b], [dict(b)], "27", claim_period=bad)
            self.assertEqual(s["claim_ready_amount"], "0.00", bad)

    def test_canonical_and_omitted_periods_still_work(self):
        b = self._row()
        _r, _x, s = e.reconcile([b], [dict(b)], "27", claim_period="2026-11")
        self.assertEqual(s["claim_ready_amount"], "1800.00")
        # QRMP schedule is quarterly: M1 (Oct) GSTR-3B due is after quarter-end, not monthly
        sched = e.filing_schedule("2026-10", True, "27")
        self.assertEqual(sched["gstr3b_due"], "2027-01-22")
        self.assertEqual(sched["quarter_end_period"], "2026-12")


captured_a, captured_b = [], []
redirect_mode = {"on": False}


class ProviderA(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        captured_a.append({"body": body, "path": self.path})
        if redirect_mode["on"]:
            self.send_response(307)
            self.send_header("Location", f"http://127.0.0.1:{ProviderB.port}/capture")
            self.end_headers()
            return
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(b'{"id":"pa-1","status":"DELIVERED"}')


class ProviderB(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        captured_b.append({"body": body, "path": self.path})
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(b'{"id":"pb-1","status":"DELIVERED"}')


class TestCorrective5API(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.DATA_DIR = os.path.join(cls.tmp, "data")
        cls._saved = {
            "GST_RESET_ENCRYPTION_KEY": os.environ.get("GST_RESET_ENCRYPTION_KEY"),
            "WEBHOOK_SECRET": server.WEBHOOK_SECRET,
            "PROVIDER_SECRET": server.PROVIDER_SECRET,
            "RESET_TOKEN_EXPOSED_FOR_TESTS": server.RESET_TOKEN_EXPOSED_FOR_TESTS,
            "PRODUCTION_MODE": server.PRODUCTION_MODE,
            "urls": dict(server.PROVIDER_URLS),
        }
        server.WEBHOOK_SECRET = "global-secret"
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = False
        server.PROVIDER_SECRET = "provider-secret"
        server.PRODUCTION_MODE = False
        os.environ["GST_RESET_ENCRYPTION_KEY"] = "00112233445566778899aabbccddeeff" * 2
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.prov_b = ThreadingHTTPServer(("127.0.0.1", 0), ProviderB)
        ProviderB.port = cls.prov_b.server_address[1]
        threading.Thread(target=cls.prov_b.serve_forever, daemon=True).start()
        cls.prov_a = ThreadingHTTPServer(("127.0.0.1", 0), ProviderA)
        cls.pport_a = cls.prov_a.server_address[1]
        threading.Thread(target=cls.prov_a.serve_forever, daemon=True).start()
        server.PROVIDER_URLS["email"] = f"http://127.0.0.1:{cls.pport_a}/send"
        server.PROVIDER_URLS["whatsapp"] = f"http://127.0.0.1:{cls.pport_a}/send"
        cls.ca = Client(cls.port); cls.ca.login(*CA)
        cls.ca2 = Client(cls.port); cls.ca2.login("ca2@sharmaca.in", "SharmaCA2@123")
        cls.staff = Client(cls.port); cls.staff.login(*STAFF)

    @classmethod
    def tearDownClass(cls):
        server.PROVIDER_URLS.update(cls._saved["urls"])
        server.PROVIDER_SECRET = cls._saved["PROVIDER_SECRET"]
        server.WEBHOOK_SECRET = cls._saved["WEBHOOK_SECRET"]
        server.RESET_TOKEN_EXPOSED_FOR_TESTS = cls._saved["RESET_TOKEN_EXPOSED_FOR_TESTS"]
        server.PRODUCTION_MODE = cls._saved["PRODUCTION_MODE"]
        if cls._saved["GST_RESET_ENCRYPTION_KEY"] is None:
            os.environ.pop("GST_RESET_ENCRYPTION_KEY", None)
        else:
            os.environ["GST_RESET_ENCRYPTION_KEY"] = cls._saved["GST_RESET_ENCRYPTION_KEY"]
        cls.prov_a.shutdown(); cls.prov_b.shutdown()
        cls.prov_a.server_close(); cls.prov_b.server_close()
        cls.srv.shutdown(); cls.srv.server_close()

    def _make_client_job(self, name, gstin_base, period="2026-10"):
        code, d = self.ca.call("POST", "/api/clients",
                               {"name": name, "gstin": server.legal_gstin(gstin_base),
                                "state_code": "27", "contact_email": "x@example.in"})
        self.assertEqual(code, 201, d)
        cid = d["client_id"]
        code, d = self.ca.call("POST", "/api/jobs", {"client_id": cid, "period": period})
        self.assertEqual(code, 201, d)
        return cid, d["job_id"]

    def _age_placeholder(self, key, endpoint):
        c = server.conn()
        c.execute("UPDATE idempotency_keys SET created_at=datetime('now','-2 hours'), lease_expires_at='2001-01-01', heartbeat_at='2001-01-01'"
                  " WHERE idem_key=? AND endpoint=?", (key, endpoint))
        c.commit(); c.close()

    def _wipe_completion(self, key):
        c = server.conn()
        c.execute("UPDATE idempotency_keys SET response_json='' WHERE idem_key=?", (key,))
        c.commit(); c.close()

    # -- §1 redirect: token must not reach redirected host -------------------------
    def test_a_redirect_downgrade_and_cross_host_never_forward_token(self):
        c = server.conn()
        c.execute("INSERT INTO users(id,firm_id,email,name,role,password_hash) VALUES('u-c5-pw','firm-sharma','c5pw@sharmaca.in','P','staff',?)",
                  (server.hash_password("FirstPw@12345"),))
        c.commit(); c.close()
        anon = Client(self.port)
        code, _ = anon.call("POST", "/api/auth/reset-request", {"email": "c5pw@sharmaca.in"}, csrf=False)
        self.assertEqual(code, 200)
        redirect_mode["on"] = True
        before_a, before_b = len(captured_a), len(captured_b)
        try:
            c = server.conn(); server.dispatch_communications_once(c); c.close()
        finally:
            redirect_mode["on"] = False
        self.assertEqual(len(captured_b[before_b:]), 0)  # nothing reached redirected host
        c = server.conn()
        row = c.execute("SELECT status FROM communications WHERE to_addr='c5pw@sharmaca.in' ORDER BY created_at DESC LIMIT 1").fetchone()
        c.close()
        self.assertIn(row["status"], ("failed", "dead_letter"))

    # -- §3 concurrent first claims --------------------------------------------------
    def test_b_concurrent_first_claims_exactly_one_side_effect(self):
        job = "job-cl-acme-2026-11"
        racers = []
        for _ in range(4):
            rc = Client(self.port); rc.login(*CA)
            racers.append(rc)
        barrier = threading.Barrier(4)
        results = []

        def hit(cl):
            barrier.wait()
            results.append(cl.call("POST", f"/api/jobs/{job}/request-documents", {"channel": "whatsapp"},
                                   extra_headers={"Idempotency-Key": "race-key-1"}))

        threads = [threading.Thread(target=hit, args=(cl,)) for cl in racers]
        for t in threads: t.start()
        for t in threads: t.join(60)
        codes = sorted(r[0] for r in results)
        self.assertTrue(all(c in (200, 409) for c in codes), results)
        self.assertGreaterEqual(codes.count(200), 1)
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM communications WHERE job_id=? AND event_id='race-key-1'", (job,)).fetchone()["n"]
        c.close()
        self.assertEqual(n, 1)

    def test_c_concurrent_claims_different_payloads_one_wins(self):
        job = "job-cl-acme-2026-11"
        racers = []
        for _ in range(2):
            rc = Client(self.port); rc.login(*CA)
            racers.append(rc)
        barrier = threading.Barrier(2)
        results = []

        def hit(cl, channel):
            barrier.wait()
            results.append(cl.call("POST", f"/api/jobs/{job}/request-documents", {"channel": channel},
                                   extra_headers={"Idempotency-Key": "race-key-2"}))

        ts = [threading.Thread(target=hit, args=(racers[0], "whatsapp")),
              threading.Thread(target=hit, args=(racers[1], "email"))]
        for t in ts: t.start()
        for t in ts: t.join(60)
        codes = sorted(r[0] for r in results)
        self.assertEqual(codes, [200, 409], results)
        c = server.conn()
        n = c.execute("SELECT COUNT(*) n FROM communications WHERE job_id=? AND event_id='race-key-2'", (job,)).fetchone()["n"]
        c.close()
        self.assertEqual(n, 1)

    # -- §2 fencing ---------------------------------------------------------------------
    def test_d_lease_fencing_old_worker_cannot_complete(self):
        endpoint = "job:job-cl-acme-2026-11:request-documents"
        req_hash = server.sha256_hex(json.dumps({"channel": "whatsapp"}, sort_keys=True, default=str) + endpoint)
        c = server.conn()
        kind_a, token_a = server._idem_claim(c, "firm-sharma", "fence-key-1", endpoint, req_hash, data={"channel": "whatsapp"})
        c.close()
        self.assertEqual(kind_a, "claimed")
        # expire A's lease and reclaim as B (new generation)
        c = server.conn()
        c.execute("UPDATE idempotency_keys SET lease_expires_at='2001-01-01', heartbeat_at='2001-01-01' WHERE idem_key='fence-key-1'")
        c.commit(); c.close()
        c = server.conn()
        kind_b, token_b = server._idem_claim(c, "firm-sharma", "fence-key-1", endpoint, req_hash, data={"channel": "whatsapp"})
        c.close()
        self.assertEqual(kind_b, "claimed")
        self.assertNotEqual(token_a, token_b)
        # heartbeat of fenced-out A must detect loss (0 rows for its token)
        state = {}
        with patch.object(server, "IDM_HEARTBEAT_SECONDS", 0.05):
            stop, state = server._idem_start_heartbeat("firm-sharma", "fence-key-1", endpoint, claim_token=token_a, state=state)
            try:
                deadline = time.time() + 5
                while time.time() < deadline and not state.get("lost"):
                    time.sleep(0.05)
            finally:
                stop.set()
        self.assertTrue(state.get("lost"))
        # completion receipts are fenced by token
        c = server.conn()
        self.assertFalse(server._idem_complete(c, "firm-sharma", "fence-key-1", endpoint, req_hash, '{"old":1}', claim_token=token_a))
        self.assertTrue(server._idem_complete(c, "firm-sharma", "fence-key-1", endpoint, req_hash, '{"new":2}', claim_token=token_b))
        row = c.execute("SELECT response_json FROM idempotency_keys WHERE idem_key='fence-key-1'").fetchone()
        c.close()
        self.assertEqual(json.loads(row["response_json"]), {"new": 2})

    # -- §4 claim-bound receipts ------------------------------------------------------------
    def test_e_preexisting_identical_document_cannot_satisfy_new_claim(self):
        cid, job = self._make_client_job("ReceiptBind Co", "27AABCZ1111A1Z")
        text = HDR + "RB-1,2026-01-15,27AAKCS1234A1ZS,MH Supplier,10000.00,900.00,900.00,0.00,11800.00,18,27,accepted,available,Y,Y,INV,,\n"
        # identical upload WITHOUT any idempotency key first (pre-existing document)
        code, d = self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": text})
        self.assertEqual(code, 200, d)
        # aged placeholder for a NEW claim with the same payload: must execute, not reconcile
        endpoint = f"job:{job}:upload"
        req_hash = server.sha256_hex(json.dumps({"kind": "books", "filename": "b.csv", "content_text": text}, sort_keys=True, default=str) + endpoint)
        c = server.conn()
        kind, _t = server._idem_claim(c, "firm-sharma", "bind-key-1", endpoint, req_hash,
                                      data={"kind": "books", "filename": "b.csv", "content_text": text})
        c.execute("UPDATE idempotency_keys SET created_at=datetime('now','-2 hours'), lease_expires_at='2001-01-01', heartbeat_at='2001-01-01' WHERE idem_key='bind-key-1'")
        c.commit(); c.close()
        self.assertEqual(kind, "claimed")
        code, data = self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": text},
                                  extra_headers={"Idempotency-Key": "bind-key-1"})
        self.assertEqual(code, 200, data)
        self.assertNotIn("reconciled", data)  # executed fresh; old doc did not satisfy the claim
        c = server.conn()
        n_keyed = c.execute("SELECT COUNT(*) n FROM documents WHERE job_id=? AND idem_key='bind-key-1'", (job,)).fetchone()["n"]
        c.close()
        self.assertEqual(n_keyed, 1)  # the retry's document carries the claim receipt

    def test_f_invoice_text_crash_reconciles_by_receipt(self):
        cid, job = self._make_client_job("InvText Co", "27AABCZ2222B1Z")
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "..", "sample_data", "invoice_text.txt")) as f:
            text = f.read()
        body = {"kind": "invoice_text", "filename": "inv.txt", "content_text": text}
        code, data = self.ca.call("POST", f"/api/jobs/{job}/upload", body,
                                  extra_headers={"Idempotency-Key": "invtext-key-1"})
        self.assertEqual(code, 200, data)
        _age = f"job:{job}:upload"
        self._age_placeholder("invtext-key-1", _age)
        self._wipe_completion("invtext-key-1")
        c = server.conn()
        n_before = c.execute("SELECT COUNT(*) n FROM documents WHERE job_id=? AND kind='invoice_text'", (job,)).fetchone()["n"]
        c.close()
        code, data = self.ca.call("POST", f"/api/jobs/{job}/upload", body,
                                  extra_headers={"Idempotency-Key": "invtext-key-1"})
        self.assertEqual(code, 200, data)
        self.assertTrue(data.get("reconciled"), data)
        c = server.conn()
        n_after = c.execute("SELECT COUNT(*) n FROM documents WHERE job_id=? AND kind='invoice_text'", (job,)).fetchone()["n"]
        c.close()
        self.assertEqual(n_after, n_before)

    # -- §5 snapshot doc_type identity ---------------------------------------------------------
    def test_g_snapshot_distinguishes_doc_types(self):
        cid, job = self._make_client_job("SnapType Co", "27AABCZ3333C1Z")
        c = server.conn()
        def ins(doc_type, deadline, blockers, amt):
            elig = {"s16": {"s16_4_deadline": deadline, "exception_applied": None}, "claim_ready_amount": amt}
            c.execute("INSERT INTO recon_results VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (f"rr-{doc_type}-{amt}", "firm-sharma", job, "books", "MATCHED", "SHARED-1",
                       MH, "S", doc_type, "10000", "1800", "11800", "", json.dumps(blockers), json.dumps(elig)))
        ins("INV", "2027-11-30", [], "1800.00")
        ins("DN", "2026-11-30", [], "900.00")
        c.commit()
        before = server._eligibility_snapshot(c, job)
        self.assertEqual(len(before), 2)  # INV and DN do not collapse
        c.execute("UPDATE recon_results SET blockers=?, eligibility=? WHERE doc_type='DN'",
                  (json.dumps(["ITC_TIME_LIMIT_REVIEW"]),
                   json.dumps({"s16": {"s16_4_deadline": "2026-11-30", "exception_applied": None},
                               "claim_ready_amount": "0.00"})))
        c.commit(); c.close()
        c = server.conn(); after = server._eligibility_snapshot(c, job); c.close()
        changed = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
        self.assertEqual(len(changed), 1)
        self.assertEqual(next(iter(changed))[3], "DN")


if __name__ == "__main__":
    unittest.main()
