"""R1 Phase 3/5/6 workflow tests: idempotency, duplicate events, evidence rule,
approval snapshot binding + invalidation, retry/recovery, concurrency, export safety.
Methods are letter-prefixed: they share one seeded DB and run in that order."""
import json, os, sys, tempfile, threading, unittest, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF, upload_verified_evidence

JOB = "job-cl-acme-2026-11"
VERDE_JOB = "job-cl-verde-2026-11"


class TestWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ca = Client(cls.port); cls.ca.login(*CA)
        cls.staff = Client(cls.port); cls.staff.login(*STAFF)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def _open_exceptions(self, job=JOB):
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        return d, [e for e in d["exceptions"] if e["status"] in ("open", "awaiting_verification")]

    def test_a_hard_blocker_override_rejected(self):
        code, data = self.ca.call("POST", f"/api/jobs/{JOB}/approve",
                                  {"override": True, "note": "trust me"})
        self.assertEqual(code, 409)
        self.assertEqual(data.get("code"), "HARD_BLOCKERS")
        self.assertIn("DUPLICATE_INVOICE", data["hard_blockers"])

    def test_b_evidence_required_resolution(self):
        _, excs = self._open_exceptions()
        target = next(e for e in excs if e["invoice_no"] == "MH-900")
        code, data = self.staff.call("POST", f"/api/jobs/{JOB}/resolve-exception/{target['id']}", {"note": "ok"})
        self.assertEqual(code, 422); self.assertEqual(data.get("code"), "EVIDENCE_REQUIRED")
        evidence_id = upload_verified_evidence(self.staff, JOB, target["id"], verifier=self.ca)
        code, _ = self.staff.call("POST", f"/api/jobs/{JOB}/resolve-exception/{target['id']}",
                                  {"note": "supplier confirmed filing", "evidence_id": evidence_id})
        self.assertEqual(code, 200)

    def test_c_idempotent_followup_and_key_reuse_conflict(self):
        body = {"channel": "whatsapp"}
        code1, r1 = self.ca.call("POST", f"/api/jobs/{JOB}/request-documents", body,
                                 extra_headers={"Idempotency-Key": "followup-1"})
        code2, r2 = self.ca.call("POST", f"/api/jobs/{JOB}/request-documents", body,
                                 extra_headers={"Idempotency-Key": "followup-1"})
        self.assertEqual((code1, code2), (200, 200))
        self.assertEqual(r1["body"], r2["body"])  # replayed, not re-executed
        _, d = self.ca.call("GET", f"/api/jobs/{JOB}")
        comms = [c for c in d["communications"] if c["channel"] == "whatsapp"]
        self.assertEqual(len(comms), 1)  # exactly one side effect
        code, _ = self.ca.call("POST", f"/api/jobs/{JOB}/request-documents", {"channel": "email"},
                               extra_headers={"Idempotency-Key": "followup-1"})
        self.assertEqual(code, 409)  # same key, different payload

    def test_d_duplicate_client_reply_event(self):
        payload = {"note": "documents enclosed", "event_id": "evt-dup-1", "evidence_ref": "evidence://docs.zip"}
        code, r1 = self.ca.call("POST", f"/api/jobs/{JOB}/client-reply", payload)
        self.assertEqual(code, 200)
        _, before = self._open_exceptions()
        code, r2 = self.ca.call("POST", f"/api/jobs/{JOB}/client-reply", payload)
        self.assertEqual(code, 200)
        self.assertTrue(r2.get("duplicate_event"))
        _, after = self._open_exceptions()
        self.assertEqual(len(before), len(after))  # no double side effects
        # client reply still resolved nothing financially:
        self.assertTrue(all(e["status"] != "resolved" for e in after))

    def test_e_approval_snapshot_binding_and_invalidation(self):
        _, excs = self._open_exceptions()
        for e in excs:
            resolver = self.ca if e["owner"] == "ca" else self.staff
            # verifier is always the CA: different user than staff uploader (four-eyes),
            # and CA-owned exceptions require CA verification anyway.
            evidence_id = upload_verified_evidence(resolver, JOB, e["id"], verifier=self.ca)
            code, _ = resolver.call("POST", f"/api/jobs/{JOB}/resolve-exception/{e['id']}",
                                    {"note": "verified", "evidence_id": evidence_id})
            self.assertEqual(code, 200)
        code, data = self.ca.call("POST", f"/api/jobs/{JOB}/approve", {"note": "reviewed package"})
        self.assertEqual(code, 200, data)
        approved_hash = data["package_hash"]
        code, pkg = self.ca.call("GET", f"/api/jobs/{JOB}/package?format=json")
        self.assertEqual(pkg["approval"]["snapshot_hash"], approved_hash)
        # Change the underlying financial records: approval must be invalidated.
        with open(os.path.join(os.path.dirname(__file__), "..", "sample_data", "purchase_register.csv")) as f:
            changed = f.read().replace("100000.00,9000.00,9000.00,0.00,118000.00",
                                       "110000.00,9900.00,9900.00,0.00,129800.00", 1)
        code, _ = self.ca.call("POST", f"/api/jobs/{JOB}/upload",
                               {"kind": "books", "filename": "purchase_register.csv", "content_text": changed})
        self.assertEqual(code, 200)
        _, d = self.ca.call("GET", f"/api/jobs/{JOB}")
        self.assertNotEqual(d["status"], "approved")
        self.assertIsNotNone(d["approval"]["invalidated_at"])
        code, data = self.ca.call("POST", f"/api/jobs/{JOB}/record-filing", {"acknowledgement": "ACK-SHOULD-FAIL"})
        self.assertEqual(code, 409)
        code, pkg = self.ca.call("GET", f"/api/jobs/{JOB}/package?format=json")
        self.assertNotEqual(pkg["package_hash"], approved_hash)
        self.assertIsNone(pkg["summary"]["ca_approved_itc"])  # layer 5 unbound after invalidation
        # restore original data for later letters
        with open(os.path.join(os.path.dirname(__file__), "..", "sample_data", "purchase_register.csv")) as f:
            orig = f.read()
        self.ca.call("POST", f"/api/jobs/{JOB}/upload", {"kind": "books", "filename": "purchase_register.csv", "content_text": orig})

    def test_f_retry_recovery_after_lost_summary(self):
        # Simulate a crashed run that lost its summary row; stored documents must recover it.
        c = server.conn()
        c.execute("DELETE FROM summaries WHERE job_id=?", (JOB,)); c.commit(); c.close()
        code, data = self.ca.call("POST", f"/api/jobs/{JOB}/retry-reconciliation", {})
        self.assertEqual(code, 200, data)
        self.assertTrue(data.get("recovered"))
        _, d = self.ca.call("GET", f"/api/jobs/{JOB}")
        self.assertIsNotNone(d["summary"])

    def test_g_concurrent_reruns_consistent_and_chain_valid(self):
        results = []
        def worker():
            cl = Client(self.port); cl.login(*STAFF)  # staff (assigned Acme) avoids CA TOTP-window waits; rerun is role-agnostic
            code, _d = cl.call("POST", f"/api/jobs/{JOB}/run-reconciliation", {})
            results.append(code)
        threads = [threading.Thread(target=worker) for _ in range(4)]
        [t.start() for t in threads]; [t.join() for t in threads]
        self.assertEqual(sorted(results), [200, 200, 200, 200])
        c = server.conn()
        self.assertTrue(server.verify_chain(c), "audit hash chain broken under concurrency")
        c.close()

    def test_h_export_csv_correct_and_formula_injection_neutralised(self):
        csv_text = ("invoice_no,date,supplier_gstin,supplier_name,taxable,cgst,sgst,igst,total,gst_rate,place_of_supply\n"
                    "F-1,2026-11-01,27AAKCS1234A1ZS,\"=2+5+cmd\",10000.00,900.00,900.00,0.00,11800.00,18,29\n")
        code, _ = self.staff.call("POST", f"/api/jobs/{VERDE_JOB}/upload",
                                  {"kind": "books", "filename": "verde_books.csv", "content_text": csv_text})
        self.assertEqual(code, 200)
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/api/jobs/{VERDE_JOB}/package?format=csv")
        with self.ca.opener.open(req) as r:
            body = r.read().decode()
        self.assertIn("invoice_no", body.splitlines()[0])
        self.assertIn("'=2+5+cmd", body)  # neutralised
        self.assertNotIn("\n=2+5", body)


    def test_i_duplicate_books_rows_single_exception_row_per_fingerprint(self):
        # R2 harness-caught bug: duplicate purchase rows raised two exceptions with the
        # same fingerprint; clearing later only cleared one twin, leaving a phantom open.
        with open(os.path.join(os.path.dirname(__file__), "..", "sample_data", "purchase_register.csv")) as f:
            books = f.read()
        with open(os.path.join(os.path.dirname(__file__), "..", "sample_data", "gstr2b.csv")) as f:
            portal = f.read()
        job = "job-cl-northwind-2026-11"
        self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "books", "filename": "b.csv", "content_text": books})
        self.ca.call("POST", f"/api/jobs/{job}/upload", {"kind": "gstr2b", "filename": "p.csv", "content_text": portal})
        _, d = self.ca.call("GET", f"/api/jobs/{job}")
        fps = [e["fingerprint"] for e in d["exceptions"]]
        self.assertEqual(len(fps), len(set(fps)), f"duplicate fingerprint rows: {fps}")
        missing_si001 = [e for e in d["exceptions"] if e["type"] == "MISSING_IN_2B" and e["invoice_no"] == "SI-001"]
        self.assertTrue(all(e["status"] == "cleared" for e in missing_si001))


if __name__ == "__main__":
    unittest.main()
