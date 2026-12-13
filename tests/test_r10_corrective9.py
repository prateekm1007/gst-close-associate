"""Gate 1 (Round 8): retention deletion transaction ownership.
Two-connection deterministic barriers race a statutory extension against
_delete_job_data itself (evidence + imported originals); unlink failures are
injected independently per file class; crash-after-unlink recovery and
orphan fail-closed are proven; all three _delete_job_data call sites
(retention sweep, bulk purge API, client deletion API) are exercised."""
import hashlib, os, sys, tempfile, threading, time, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA


def _wait_next_window():
    cur = int(time.time() // 30)
    while int(time.time() // 30) == cur:
        time.sleep(0.3)


class TestCorrective9Gate1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.DATA_DIR = os.path.join(cls.tmp, "data")
        cls._saved = {"PRODUCTION_MODE": server.PRODUCTION_MODE}
        server.PRODUCTION_MODE = False
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ca = Client(cls.port); cls.ca.login(*CA)

    @classmethod
    def tearDownClass(cls):
        server.PRODUCTION_MODE = cls._saved["PRODUCTION_MODE"]
        cls.srv.shutdown(); cls.srv.server_close()

    # -- helpers ---------------------------------------------------------
    def _secret(self, email):
        c = server.conn()
        try:
            return c.execute("SELECT mfa_secret FROM users WHERE email=?", (email,)).fetchone()["mfa_secret"]
        finally:
            c.close()

    def _stepup(self):
        return {"password": CA[1], "totp": server._totp_code(self._secret(CA[0]), int(time.time() // 30) + 1)}

    def _preview_retry(self, body):
        code, data = None, {}
        for _ in range(3):
            code, data = self.ca.call("POST", "/api/admin/destructive-preview", {**body, **self._stepup()})
            if code != 403 or data.get("code") != "STEPUP_REQUIRED":
                return code, data
            _wait_next_window()
        return code, data

    def _mk_job(self, cid, jid, ev_name=None, doc_name=None, period="2010-01"):
        ev_name = ev_name or f"{jid}-ev.txt"
        doc_name = doc_name or f"{jid}-orig.csv"
        c = server.conn()
        try:
            c.execute("INSERT INTO clients(id,firm_id,name,gstin,state_code,contact_email,active)"
                      " VALUES(?,?,?,?,?,'x@example.in',1)", (cid, "firm-sharma", cid, "27AABCZ8888H1Z8", "27"))
            c.execute("INSERT INTO jobs(id,firm_id,client_id,period,status,due_date,created_at)"
                      " VALUES(?,?,?,?,?,'2010-01-28',datetime('now'))", (jid, "firm-sharma", cid, period, "closed"))
            ev_rel = os.path.join("evidence", ev_name)
            ev_full = os.path.join(server.DATA_DIR, ev_rel)
            os.makedirs(os.path.dirname(ev_full), exist_ok=True)
            ev_data = b"gate1 evidence bytes"
            with open(ev_full, "wb") as f:
                f.write(ev_data)
            c.execute("INSERT INTO evidence_documents(id,firm_id,client_id,job_id,filename,content_type,size_bytes,sha256,storage_path,uploaded_by,retention_until,created_at)"
                      " VALUES(?,?,?,?,?,?,?,?,?,?, '2020-01-01',datetime('now'))",
                      (f"ev-{jid}", "firm-sharma", cid, jid, ev_name, "text/plain", len(ev_data),
                       hashlib.sha256(ev_data).hexdigest(), ev_rel, "test"))
            doc_rel = os.path.join("imports", doc_name)
            doc_full = os.path.join(server.DATA_DIR, doc_rel)
            os.makedirs(os.path.dirname(doc_full), exist_ok=True)
            doc_data = b"gate1 imported original bytes"
            with open(doc_full, "wb") as f:
                f.write(doc_data)
            c.execute("INSERT INTO documents(id,firm_id,job_id,filename,kind,content_hash,extracted,confidence,storage_path,created_at)"
                      " VALUES(?,?,?,?,?,?,?,?,?,datetime('now'))",
                      (f"doc-{jid}", "firm-sharma", jid, doc_name, "books", hashlib.sha256(doc_data).hexdigest(), "", "", doc_rel))
            c.commit()
        finally:
            c.close()
        return {"ev_row": f"ev-{jid}", "ev_full": ev_full, "doc_row": f"doc-{jid}", "doc_full": doc_full}

    def _count(self, sql, args=()):
        c = server.conn()
        try:
            return c.execute(sql, args).fetchone()["n"]
        finally:
            c.close()

    def _assert_consistent(self, made, jid):
        """No mixed/untracked state: each file is (row+file present) or
        (row+file absent with a done intent). Returns per-file presence."""
        out = {}
        for key_row, key_full, kind in (("ev_row", "ev_full", "evidence"), ("doc_row", "doc_full", "document")):
            row = self._count("SELECT COUNT(*) n FROM evidence_documents WHERE id=?" if kind == "evidence"
                              else "SELECT COUNT(*) n FROM documents WHERE id=?", (made[key_row],))
            present = os.path.exists(made[key_full])
            out[kind] = (row, present)
            self.assertEqual(row == 1, present, f"{kind} row/file inconsistent row={row} file={present}")
            if row == 0:
                n_done = self._count("SELECT COUNT(*) n FROM deletion_intents WHERE row_id=? AND phase='done'", (made[key_row],))
                self.assertGreaterEqual(n_done, 1, f"{kind} deleted without done intent")
        return out

    def _extension_insert(self, c, cid, sd_id, fy=2009):
        c.execute("INSERT INTO statutory_dates(id,firm_id,client_id,fy_start,kind,date_value,created_by,created_at)"
                  " VALUES(?,?,?,?,?,'2099-01-01','test',datetime('now'))"
                  " ON CONFLICT(client_id,fy_start,kind) DO UPDATE SET date_value='2099-01-01'",
                  (sd_id, "firm-sharma", cid, fy, "proceedings_disposal"))

    # -- a) extension wins the race against _delete_job_data itself -------
    def test_a_extension_wins_race_against_delete_job_data(self):
        made = self._mk_job("cl-g1-a", "job-g1-a")
        holder = server.conn()  # connection 2: holds the write lock + extension
        holder.execute("BEGIN IMMEDIATE")
        self._extension_insert(holder, "cl-g1-a", "sd-g1-a")
        result = {}
        def _delete():
            c = server.conn()  # connection 1 (deletion): blocks behind holder
            try:
                server._delete_job_data(c, "firm-sharma", "job-g1-a")
                result["outcome"] = "deleted"
            except server.RetentionError as ex:
                result["outcome"] = f"retention:{ex}"
            except Exception as ex:
                result["outcome"] = f"error:{ex!r}"
            finally:
                c.close()
        t = threading.Thread(target=_delete)
        t.start()
        time.sleep(1.5)
        self.assertTrue(t.is_alive(), "deletion did not block behind the extension writer")
        holder.commit(); holder.close()  # extension commits FIRST -> must win
        t.join(30)
        self.assertFalse(t.is_alive())
        self.assertTrue(str(result.get("outcome", "")).startswith("retention:"), result)
        # EVERYTHING preserved: job, both rows, both files; no done intents
        self.assertEqual(self._count("SELECT COUNT(*) n FROM jobs WHERE id='job-g1-a'"), 1)
        both = self._assert_consistent(made, "job-g1-a")
        self.assertEqual(both, {"evidence": (1, True), "document": (1, True)})
        self.assertEqual(self._count("SELECT COUNT(*) n FROM deletion_intents WHERE job_id='job-g1-a' AND phase='done'"), 0)

    # -- b) deletion wins; later extension is prospective-only -------------
    def test_b_deletion_wins_then_extension_prospective(self):
        made = self._mk_job("cl-g1-b", "job-g1-b")
        c = server.conn()
        try:
            server._delete_job_data(c, "firm-sharma", "job-g1-b")
        finally:
            c.close()
        self.assertEqual(self._count("SELECT COUNT(*) n FROM jobs WHERE id='job-g1-b'"), 0)
        self._assert_consistent(made, "job-g1-b")
        c = server.conn()
        try:
            self._extension_insert(c, "cl-g1-b", "sd-g1-b")
            c.commit()
        finally:
            c.close()
        # prospective only: extension recorded, purged job stays deleted
        self.assertEqual(self._count("SELECT COUNT(*) n FROM statutory_dates WHERE client_id='cl-g1-b'"), 1)
        self.assertEqual(self._count("SELECT COUNT(*) n FROM jobs WHERE id='job-g1-b'"), 0)

    # -- c) unlink failures injected independently per file class ----------
    def test_c_unlink_failure_per_class_metadata_intact_then_retry(self):
        real_unlink = os.unlink
        # Phase 1: evidence unlink fails -> nothing deleted.
        made1 = self._mk_job("cl-g1-c1", "job-g1-c1", ev_name="evfail-ev.txt", doc_name="evfail-orig.csv")
        def fail_ev(path, *a, **k):
            if "evfail-ev" in str(path):
                raise OSError("injected evidence unlink failure")
            return real_unlink(path, *a, **k)
        server.os.unlink = fail_ev
        try:
            c = server.conn()
            try:
                with self.assertRaises(server.RetentionError):
                    server._delete_job_data(c, "firm-sharma", "job-g1-c1")
            finally:
                c.close()
        finally:
            server.os.unlink = real_unlink
        self.assertEqual(self._count("SELECT COUNT(*) n FROM jobs WHERE id='job-g1-c1'"), 1)
        self.assertEqual(self._assert_consistent(made1, "job-g1-c1"), {"evidence": (1, True), "document": (1, True)})
        self.assertEqual(self._count("SELECT COUNT(*) n FROM deletion_intents WHERE row_id=? AND phase='failed'", (made1["ev_row"],)), 1)
        # retry via sweep recovery completes everything
        c = server.conn(); server.retention_sweep(c); c.close()
        self.assertEqual(self._count("SELECT COUNT(*) n FROM jobs WHERE id='job-g1-c1'"), 0)
        self._assert_consistent(made1, "job-g1-c1")

        # Phase 2: imported-original unlink fails -> evidence lawfully purged
        # (its own locked check passed), original+job retained, retry completes.
        made2 = self._mk_job("cl-g1-c2", "job-g1-c2", ev_name="ok-ev.txt", doc_name="origfail-orig.csv")
        def fail_doc(path, *a, **k):
            if "origfail-orig" in str(path):
                raise OSError("injected original unlink failure")
            return real_unlink(path, *a, **k)
        server.os.unlink = fail_doc
        try:
            c = server.conn()
            try:
                with self.assertRaises(server.RetentionError):
                    server._delete_job_data(c, "firm-sharma", "job-g1-c2")
            finally:
                c.close()
        finally:
            server.os.unlink = real_unlink
        self.assertEqual(self._count("SELECT COUNT(*) n FROM jobs WHERE id='job-g1-c2'"), 1)
        both2 = self._assert_consistent(made2, "job-g1-c2")
        self.assertEqual(both2["document"], (1, True))   # original retained intact
        self.assertEqual(both2["evidence"], (0, False))  # evidence purged lawfully (done intent)
        self.assertEqual(self._count("SELECT COUNT(*) n FROM deletion_intents WHERE row_id=? AND phase='failed'", (made2["doc_row"],)), 1)
        c = server.conn(); server.retention_sweep(c); c.close()
        self.assertEqual(self._count("SELECT COUNT(*) n FROM jobs WHERE id='job-g1-c2'"), 0)
        self._assert_consistent(made2, "job-g1-c2")

    # -- d) crash after unlink, before metadata/intent completion ----------
    def test_d_crash_after_unlink_recovers_both_classes(self):
        made = self._mk_job("cl-g1-d", "job-g1-d")
        c = server.conn()
        try:
            for kind, row_key in (("evidence", "ev_row"), ("document", "doc_row")):
                c.execute("INSERT INTO deletion_intents(id,firm_id,job_id,evidence_id,doc_kind,row_id,storage_path,phase,error,created_at,updated_at)"
                          " VALUES(?,?,?,?,?,?,?,?, '',datetime('now'),datetime('now'))",
                          (f"intent-crash-{kind}", "firm-sharma", "job-g1-d",
                           made[row_key] if kind == "evidence" else "", kind, made[row_key],
                           "evidence/" + os.path.basename(made["ev_full"]) if kind == "evidence" else "imports/" + os.path.basename(made["doc_full"]),
                           "pending_file"))
            c.commit()
        finally:
            c.close()
        os.unlink(made["ev_full"]); os.unlink(made["doc_full"])  # crash: files gone, rows+intents remain
        c = server.conn(); server.retention_sweep(c); c.close()
        self.assertEqual(self._count("SELECT COUNT(*) n FROM jobs WHERE id='job-g1-d'"), 0)
        self._assert_consistent(made, "job-g1-d")
        self.assertEqual(self._count("SELECT COUNT(*) n FROM deletion_intents WHERE job_id='job-g1-d' AND phase='done'"), 2)

    # -- e) orphan intent (missing job) fails closed ------------------------
    def test_e_orphan_intent_fails_closed_retained(self):
        rel = os.path.join("evidence", "orphan-ev.txt")
        full = os.path.join(server.DATA_DIR, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        data = b"orphan evidence must survive"
        with open(full, "wb") as f:
            f.write(data)
        c = server.conn()
        try:
            c.execute("INSERT INTO evidence_documents(id,firm_id,client_id,job_id,filename,content_type,size_bytes,sha256,storage_path,uploaded_by,retention_until,created_at)"
                      " VALUES('ev-orphan','firm-sharma','cl-ghost','job-missing','orphan-ev.txt','text/plain',?,?,?,'test','2020-01-01',datetime('now'))",
                      (len(data), hashlib.sha256(data).hexdigest(), rel))
            c.execute("INSERT INTO deletion_intents(id,firm_id,job_id,evidence_id,doc_kind,row_id,storage_path,phase,error,created_at,updated_at)"
                      " VALUES('intent-orphan','firm-sharma','job-missing','ev-orphan','evidence','ev-orphan',?,'pending_file','',datetime('now'),datetime('now'))", (rel,))
            c.commit()
        finally:
            c.close()
        c = server.conn(); server.retention_sweep(c); c.close()
        self.assertTrue(os.path.exists(full))  # never silently destroyed
        self.assertEqual(self._count("SELECT COUNT(*) n FROM evidence_documents WHERE id='ev-orphan'"), 1)
        c = server.conn()
        try:
            intent = c.execute("SELECT phase,error FROM deletion_intents WHERE id='intent-orphan'").fetchone()
        finally:
            c.close()
        self.assertEqual(intent["phase"], "failed")
        self.assertIn("orphan", intent["error"])
        # and _delete_job_data on the missing job itself refuses (orphan guard)
        c = server.conn()
        try:
            with self.assertRaises(server.RetentionError):
                server._delete_job_data(c, "firm-sharma", "job-missing")
        finally:
            c.close()

    # -- f) API call sites: bulk purge + client deletion --------------------
    def test_f_call_sites_bulk_purge_and_client_delete(self):
        real_unlink = os.unlink
        # Bulk purge with injected original-unlink failure -> incomplete, retained
        made = self._mk_job("cl-g1-f1", "job-g1-f1", ev_name="bulk-ev.txt", doc_name="bulkfail-orig.csv")
        code, data = self._preview_retry({"action": "purge-closed", "before_period": "2011-01"})
        self.assertEqual(code, 200, data)
        tok = data["confirm_token"]
        def fail_bulk(path, *a, **k):
            if "bulkfail-orig" in str(path):
                raise OSError("injected bulk original unlink failure")
            return real_unlink(path, *a, **k)
        server.os.unlink = fail_bulk
        try:
            code, data = None, {}
            for _ in range(3):
                _wait_next_window()
                code, data = self.ca.call("POST", "/api/admin/purge-closed",
                                          {"before_period": "2011-01", "confirm_token": tok, **self._stepup()})
                if code != 403 or data.get("code") != "STEPUP_REQUIRED":
                    break
        finally:
            server.os.unlink = real_unlink
        self.assertEqual(code, 200, data)
        self.assertIn("job-g1-f1", data.get("incomplete_jobs") or [])
        self.assertEqual(self._count("SELECT COUNT(*) n FROM jobs WHERE id='job-g1-f1'"), 1)
        both = self._assert_consistent(made, "job-g1-f1")
        self.assertEqual(both["document"], (1, True))
        # retry sweep completes it
        c = server.conn(); server.retention_sweep(c); c.close()
        self.assertEqual(self._count("SELECT COUNT(*) n FROM jobs WHERE id='job-g1-f1'"), 0)
        self._assert_consistent(made, "job-g1-f1")

        # Client deletion with injected original-unlink failure -> 409, client retained
        made2 = self._mk_job("cl-g1-f2", "job-g1-f2", ev_name="cd-ev.txt", doc_name="cdfail-orig.csv")
        code, data = self._preview_retry({"action": "delete-client", "client_id": "cl-g1-f2"})
        self.assertEqual(code, 200, data)
        tok2 = data["confirm_token"]
        def fail_cd(path, *a, **k):
            if "cdfail-orig" in str(path):
                raise OSError("injected client-delete original unlink failure")
            return real_unlink(path, *a, **k)
        server.os.unlink = fail_cd
        try:
            code, data = None, {}
            for _ in range(3):
                _wait_next_window()
                code, data = self.ca.call("DELETE", "/api/clients/cl-g1-f2",
                                          {"confirm_token": tok2, **self._stepup()})
                if code != 403 or data.get("code") != "STEPUP_REQUIRED":
                    break
        finally:
            server.os.unlink = real_unlink
        self.assertEqual(code, 409, data)
        self.assertEqual(data.get("code"), "CLIENT_DELETE_INCOMPLETE")
        self.assertEqual(self._count("SELECT COUNT(*) n FROM clients WHERE id='cl-g1-f2' AND active=1"), 1)
        self.assertEqual(self._count("SELECT COUNT(*) n FROM jobs WHERE id='job-g1-f2'"), 1)
        both2 = self._assert_consistent(made2, "job-g1-f2")
        self.assertEqual(both2["document"], (1, True))
        c = server.conn(); server.retention_sweep(c); c.close()
        self.assertEqual(self._count("SELECT COUNT(*) n FROM jobs WHERE id='job-g1-f2'"), 0)
        self._assert_consistent(made2, "job-g1-f2")


if __name__ == "__main__":
    unittest.main()
