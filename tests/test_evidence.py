"""R3 s.3/s.4: permission matrix + real evidence documents (bytes, hashes, binding)."""
import os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
from test_api import Client, CA, STAFF, upload_verified_evidence

ACME = "job-cl-acme-2026-11"


class TestEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "test.db")
        server.DATA_DIR = os.path.join(cls.tmp, "data")
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ca = Client(cls.port); cls.ca.login(*CA)
        cls.staff = Client(cls.port); cls.staff.login(*STAFF)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def _exc(self, inv, typ=None):
        _, d = self.ca.call("GET", f"/api/jobs/{ACME}")
        return next(e for e in d["exceptions"] if e["invoice_no"] == inv and e["status"] == "open"
                    and (typ is None or e["type"] == typ))

    def test_staff_cannot_resolve_ca_owned_exception(self):
        e = self._exc("DL-103", "TAX_HEAD_MISMATCH")  # owner=ca in sample data
        self.assertEqual(e["owner"], "ca")
        evidence_id = upload_verified_evidence(self.ca, ACME, e["id"])  # CA uploads+verifies
        code, data = self.staff.call("POST", f"/api/jobs/{ACME}/resolve-exception/{e['id']}",
                                     {"note": "staff attempt", "evidence_id": evidence_id})
        self.assertEqual(code, 403); self.assertEqual(data.get("code"), "PERMISSION_DENIED")
        code, _ = self.ca.call("POST", f"/api/jobs/{ACME}/resolve-exception/{e['id']}",
                               {"note": "ca reclassifies head", "evidence_id": evidence_id})
        self.assertEqual(code, 200)

    def test_unverified_evidence_cannot_resolve_and_retrieval_hashes(self):
        import base64
        e = self._exc("MH-900")
        code, data = self.staff.call("POST", f"/api/jobs/{ACME}/exceptions/{e['id']}/upload-evidence",
                                     {"filename": "note.txt", "content_type": "text/plain",
                                      "content_base64": base64.b64encode(b"supplier note").decode()})
        self.assertEqual(code, 201, data)
        doc_id = data["evidence_id"]
        code, data2 = self.staff.call("POST", f"/api/jobs/{ACME}/resolve-exception/{e['id']}",
                                      {"note": "x", "evidence_id": doc_id})
        self.assertEqual(code, 422); self.assertEqual(data2.get("code"), "EVIDENCE_UNVERIFIED")
        # same-user verification of a four-eyes type (MISSING_IN_2B) is rejected; CA verifies instead
        code, _ = self.staff.call("POST", f"/api/jobs/{ACME}/exceptions/{e['id']}/verify-evidence", {"evidence_id": doc_id})
        self.assertEqual(code, 403)
        code, _ = self.ca.call("POST", f"/api/jobs/{ACME}/exceptions/{e['id']}/verify-evidence", {"evidence_id": doc_id})
        self.assertEqual(code, 200)
        # retrieval: bytes + integrity header
        import urllib.request
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/api/evidence/{doc_id}")
        with self.staff.opener.open(req) as r:
            body = r.read()
            self.assertEqual(body, b"supplier note")
            self.assertEqual(r.headers.get("X-Evidence-Sha256"), data["sha256"])
        code, _ = self.staff.call("POST", f"/api/jobs/{ACME}/resolve-exception/{e['id']}",
                                  {"note": "supplier confirmed", "evidence_id": doc_id})
        self.assertEqual(code, 200)

    def test_evidence_bound_to_wrong_exception_rejected(self):
        e1 = self._exc("GJ-55")
        e2 = self._exc("TN-19")
        evidence_id = upload_verified_evidence(self.ca, ACME, e1["id"])
        code, data = self.ca.call("POST", f"/api/jobs/{ACME}/resolve-exception/{e2['id']}",
                                  {"note": "wrong doc", "evidence_id": evidence_id})
        self.assertEqual(code, 422)

    def test_tampered_evidence_file_fails_verification(self):
        e = self._exc("TN-88")
        import base64
        code, data = self.staff.call("POST", f"/api/jobs/{ACME}/exceptions/{e['id']}/upload-evidence",
                                     {"filename": "doc.txt", "content_type": "text/plain",
                                      "content_base64": base64.b64encode(b"original").decode()})
        self.assertEqual(code, 201, data)
        c = server.conn()
        path = c.execute("SELECT storage_path FROM evidence_documents WHERE id=?", (data["evidence_id"],)).fetchone()[0]
        c.close()
        full = os.path.join(server.DATA_DIR, path)
        with open(full, "wb") as f:
            f.write(b"tampered-bytes")
        code, data2 = self.staff.call("POST", f"/api/jobs/{ACME}/exceptions/{e['id']}/verify-evidence",
                                      {"evidence_id": data["evidence_id"]})
        self.assertEqual(code, 422); self.assertEqual(data2.get("code"), "EVIDENCE_INTEGRITY_FAILED")


if __name__ == "__main__":
    unittest.main()
