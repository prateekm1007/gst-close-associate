"""Gate 3 (Round 8): production startup must AUTHENTICATE every active
enc1: webhook credential — correct key passes; wrong key, tampered or
malformed ciphertext, and missing key all refuse; tombstones stay revoked
and never block readiness."""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server

KEY_A = "11223344556677889900112233445566" * 2
KEY_B = "ffeeddccbbaa99887766554433221100" * 2


class TestGate3WebhookValidation(unittest.TestCase):
    def setUp(self):
        self._saved_db = server.DB_PATH
        self._saved_key = os.environ.get("GST_WEBHOOK_SECRET_ENCRYPTION_KEY")
        self.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(self.tmp, "t.db")
        c = server.conn(); server.migrate(c); c.close()

    def tearDown(self):
        server.DB_PATH = self._saved_db
        if self._saved_key is None:
            os.environ.pop("GST_WEBHOOK_SECRET_ENCRYPTION_KEY", None)
        else:
            os.environ["GST_WEBHOOK_SECRET_ENCRYPTION_KEY"] = self._saved_key

    def _insert(self, firm, secret, revoked=""):
        c = server.conn()
        try:
            c.execute("INSERT INTO firm_webhook_secrets(firm_id,secret_text,created_at,revoked_at) VALUES(?,?,datetime('now'),?)",
                      (firm, secret, revoked))
            c.commit()
        finally:
            c.close()

    def _ready(self):
        c = server.conn()
        try:
            return server._webhook_encryption_ready(c)
        finally:
            c.close()

    def _gate_errors(self):
        return server.production_gate_errors(
            True, False, True, True, False, checkpoint_dir_ok=True,
            webhook_encryption_ok=self._ready())

    def test_a_correct_key_startup_succeeds_after_migration(self):
        os.environ["GST_WEBHOOK_SECRET_ENCRYPTION_KEY"] = KEY_A
        self._insert("firm-a", "plain-secret-a")
        c = server.conn()
        try:
            self.assertEqual(server._migrate_webhook_secrets(c), 1)  # plaintext migration succeeds
        finally:
            c.close()
        self.assertTrue(self._ready())
        self.assertFalse(any("webhook secret encryption" in e for e in self._gate_errors()))
        c = server.conn()
        try:
            h = object.__new__(server.Handler)
            self.assertEqual(h._resolve_webhook_secret(c, "firm-a"), "plain-secret-a")
        finally:
            c.close()

    def test_b_wrong_key_startup_fails(self):
        os.environ["GST_WEBHOOK_SECRET_ENCRYPTION_KEY"] = KEY_A
        self._insert("firm-a", server._encrypt_webhook_secret("secret-a"))
        self.assertTrue(self._ready())
        os.environ["GST_WEBHOOK_SECRET_ENCRYPTION_KEY"] = KEY_B  # right size, wrong key
        self.assertFalse(self._ready())
        self.assertTrue(any("webhook secret encryption" in e for e in self._gate_errors()))

    def test_c_tampered_and_malformed_ciphertext_startup_fails(self):
        os.environ["GST_WEBHOOK_SECRET_ENCRYPTION_KEY"] = KEY_A
        good = server._encrypt_webhook_secret("secret-a")
        # flip one ciphertext character -> GCM authentication must fail
        parts = good.split(":")
        ct = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
        self._insert("firm-tamper", f"{parts[0]}:{parts[1]}:{ct}")
        self.assertFalse(self._ready())
        # malformed enc1 (no separator) in a fresh DB state
        c = server.conn()
        try:
            c.execute("DELETE FROM firm_webhook_secrets WHERE firm_id='firm-tamper'")
            c.commit()
        finally:
            c.close()
        self._insert("firm-malformed", "enc1:not-a-valid-ciphertext")
        self.assertFalse(self._ready())
        self.assertTrue(any("webhook secret encryption" in e for e in self._gate_errors()))

    def test_d_tombstone_never_blocks_and_stays_revoked(self):
        os.environ["GST_WEBHOOK_SECRET_ENCRYPTION_KEY"] = KEY_A
        self._insert("firm-ok", server._encrypt_webhook_secret("secret-ok"))
        # revoked tombstone with garbage ciphertext + an active-looking plaintext tombstone:
        # tombstones are excluded from readiness and never resolve.
        self._insert("firm-revoked", "enc1:garbage", revoked="2026-01-01 00:00:00")
        self._insert("firm-revoked2", "plain-old-secret", revoked="2026-01-01 00:00:00")
        self.assertTrue(self._ready())
        c = server.conn()
        try:
            h = object.__new__(server.Handler)
            self.assertEqual(h._resolve_webhook_secret(c, "firm-revoked"), "")
            self.assertEqual(h._resolve_webhook_secret(c, "firm-revoked2"), "")
            self.assertEqual(h._resolve_webhook_secret(c, "firm-ok"), "secret-ok")
        finally:
            c.close()

    def test_e_missing_key_fails_closed(self):
        os.environ.pop("GST_WEBHOOK_SECRET_ENCRYPTION_KEY", None)
        self._insert("firm-a", "plain-secret-a")
        c = server.conn()
        try:
            self.assertEqual(server._migrate_webhook_secrets(c), 0)  # cannot migrate without key
        finally:
            c.close()
        self.assertFalse(self._ready())
        self.assertTrue(any("webhook secret encryption" in e for e in self._gate_errors()))
        # even with zero rows, no key -> not ready (production requires the key)
        c = server.conn()
        try:
            c.execute("DELETE FROM firm_webhook_secrets")
            c.commit()
        finally:
            c.close()
        self.assertFalse(self._ready())


if __name__ == "__main__":
    unittest.main()
