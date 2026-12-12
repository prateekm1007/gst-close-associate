"""R3 s.1: demo seeding gated, production gate fail-closed, secure bootstrap."""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server


class TestDemoGating(unittest.TestCase):
    def test_seed_demo_requires_explicit_demo_mode(self):
        c = server.conn()
        try:
            with self.assertRaises(RuntimeError):
                server.seed_demo(c)  # no demo_mode -> refused
        finally:
            c.close()

    def test_production_gate(self):
        saved = server.COOKIE_SECURE
        server.COOKIE_SECURE = True
        try:
            self.assertEqual(server.production_gate_errors(False, False, False, False, True), [])
            errs = server.production_gate_errors(True, True, False, False, True)
            self.assertTrue(any("demo mode" in e for e in errs))
            self.assertTrue(any("demo accounts" in e for e in errs))
            self.assertTrue(any("attestation" in e for e in errs))
            self.assertTrue(any("TLS" in e for e in errs))
            self.assertEqual(server.production_gate_errors(True, False, True, True, False), [])
            server.COOKIE_SECURE = False
            self.assertTrue(any("cookies" in e for e in server.production_gate_errors(True, False, True, True, False)))
        finally:
            server.COOKIE_SECURE = saved

    def test_bootstrap_ca_creates_must_change_account(self):
        tmp = tempfile.mkdtemp()
        old_path = server.DB_PATH
        server.DB_PATH = os.path.join(tmp, "boot.db")
        old_env = {k: os.environ.get(k) for k in ("GST_BOOTSTRAP_CA_EMAIL", "GST_BOOTSTRAP_CA_PASSWORD")}
        os.environ["GST_BOOTSTRAP_CA_EMAIL"] = "owner@firm.in"
        os.environ["GST_BOOTSTRAP_CA_PASSWORD"] = "BootstrapPass123!"
        try:
            c = server.conn(); server.migrate(c)
            fid = server.bootstrap_ca(c)
            u = c.execute("SELECT role,must_change_password,mfa_enabled FROM users WHERE email='owner@firm.in'").fetchone()
            self.assertEqual(u["role"], "ca")
            self.assertEqual(u["must_change_password"], 1)
            self.assertEqual(u["mfa_enabled"], 0)  # enrollment forced at first login, not pre-set
            self.assertTrue(server.verify_password("BootstrapPass123!", c.execute("SELECT password_hash FROM users WHERE email='owner@firm.in'").fetchone()[0]))
            with self.assertRaises(RuntimeError):
                server.bootstrap_ca(c)  # second bootstrap refused
            c.close()
        finally:
            server.DB_PATH = old_path
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
