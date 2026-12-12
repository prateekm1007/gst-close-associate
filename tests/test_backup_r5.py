"""R5 WS2/WS3: backup uses the server's resolved DB config by default (CLI-level),
production plaintext refusal under either activation method, WAL-consistent
restore, interrupted-backup cleanup, encryption path verification incl. symlinks."""
import json, os, sqlite3, subprocess, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class TestBackupR5(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.db = os.path.join(cls.tmp, "custom", "live.db")
        os.makedirs(os.path.dirname(cls.db))
        server.DB_PATH = cls.db
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("INSERT INTO audit_log(firm_id,actor,action,created_at) VALUES('firm-sharma','t','wal_probe',datetime('now'))")
        c.commit()  # intentionally leave WAL uncheckpointed-ish (backup API must capture consistently)
        c.close()
        cls.key = os.path.join(cls.tmp, "keys_outside", "backup.key")
        os.makedirs(os.path.dirname(cls.key))
        with open(cls.key, "wb") as f:
            f.write(os.urandom(32))

    def _cli(self, *args, extra_env=None):
        env = dict(os.environ)
        env["GST_DB_PATH"] = self.db
        if extra_env:
            env.update(extra_env)
        return subprocess.run([sys.executable, os.path.join(ROOT, "backup.py"), *args],
                              capture_output=True, text=True, env=env)

    def test_cli_default_db_path_from_env_and_restore(self):
        out_dir = os.path.join(self.tmp, "backups")
        r = self._cli("--out", out_dir, "--key-file", self.key)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        enc = [f for f in os.listdir(out_dir) if f.endswith(".db.enc")]
        self.assertEqual(len(enc), 1)
        manifest = json.load(open(os.path.join(out_dir, enc[0] + ".manifest.json")))
        self.assertEqual(os.path.realpath(manifest["source_db"]), os.path.realpath(self.db))
        self.assertTrue(manifest["encrypted"])
        # restore to isolated path + integrity + chain
        restored = os.path.join(self.tmp, "restored.db")
        r = self._cli("--decrypt", os.path.join(out_dir, enc[0]), "--out", restored, "--key-file", self.key)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        c = sqlite3.connect(restored)
        self.assertEqual(c.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        n = c.execute("SELECT COUNT(*) FROM audit_log WHERE action='wal_probe'").fetchone()[0]
        c.close()
        self.assertEqual(n, 1)  # WAL-backed row captured

    def test_production_plaintext_refused_by_flag_and_env(self):
        out_dir = os.path.join(self.tmp, "backups_prod")
        r = self._cli("--out", out_dir, "--production", "--allow-plaintext")
        self.assertNotEqual(r.returncode, 0)
        r = self._cli("--out", out_dir, "--allow-plaintext", extra_env={"GST_ENV": "production"})
        self.assertNotEqual(r.returncode, 0)
        r = self._cli("--out", out_dir)  # no key at all: encrypted-or-refuse by default
        self.assertNotEqual(r.returncode, 0)

    def test_interrupted_snapshot_tmp_cleaned(self):
        import backup as backup_mod
        orig_connect = backup_mod.sqlite3.connect
        calls = {"n": 0}
        def flaky(*a, **kw):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("simulated interruption")
            return orig_connect(*a, **kw)
        backup_mod.sqlite3.connect = flaky
        try:
            with self.assertRaises(RuntimeError):
                backup_mod._snapshot_bytes(self.db)
        finally:
            backup_mod.sqlite3.connect = orig_connect
        self.assertFalse(os.path.exists(self.db + ".snapshot-tmp"))

    def test_encryption_check_actual_paths_and_symlink_escape(self):
        root = os.path.join(self.tmp, "encroot"); os.makedirs(root)
        data_dir = os.path.join(root, "data"); os.makedirs(data_dir)
        db_path = os.path.join(data_dir, "live.db")
        open(db_path, "w").close()
        key_outside = os.path.join(self.tmp, "key.key")
        with open(key_outside, "wb") as f:
            f.write(os.urandom(32))
        base = [sys.executable, os.path.join(ROOT, "encryption_check.py"),
                "--data-dir", data_dir, "--db-path", db_path, "--backup-dir", os.path.join(root, "backups"),
                "--key-file", key_outside, "--evidence-dir", os.path.join(data_dir, "evidence"),
                "--temp-dir", os.path.join(root, "tmp"), "--encrypted-root", root]
        os.makedirs(os.path.join(root, "tmp"), exist_ok=True)
        os.makedirs(os.path.join(root, "backups"), exist_ok=True)
        r = subprocess.run(base, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # symlink inside root pointing OUTSIDE must fail for the DB path
        link = os.path.join(data_dir, "link.db")
        try:
            os.symlink(self.db, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation not permitted on this host")
        bad = [a if a != db_path else link for a in base]
        r = subprocess.run(bad, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout)


if __name__ == "__main__":
    unittest.main()
