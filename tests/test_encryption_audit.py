"""R2 Rules 3+5: encrypted backups (unreadable without key), audit checkpoint
tamper detection on altered/deleted/reordered history, path-separation gate."""
import argparse, json, os, shutil, sqlite3, subprocess, sys, tempfile, types, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server
import backup as backup_mod
import audit_verify

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class TestEncryptionAndAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "cas.db")
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.db = server.DB_PATH
        cls.key = os.path.join(cls.tmp, "backup.key")
        with open(cls.key, "wb") as f:
            f.write(os.urandom(32))
        cls.wrong_key = os.path.join(cls.tmp, "wrong.key")
        with open(cls.wrong_key, "wb") as f:
            f.write(os.urandom(32))
        os.environ.pop("GST_BACKUP_PASSPHRASE", None)

    def _args(self, **kw):
        base = dict(db=self.db, out=os.path.join(self.tmp, "backups"), key_file=None, passphrase=None, decrypt=None)
        base.update(kw)
        return types.SimpleNamespace(**base)

    def test_encrypted_backup_unreadable_without_key_and_restores(self):
        backup_mod.do_backup(self._args(key_file=self.key))
        enc_files = [f for f in os.listdir(os.path.join(self.tmp, "backups")) if f.endswith(".db.enc")]
        self.assertEqual(len(enc_files), 1)
        enc_path = os.path.join(self.tmp, "backups", enc_files[0])
        with open(enc_path, "rb") as _f:
            blob = _f.read()
        self.assertNotIn(b"acmeretail", blob)
        self.assertNotIn(b"sharmaca", blob)
        restored = os.path.join(self.tmp, "restored.db")
        backup_mod.do_decrypt(self._args(decrypt=enc_path, out=restored, key_file=self.key))
        self.assertTrue(os.path.exists(restored))
        self.assertTrue(audit_verify.recompute(restored)["ok"])
        # wrong key: SystemExit and NO output file
        bad_out = os.path.join(self.tmp, "should-not-exist.db")
        with self.assertRaises(SystemExit):
            backup_mod.do_decrypt(self._args(decrypt=enc_path, out=bad_out, key_file=self.wrong_key))
        self.assertFalse(os.path.exists(bad_out))

    def test_tamper_detection_alter_delete_checkpoint(self):
        work = os.path.join(self.tmp, "tamper"); os.makedirs(work, exist_ok=True)
        base = os.path.join(work, "base.db"); shutil.copy(self.db, base)
        ext_dir = os.path.join(self.tmp, "external"); os.makedirs(ext_dir, exist_ok=True)
        cp_path = os.path.join(ext_dir, "checkpoint.json")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "audit_verify.py"), "--db", base,
                            "--checkpoint-out", cp_path], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "audit_verify.py"), "--db", base,
                            "--checkpoint", cp_path], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # altered historical event
        for label, mutate in [
            ("alter", "UPDATE audit_log SET detail='forged' WHERE id=(SELECT MIN(id)+1 FROM audit_log)"),
            ("delete", "DELETE FROM audit_log WHERE id=(SELECT MIN(id)+1 FROM audit_log)"),
        ]:
            mutated = os.path.join(work, f"{label}.db"); shutil.copy(base, mutated)
            c = sqlite3.connect(mutated); c.execute(mutate); c.commit(); c.close()
            res = audit_verify.recompute(mutated)
            self.assertFalse(res["ok"], f"{label} not detected: {res}")
            r = subprocess.run([sys.executable, os.path.join(ROOT, "audit_verify.py"), "--db", mutated,
                                "--checkpoint", cp_path], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, f"{label} checkpoint verify should fail")

    def test_encryption_check_path_separation(self):
        data_dir = os.path.join(self.tmp, "data"); os.makedirs(data_dir, exist_ok=True)
        backup_dir = os.path.join(self.tmp, "data", "backups"); os.makedirs(backup_dir, exist_ok=True)
        # key beside the data -> FAIL
        bad_key = os.path.join(data_dir, "k.key")
        with open(bad_key, "wb") as _f:
            _f.write(os.urandom(32))
        r = subprocess.run([sys.executable, os.path.join(ROOT, "encryption_check.py"),
                            "--data-dir", data_dir, "--backup-dir", backup_dir, "--key-file", bad_key,
                            "--encrypted-root", self.tmp], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout)
        # correct layout -> PASS
        good_key = os.path.join(self.tmp, "keys", "k.key"); os.makedirs(os.path.dirname(good_key), exist_ok=True)
        with open(good_key, "wb") as _f:
            _f.write(os.urandom(32))
        tmp_dir = os.path.join(self.tmp, "tmp"); os.makedirs(tmp_dir, exist_ok=True)
        db_path = os.path.join(data_dir, "live.db"); open(db_path, "w").close()
        r = subprocess.run([sys.executable, os.path.join(ROOT, "encryption_check.py"),
                            "--data-dir", data_dir, "--backup-dir", backup_dir, "--key-file", good_key,
                            "--db-path", db_path, "--evidence-dir", os.path.join(data_dir, "evidence"),
                            "--temp-dir", tmp_dir,
                            "--encrypted-root", self.tmp], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
