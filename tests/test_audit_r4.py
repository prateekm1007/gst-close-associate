"""R4 s.6: verifier strictness - empty hashes, prefix checkpoints, wrong hashes,
truncation, restore. Uses the standalone CLI (independent recomputation)."""
import os, shutil, sqlite3, subprocess, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class TestAuditR4(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        server.DB_PATH = os.path.join(cls.tmp, "audit.db")
        c = server.conn(); server.migrate(c); server.seed_demo(c, demo_mode=True); c.close()
        cls.db = server.DB_PATH
        cls.ext = os.path.join(cls.tmp, "external"); os.makedirs(cls.ext, exist_ok=True)

    def _cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "audit_verify.py"), *args],
                              capture_output=True, text=True)

    def _copy(self, name):
        dst = os.path.join(self.tmp, name)
        shutil.copy(self.db, dst)
        return dst

    def test_checkpoint_prefix_survives_later_events_and_detects_tamper_variants(self):
        cp = os.path.join(self.ext, "cp1.json")
        r = self._cli("--db", self.db, "--checkpoint-out", cp)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # add more events after checkpoint: prefix must still verify
        c = server.conn()
        server.audit(c, "firm-sharma", None, "tester", "post_checkpoint_event", "after")
        c.commit(); c.close()
        r = self._cli("--db", self.db, "--checkpoint", cp)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # empty hash
        bad = self._copy("empty.db")
        c = sqlite3.connect(bad); c.execute("UPDATE audit_log SET entry_hash='' WHERE id=(SELECT MIN(id)+1 FROM audit_log)"); c.commit(); c.close()
        r = self._cli("--db", bad)
        self.assertEqual(r.returncode, 1)
        # wrong checkpoint hash (tamper the checkpoint file)
        import json
        with open(cp) as _f:
            cp_bad = json.load(_f)
        cp_bad["checkpoint_hash"] = "0" * 64
        bad_cp = os.path.join(self.ext, "cp-bad.json")
        with open(bad_cp, "w") as _f:
            json.dump(cp_bad, _f)
        r = self._cli("--db", self.db, "--checkpoint", bad_cp)
        self.assertEqual(r.returncode, 1)
        # truncated history (delete tail rows beyond a fresh checkpoint)
        cp2 = os.path.join(self.ext, "cp2.json")
        r = self._cli("--db", self.db, "--checkpoint-out", cp2)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        trunc = self._copy("trunc.db")
        c = sqlite3.connect(trunc)
        mx = c.execute("SELECT MAX(id) FROM audit_log").fetchone()[0]
        c.execute("DELETE FROM audit_log WHERE id=?", (mx,)); c.commit(); c.close()
        r = self._cli("--db", trunc, "--checkpoint", cp2)
        self.assertEqual(r.returncode, 1)
        # reordered/swapped content: swapping detail between adjacent rows breaks hashes
        reord = self._copy("reord.db")
        c = sqlite3.connect(reord)
        ids = [x[0] for x in c.execute("SELECT id FROM audit_log ORDER BY id LIMIT 3")]
        vals = [c.execute("SELECT detail FROM audit_log WHERE id=?", (i,)).fetchone()[0] for i in ids[:2]]
        c.execute("UPDATE audit_log SET detail=? WHERE id=?", (vals[1], ids[0]))
        c.execute("UPDATE audit_log SET detail=? WHERE id=?", (vals[0], ids[1]))
        c.commit(); c.close()
        r = self._cli("--db", reord)
        self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main()
