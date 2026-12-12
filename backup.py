"""Consistent SQLite backup with a SHA-256 manifest.

Usage: python backup.py [--db gst.db] [--out backups]
Restore: stop the server, copy the chosen backup over the DB file, restart.
Store backups on encrypted media (encryption at rest is a deployment control;
this script does not encrypt the copy itself - see AUDIT_R1.md limitations).
"""
import argparse, hashlib, json, os, sqlite3
from datetime import datetime


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "gst.db"))
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "backups"))
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = os.path.join(args.out, f"gst-{stamp}.db")
    src = sqlite3.connect(args.db)
    dst = sqlite3.connect(dest)
    with dst:
        src.backup(dst)
    dst.close(); src.close()
    data = open(dest, "rb").read()
    manifest = {"file": os.path.basename(dest), "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "created_at": datetime.now().isoformat(),
                "source_db": os.path.abspath(args.db)}
    mpath = dest + ".manifest.json"
    with open(mpath, "w") as f:
        json.dump(manifest, f, indent=2)
    print(f"backup: {dest} ({len(data)} bytes sha256={manifest['sha256'][:16]}...)")
    print(f"manifest: {mpath}")
    print("restore: stop server, verify sha256 against manifest, copy backup over gst.db, start server")


if __name__ == "__main__":
    main()
