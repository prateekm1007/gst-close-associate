"""Deployment acceptance check for the encryption-at-rest gate (Rule 3).

Verifies path conditions that CAN be checked from the host:
  - data dir and backup dir are under GST_ENCRYPTED_ROOT (the volume that the
    operator has attested is encrypted),
  - the backup key file / passphrase source is NOT inside data or backup dirs,
  - no plaintext (unencrypted) recent backup sits in the backup dir.

Exits 0 only if every check passes. Volume encryption itself is a host
attestation; this script refuses to claim it passed on unconfigured hosts.
"""
import argparse, json, os, sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--db-path", default=None, help="actual configured SQLite DB path (GST_DB_PATH) to verify, incl. WAL/SHM siblings")
    ap.add_argument("--backup-dir", default=None)
    ap.add_argument("--key-file", default=None)
    ap.add_argument("--encrypted-root", default=os.environ.get("GST_ENCRYPTED_ROOT", ""))
    args = ap.parse_args()

    def under(path, root):
        # R3: resolve symlinks/junctions before containment checks (a symlinked
        # data dir pointing off the encrypted volume must FAIL, not pass by spelling)
        path = os.path.realpath(path)
        root = os.path.realpath(root)
        return path == root or path.startswith(root + os.sep)

    failures = []
    root = args.encrypted_root
    if not root:
        failures.append("GST_ENCRYPTED_ROOT not set: cannot attest any path is on an encrypted volume")
    else:
        if not under(args.data_dir, root):
            failures.append(f"data dir {args.data_dir} is NOT under encrypted root {root}")
        if args.backup_dir and not under(args.backup_dir, root):
            failures.append(f"backup dir {args.backup_dir} is NOT under encrypted root {root}")
    if args.key_file:
        if under(args.key_file, args.data_dir):
            failures.append("KEY FILE IS INSIDE THE DATA DIRECTORY - keys must never live beside the data")
        if args.backup_dir and under(args.key_file, args.backup_dir):
            failures.append("KEY FILE IS INSIDE THE BACKUP DIRECTORY - keys must never live beside the backups")
        try:
            if len(open(args.key_file, "rb").read()) != 32:
                failures.append("key file must contain exactly 32 raw bytes")
        except Exception as e:
            failures.append(f"key file unreadable: {e}")
    if args.db_path:
        # R4: verify the ACTUAL configured DB path (and its WAL/SHM siblings),
        # not just a nominal data directory.
        if root and not under(args.db_path, root):
            failures.append(f"configured DB path {args.db_path} is NOT under encrypted root {root}")
        if args.key_file and under(args.key_file, os.path.dirname(os.path.abspath(args.db_path))):
            failures.append("KEY FILE IS BESIDE THE DATABASE - keys must never live beside the data")
    if args.backup_dir and os.path.isdir(args.backup_dir):
        for name in os.listdir(args.backup_dir):
            if name.endswith(".db") and not name.endswith(".db.enc"):
                failures.append(f"plaintext backup present: {name} (use encrypted backups)")

    if failures:
        print(json.dumps({"encryption_gate": "FAIL", "failures": failures}, indent=2))
        return 1
    print(json.dumps({"encryption_gate": "PASS",
                      "note": "path/key-separation verified; volume encryption remains a host attestation"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
