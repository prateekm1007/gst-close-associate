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
    ap.add_argument("--data-dir", default=None, help="default: GST_DATA_DIR or <repo>/data")
    ap.add_argument("--db-path", default=None, help="default: GST_DB_PATH or <repo>/gst.db (incl. WAL/SHM siblings)")
    ap.add_argument("--evidence-dir", default=None, help="default: <data-dir>/evidence")
    ap.add_argument("--temp-dir", default=None, help="default: system temp")
    ap.add_argument("--backup-dir", default=None, help="default: <repo>/backups")
    ap.add_argument("--key-file", default=None)
    ap.add_argument("--encrypted-root", default=os.environ.get("GST_ENCRYPTED_ROOT", ""))
    args = ap.parse_args()
    # R6 WS8: resolve the COMPLETE path set from shared app configuration when
    # args are omitted - omitting a path can never shrink the checklist.
    repo = os.path.dirname(os.path.abspath(__file__))
    args.data_dir = args.data_dir or os.environ.get("GST_DATA_DIR") or os.path.join(repo, "data")
    args.db_path = args.db_path or os.environ.get("GST_DB_PATH") or os.path.join(repo, "gst.db")
    args.evidence_dir = args.evidence_dir or os.path.join(args.data_dir, "evidence")
    args.backup_dir = args.backup_dir or os.path.join(repo, "backups")
    if not args.key_file:
        print(json.dumps({"encryption_gate": "FAIL", "failures": ["no key file specified - key location must be verified"]}, indent=2))
        return 1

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
        # R5: verify the ACTUAL configured DB path and each sibling file
        # (DB, WAL, SHM) individually - never infer siblings from the directory.
        db_resolved = os.path.realpath(args.db_path)
        for suffix in ("", "-wal", "-shm"):
            if root and not under(db_resolved + suffix, root):
                failures.append(f"configured DB path {db_resolved + suffix} is NOT under encrypted root {root}")
        if args.key_file and under(args.key_file, os.path.dirname(db_resolved)):
            failures.append("KEY FILE IS BESIDE THE DATABASE - keys must never live beside the data")
    if args.evidence_dir:
        if root and not under(args.evidence_dir, root):
            failures.append(f"evidence dir {args.evidence_dir} is NOT under encrypted root {root}")
        if args.key_file and under(args.key_file, args.evidence_dir):
            failures.append("KEY FILE IS INSIDE THE EVIDENCE DIRECTORY")
    import tempfile as _tf
    temp_dir = args.temp_dir or _tf.gettempdir()
    if root and not under(temp_dir, root):
        failures.append(f"temp dir {temp_dir} is NOT under encrypted root {root} (temp snapshots/backups must not land on unencrypted storage)")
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
