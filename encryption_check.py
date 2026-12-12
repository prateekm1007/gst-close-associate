"""Deployment acceptance check for the encryption-at-rest gate (R7 WS8).

Resolves the COMPLETE active path set from the shared application
configuration (`app_config` - the same resolver the server and backup use),
with CLI args as explicit overrides. Checks every path individually
(symlink-resolved): database, WAL, SHM, data dir, evidence dir, imports dir,
temp dir, backup dir, and key-file separation. Omitting an argument can
never shrink the checklist - defaults come from the real configuration.

Exits 0 only if every check passes. Volume encryption itself is a host
attestation; this script refuses to claim it passed on unconfigured hosts.
"""
import argparse, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app_config


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default=None)
    ap.add_argument("--db-path", default=None)
    ap.add_argument("--evidence-dir", default=None)
    ap.add_argument("--temp-dir", default=None)
    ap.add_argument("--backup-dir", default=None)
    ap.add_argument("--key-file", default=None)
    ap.add_argument("--encrypted-root", default=os.environ.get("GST_ENCRYPTED_ROOT", ""))
    args = ap.parse_args()

    paths = app_config.resolve_all_paths(db=args.db_path, data_dir=args.data_dir,
                                         backup_dir=args.backup_dir, temp_dir=args.temp_dir,
                                         evidence_dir=args.evidence_dir)

    def under(path, root):
        path = os.path.realpath(path)
        root = os.path.realpath(root)
        return path == root or path.startswith(root + os.sep)

    failures = []
    root = args.encrypted_root
    if not root:
        failures.append("GST_ENCRYPTED_ROOT not set: cannot attest any path is on an encrypted volume")
    else:
        for label in ("db", "wal", "shm", "data_dir", "evidence_dir", "imports_dir", "temp_dir", "backup_dir"):
            if not under(paths[label], root):
                failures.append(f"{label} path {paths[label]} is NOT under encrypted root {root}")
    if not args.key_file:
        failures.append("no key file specified - key location must be verified")
    else:
        key_resolved = os.path.realpath(args.key_file)
        if under(key_resolved, paths["data_dir"]):
            failures.append("KEY FILE IS INSIDE THE DATA DIRECTORY - keys must never live beside the data")
        if under(key_resolved, paths["backup_dir"]):
            failures.append("KEY FILE IS INSIDE THE BACKUP DIRECTORY - keys must never live beside the backups")
        if under(key_resolved, paths["evidence_dir"]):
            failures.append("KEY FILE IS INSIDE THE EVIDENCE DIRECTORY")
        if under(key_resolved, os.path.dirname(paths["db"])):
            failures.append("KEY FILE IS BESIDE THE DATABASE - keys must never live beside the data")
        try:
            with open(args.key_file, "rb") as _kf:
                if len(_kf.read()) != 32:
                    failures.append("key file must contain exactly 32 raw bytes")
        except Exception as e:
            failures.append(f"key file unreadable: {e}")
    if os.path.isdir(paths["backup_dir"]):
        for name in os.listdir(paths["backup_dir"]):
            if name.endswith(".db") and not name.endswith(".db.enc"):
                failures.append(f"plaintext backup present: {name} (use encrypted backups)")

    verdict = "FAIL" if failures else "PASS"
    print(json.dumps({"encryption_gate": verdict, "failures": failures, "paths": paths}, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
