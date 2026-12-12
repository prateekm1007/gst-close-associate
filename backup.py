"""Consistent SQLite backup, optionally AES-256-GCM encrypted (R2 Rule 3).

  python backup.py [--db gst.db] [--out backups] [--key-file KEY] [--passphrase PW]
  python backup.py --decrypt backup.db.enc --out restored.db [--key-file KEY] [--passphrase PW]

Key from --passphrase (or GST_BACKUP_PASSPHRASE env) is stretched with
PBKDF2-HMAC-SHA256 (600k iterations, per-backup random salt stored in header).
--key-file must contain exactly 32 raw bytes and MUST live outside the data
directory. Without a key the backup is plaintext and the manifest says so -
never treat a plaintext backup as protected.
"""
import argparse, hashlib, json, os, sqlite3, sys, uuid
from datetime import datetime

MAGIC = b"GSTENC1\n"


def _key(args, salt):
    if args.key_file:
        with open(args.key_file, "rb") as _kf:
            raw = _kf.read()
        if len(raw) != 32:
            raise SystemExit("key file must contain exactly 32 raw bytes")
        return raw
    pw = args.passphrase or os.environ.get("GST_BACKUP_PASSPHRASE", "")
    if not pw:
        return None
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600_000, dklen=32)


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM
    except ImportError:
        raise SystemExit("cryptography package required for encryption: pip install cryptography")


def _snapshot_bytes(db_path):
    import app_config
    # R8 WS8: snapshots route through the configured temp dir (the same dir the
    # deployment checker attests), with a unique private name per backup.
    tmp = os.path.join(app_config.resolve_temp_dir(), f"gst-snapshot-{uuid.uuid4().hex}.tmp")
    src = dst = None
    try:
        src = sqlite3.connect(db_path)
        dst = sqlite3.connect(tmp)
        with dst:
            src.backup(dst)
        with open(tmp, "rb") as _f:
            return _f.read()
    finally:
        # R9 WS9: both connections close on EVERY path (success, backup failure, read failure)
        for _c in (dst, src):
            try:
                if _c is not None:
                    _c.close()
            except Exception:
                pass
        # R4: plaintext temp snapshot must never survive an interrupted backup
        try:
            os.remove(tmp)
        except Exception:
            pass


def resolved_db_path(explicit=None):
    """Shared resolver (app_config): explicit --db > GST_DB_PATH > repo default."""
    import app_config
    return app_config.resolve_db_path(explicit)


def _is_production(args):
    return bool(getattr(args, "production", False)) or os.environ.get("GST_ENV") == "production"


def do_backup(args):
    args.db = resolved_db_path(getattr(args, "db", None))
    _key_source = args.key_file or args.passphrase or os.environ.get("GST_BACKUP_PASSPHRASE")
    if _is_production(args) and not _key_source:
        raise SystemExit("PRODUCTION: plaintext backups are prohibited (however production was activated) - pass --key-file or --passphrase")
    if not _key_source and not getattr(args, "allow_plaintext", False):
        raise SystemExit("encrypted backup required: pass --key-file or --passphrase (plaintext only via explicit --allow-plaintext for local dev)")
    data = _snapshot_bytes(args.db)
    import app_config
    args.out = app_config.resolve_backup_dir(getattr(args, "out", None))
    os.makedirs(args.out, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
    salt = os.urandom(16)
    key = _key(args, salt)
    manifest = {"created_at": datetime.now().isoformat(), "source_db": resolved_db_path(args.db)}
    if key:
        nonce = os.urandom(12)
        ct = _aesgcm()(key).encrypt(nonce, data, MAGIC)
        payload = MAGIC + salt + nonce + ct
        dest = os.path.join(args.out, f"gst-{stamp}.db.enc")
        manifest.update({"file": os.path.basename(dest), "encrypted": True, "kdf": "PBKDF2-HMAC-SHA256/600k" if not args.key_file else "raw-key-file",
                         "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()})
    else:
        dest = os.path.join(args.out, f"gst-{stamp}.db")
        payload = data
        manifest.update({"file": os.path.basename(dest), "encrypted": False,
                         "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                         "warning": "PLAINTEXT backup - do not store without volume encryption"})
    _tmp_dest = dest + f".tmp-{uuid.uuid4().hex}"
    _tmp_m = None
    try:
        with open(_tmp_dest, "wb") as _f:
            _f.write(payload)
        os.replace(_tmp_dest, dest)  # atomic publish: no partial backup visible
        mpath = dest + ".manifest.json"
        _tmp_m = mpath + f".tmp-{uuid.uuid4().hex}"
        with open(_tmp_m, "w") as f:
            json.dump(manifest, f, indent=2)
        os.replace(_tmp_m, mpath)
    except Exception:
        # R10 WS9: guaranteed cleanup - no temp leftovers, and a published backup
        # whose manifest failed is removed (never a manifest-less "successful" backup)
        for _p in (_tmp_dest, _tmp_m):
            try:
                if _p:
                    os.remove(_p)
            except Exception:
                pass
        try:
            os.remove(dest)
        except Exception:
            pass
        raise
    print(f"backup: {dest} encrypted={manifest['encrypted']} sha256={manifest['sha256'][:16]}...")
    print(f"manifest: {mpath}")
    if manifest["encrypted"]:
        print("restore: python backup.py --decrypt <file> --out restored.db [--key-file KEY | --passphrase PW]")


def do_decrypt(args):
    with open(args.decrypt, "rb") as _f:
        raw = _f.read()
    if not raw.startswith(MAGIC):
        raise SystemExit("input is not an encrypted GST backup (bad magic)")
    off = len(MAGIC)
    salt, nonce, ct = raw[off:off + 16], raw[off + 16:off + 28], raw[off + 28:]
    key = _key(args, salt)
    if not key:
        raise SystemExit("decryption key required (--key-file or --passphrase/GST_BACKUP_PASSPHRASE)")
    try:
        data = _aesgcm()(key).decrypt(nonce, ct, MAGIC)
    except Exception:
        raise SystemExit("decryption FAILED (wrong key or corrupted backup) - no output written")
    _tmp_out = args.out + f".tmp-{uuid.uuid4().hex}"
    try:
        with open(_tmp_out, "wb") as _f:
            _f.write(data)
        os.replace(_tmp_out, args.out)
    except Exception:
        try:
            os.remove(_tmp_out)
        except Exception:
            pass
        raise
    print(f"decrypted: {args.out} ({len(data)} bytes sha256={hashlib.sha256(data).hexdigest()[:16]}...)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=None, help="database path (default: GST_DB_PATH env or <repo>/gst.db, resolved)")
    ap.add_argument("--production", action="store_true", help="production mode: plaintext backups refused regardless of --allow-plaintext")
    ap.add_argument("--out", default=None, help="backup destination dir (default: GST_BACKUP_DIR or <repo>/backups via shared resolver)")
    ap.add_argument("--key-file", default=None)
    ap.add_argument("--passphrase", default=None)
    ap.add_argument("--allow-plaintext", action="store_true", help="dev only: write a plaintext backup (refused under GST_ENV=production)")
    ap.add_argument("--decrypt", default=None, help="encrypted backup file to decrypt")
    args = ap.parse_args()
    if args.decrypt:
        do_decrypt(args)
    else:
        do_backup(args)


if __name__ == "__main__":
    main()
