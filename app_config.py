"""Single shared path configuration (R7 WS8).

Server, backup and the deployment checker MUST resolve paths through here so
runtime, backup and attestation can never silently disagree about where the
database, WAL/SHM, evidence, imports, temp files and backups actually live.
Precedence (per path): explicit CLI/value > environment > repository default.
Everything is returned symlink-resolved (realpath).
"""
import os

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))


def _resolve(p):
    return os.path.realpath(p)


def resolve_db_path(explicit=None):
    return _resolve(explicit or os.environ.get("GST_DB_PATH") or os.path.join(REPO_ROOT, "gst.db"))


def resolve_data_dir(explicit=None):
    return _resolve(explicit or os.environ.get("GST_DATA_DIR") or os.path.join(REPO_ROOT, "data"))


def resolve_backup_dir(explicit=None):
    return _resolve(explicit or os.environ.get("GST_BACKUP_DIR") or os.path.join(REPO_ROOT, "backups"))


def resolve_temp_dir(explicit=None):
    import tempfile
    return _resolve(explicit or os.environ.get("GST_TEMP_DIR") or tempfile.gettempdir())


def resolve_all_paths(db=None, data_dir=None, backup_dir=None, temp_dir=None, evidence_dir=None):
    dd = resolve_data_dir(data_dir)
    dbp = resolve_db_path(db)
    return {
        "db": dbp,
        "wal": dbp + "-wal",
        "shm": dbp + "-shm",
        "data_dir": dd,
        "evidence_dir": _resolve(evidence_dir) if evidence_dir else os.path.join(dd, "evidence"),
        "imports_dir": os.path.join(dd, "imports"),
        "temp_dir": resolve_temp_dir(temp_dir),
        "backup_dir": resolve_backup_dir(backup_dir),
    }
