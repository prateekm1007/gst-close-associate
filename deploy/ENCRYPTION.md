# Encryption at rest — deployment strategy (R2, Rule 3)

Status: **the application does not encrypt the live SQLite file itself.**
Real client data must only be accepted on a host satisfying this document.
`python encryption_check.py` verifies the path/key-separation conditions and
exits non-zero on failure — run it in deployment acceptance, not just setup.

## What must be encrypted
| Asset | Control |
|---|---|
| Live DB `gst.db` + `-wal`/`-shm` | Encrypted volume (LUKS / cloud EBS-KMS / BitLocker) on the data directory |
| Backups | AES-256-GCM encrypted via `backup.py --passphrase/--key-file` (tested: ciphertext contains no plaintext markers; wrong key fails) **in addition to** volume encryption |
| Temporary uploads | Server processes uploads in memory; nothing is written to a temp path by design — verify `$TEMP` is not used for upload staging in deployment |
| Exported workpapers | Generated in-memory and streamed; operators must store downloads on encrypted endpoints (policy, cannot be enforced by server) |
| Recovery copies | Same encrypted-backup format and key custody as backups |

## Keys
- Generate: `openssl rand 32 > gst-backup.key` (raw-key mode) **or** use a strong
  passphrase via `GST_BACKUP_PASSPHRASE` (PBKDF2-HMAC-SHA256, 600k iterations,
  per-backup random salt in the file header).
- Storage: key file / passphrase lives in a secrets manager or offline custody —
  **never** in the data directory, backup directory, repo, or beside the DB.
  `encryption_check.py` FAILS if the key path is inside the data/backup dirs.
- Rotation: generate a new key, take a fresh encrypted backup with it, decrypt
  one old backup with the old key to confirm custody, then destroy the old key
  only after all backups under it are re-encrypted or expired. Record rotations
  in the audit log (action only, never key material).
- Loss of key = loss of backups. That is the design property being tested:
  a copied backup without the key must be unreadable.

## Verification evidence (automated)
`tests/test_encryption.py`: encrypted backup contains no known plaintext
(client email marker absent), correct key restores a DB whose audit chain
verifies, wrong key fails with no output file. `encryption_check.py` covers
path separation. Volume-level encryption itself is a host attestation,
recorded at deployment acceptance — this repo does not fabricate it.
