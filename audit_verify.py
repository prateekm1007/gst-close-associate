"""Independent audit-chain verifier + external checkpoint export (R2/R4).

  python audit_verify.py --db gst.db                 # verify full chain
  python audit_verify.py --db gst.db --checkpoint-out /elsewhere/cp.json
  python audit_verify.py --db gst.db --checkpoint /elsewhere/cp.json

R4 strictness: empty entry hashes FAIL; every prev_hash link must match;
checkpoint verification recomputes the exact historical prefix the checkpoint
refers to AND its checkpoint_hash, so later events, truncation, alteration,
deletion or reordering are all detected. The verifier is standalone (does not
import server.py). Checkpoint files must live outside the DB directory.
"""
import argparse, hashlib, json, os, sqlite3, sys


def recompute(db_path, upto_id=None):
    c = sqlite3.connect(db_path)
    c.row_factory = sqlite3.Row
    prev, count, last_id = "", 0, 0
    q = "SELECT * FROM audit_log" + (f" WHERE id<={int(upto_id)}" if upto_id else "") + " ORDER BY id ASC"
    try:
        rows = c.execute(q).fetchall()
    except sqlite3.Error as e:
        return {"ok": False, "reason": f"audit_log unreadable: {e}", "upto_id": 0, "head_hash": "", "count": 0}
    for r in rows:
        cols = r.keys()
        if "chain_version" in cols and int(r["chain_version"] or 1) >= 2:
            payload = json.dumps([prev, r["firm_id"], r["job_id"], r["actor"], r["action"], r["detail"], r["created_at"]],
                                 ensure_ascii=False, separators=(",", ":"))
            expect = hashlib.sha256(payload.encode()).hexdigest()
        else:
            payload = f"{prev}|{r['firm_id']}|{r['job_id']}|{r['actor']}|{r['action']}|{r['detail']}|{r['created_at']}"
            expect = hashlib.sha256(payload.encode()).hexdigest()
        if not r["entry_hash"]:
            return {"ok": False, "reason": f"entry {r['id']} has empty entry_hash", "upto_id": last_id, "head_hash": prev, "count": count}
        if expect != r["entry_hash"]:
            return {"ok": False, "reason": f"entry {r['id']} altered (hash mismatch)", "upto_id": last_id, "head_hash": prev, "count": count}
        if (r["prev_hash"] or "") != prev:
            return {"ok": False, "reason": f"entry {r['id']} prev-link broken (deleted/reordered)", "upto_id": last_id, "head_hash": prev, "count": count}
        prev = r["entry_hash"]
        count += 1
        last_id = r["id"]
    if upto_id and last_id != upto_id:
        return {"ok": False, "reason": f"prefix truncated: expected upto_id {upto_id}, found {last_id}",
                "upto_id": last_id, "head_hash": prev, "count": count}
    return {"ok": True, "reason": "", "upto_id": last_id, "head_hash": prev, "count": count}


def cp_hash(upto_id, head_hash, count):
    return hashlib.sha256(f"v2|{upto_id}|{head_hash}|{count}".encode()).hexdigest()


def cp_hash_legacy(upto_id, head_hash, count):
    return hashlib.sha256(f"{upto_id}|{head_hash}|{count}".encode()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--checkpoint-out", default=None)
    ap.add_argument("--checkpoint", default=None)
    ap.add_argument("--allow-local-checkpoint", action="store_true")
    args = ap.parse_args()
    result = recompute(args.db)
    print(json.dumps(result, indent=2))
    if not result["ok"]:
        return 1
    db_dir = os.path.dirname(os.path.abspath(args.db))
    target = args.checkpoint_out or args.checkpoint
    if target and not args.allow_local_checkpoint:
        if os.path.dirname(os.path.abspath(target)) == db_dir:
            print("refusing checkpoint inside DB directory (must be retained externally)", file=sys.stderr)
            return 2
    if args.checkpoint_out:
        cp = dict(result)
        cp["checkpoint_hash"] = cp_hash(result["upto_id"], result["head_hash"], result["count"])
        os.makedirs(os.path.dirname(os.path.abspath(args.checkpoint_out)), exist_ok=True)
        with open(args.checkpoint_out, "w") as f:
            json.dump(cp, f, indent=2)
        print(f"checkpoint written: {args.checkpoint_out}")
    if args.checkpoint:
        if not os.path.exists(args.checkpoint):
            print("checkpoint file MISSING", file=sys.stderr)
            return 1
        cp = json.load(open(args.checkpoint))
        expect_hash = cp_hash(cp.get("upto_id"), cp.get("head_hash"), cp.get("count"))
        if cp.get("checkpoint_hash") not in (expect_hash, cp_hash_legacy(cp.get("upto_id"), cp.get("head_hash"), cp.get("count"))):
            print(f"checkpoint_hash mismatch: stored={cp.get('checkpoint_hash')} recomputed={expect_hash}", file=sys.stderr)
            return 1
        prefix = recompute(args.db, upto_id=cp.get("upto_id"))
        if not prefix["ok"] or prefix["head_hash"] != cp.get("head_hash") or prefix["count"] != cp.get("count"):
            print(f"checkpoint prefix mismatch: {prefix}", file=sys.stderr)
            return 1
        print("checkpoint prefix + hash verified against database")
    return 0


if __name__ == "__main__":
    sys.exit(main())
