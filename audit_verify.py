"""Independent audit-chain verifier + external checkpoint export (R2 Rule 5).

  python audit_verify.py --db gst.db                 # verify chain, print head
  python audit_verify.py --db gst.db --checkpoint-out /elsewhere/cp.json
  python audit_verify.py --db gst.db --checkpoint /elsewhere/cp.json

The verifier recomputes the chain from raw rows with its own implementation
(it does not import server.py), so a compromised server codebase cannot make
verification pass vacuously. Checkpoint files must be retained OUTSIDE the
operational database directory; the verifier refuses a checkpoint inside the
DB directory unless --allow-local-checkpoint is passed.
"""
import argparse, hashlib, json, os, sqlite3, sys


def recompute(db_path):
    c = sqlite3.connect(db_path)
    c.row_factory = sqlite3.Row
    prev, count, last_id = "", 0, 0
    try:
        rows = c.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
    except sqlite3.Error as e:
        return {"ok": False, "reason": f"audit_log unreadable: {e}", "upto_id": 0, "head_hash": "", "count": 0}
    for r in rows:
        payload = f"{prev}|{r['firm_id']}|{r['job_id']}|{r['actor']}|{r['action']}|{r['detail']}|{r['created_at']}"
        expect = hashlib.sha256(payload.encode()).hexdigest()
        if r["entry_hash"] and expect != r["entry_hash"]:
            return {"ok": False, "reason": f"entry {r['id']} altered (hash mismatch)", "upto_id": last_id, "head_hash": prev, "count": count}
        if (r["prev_hash"] or "") != prev:
            return {"ok": False, "reason": f"entry {r['id']} prev-link broken (deleted/reordered)", "upto_id": last_id, "head_hash": prev, "count": count}
        prev = r["entry_hash"] or expect
        count += 1
        last_id = r["id"]
    return {"ok": True, "reason": "", "upto_id": last_id, "head_hash": prev, "count": count}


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
        cp["checkpoint_hash"] = hashlib.sha256(
            f"{result['upto_id']}|{result['head_hash']}|{result['count']}".encode()).hexdigest()
        os.makedirs(os.path.dirname(os.path.abspath(args.checkpoint_out)), exist_ok=True)
        with open(args.checkpoint_out, "w") as f:
            json.dump(cp, f, indent=2)
        print(f"checkpoint written: {args.checkpoint_out}")
    if args.checkpoint:
        if not os.path.exists(args.checkpoint):
            print("checkpoint file MISSING", file=sys.stderr)
            return 1
        cp = json.load(open(args.checkpoint))
        for k in ("upto_id", "head_hash", "count"):
            if cp.get(k) != result[k]:
                print(f"checkpoint mismatch on {k}: db={result[k]} checkpoint={cp.get(k)}", file=sys.stderr)
                return 1
        print("checkpoint matches database head")
    return 0


if __name__ == "__main__":
    sys.exit(main())
