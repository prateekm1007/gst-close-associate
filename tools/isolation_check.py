"""Run every collected test id in its OWN process (Constitution T-1).

Usage:
  python tools/isolation_check.py [--filter SUBSTR] [--jobs N] [--timeout S]
                                  [--list] [--out results.json]

Exit code 0 iff every selected test passes alone. A test that only passes
after another test has run is a FAIL here by design (order coupling).
"""
import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def collect_ids(pattern=None):
    loader = unittest.TestLoader()
    suite = loader.discover(os.path.join(ROOT, "tests"))
    ids = []

    def walk(s):
        for item in s:
            if isinstance(item, unittest.TestSuite):
                walk(item)
            else:
                ids.append(item.id())

    walk(suite)
    ids = sorted(set(ids))
    if pattern:
        ids = [i for i in ids if pattern in i]
    return ids


def run_one(test_id, timeout):
    start = time.time()
    try:
        # Run from tests/ so top-level test module ids import directly;
        # PYTHONPATH=ROOT lets test modules import server/gst_engine.
        env = dict(os.environ)
        env["PYTHONPATH"] = ROOT + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        r = subprocess.run(
            [sys.executable, "-m", "unittest", test_id],
            cwd=os.path.join(ROOT, "tests"), env=env,
            capture_output=True, text=True, timeout=timeout,
        )
        ok = r.returncode == 0
        tail = (r.stdout + r.stderr).strip().splitlines()[-3:]
        return {"id": test_id, "ok": ok, "seconds": round(time.time() - start, 1),
                "tail": tail}
    except subprocess.TimeoutExpired:
        return {"id": test_id, "ok": False, "seconds": round(time.time() - start, 1),
                "tail": [f"TIMEOUT after {timeout}s"]}
    except Exception as ex:  # subprocess spawn failure etc.
        return {"id": test_id, "ok": False, "seconds": round(time.time() - start, 1),
                "tail": [f"spawn error: {ex!r}"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--filter", default=None, help="substring filter on test ids")
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    ids = collect_ids(args.filter)
    if args.list:
        print("\n".join(ids))
        print(f"# {len(ids)} test ids", file=sys.stderr)
        return 0
    print(f"isolation_check: {len(ids)} test ids, jobs={args.jobs}, timeout={args.timeout}s")
    results = []
    started = time.time()
    if args.jobs > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as ex:
            futs = {ex.submit(run_one, tid, args.timeout): tid for tid in ids}
            for fut in concurrent.futures.as_completed(futs):
                res = fut.result()
                results.append(res)
                mark = "ok  " if res["ok"] else "FAIL"
                print(f"[{mark}] {res['id']} ({res['seconds']}s)", flush=True)
    else:
        for tid in ids:
            res = run_one(tid, args.timeout)
            results.append(res)
            mark = "ok  " if res["ok"] else "FAIL"
            print(f"[{mark}] {res['id']} ({res['seconds']}s)", flush=True)
    failed = [r for r in results if not r["ok"]]
    passed = len(results) - len(failed)
    print(f"isolation_check: {passed} passed, {len(failed)} failed, "
          f"{len(results)} total in {round(time.time() - started, 1)}s")
    for r in failed:
        print(f"FAIL {r['id']}")
        for line in r["tail"]:
            print(f"    {line}")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump({"total": len(results), "passed": passed,
                       "failed": [r["id"] for r in failed],
                       "results": results}, f, indent=1)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
