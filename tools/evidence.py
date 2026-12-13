"""Emit machine-generated release evidence (Constitution C-2/C-3).

Usage: python tools/evidence.py [--base <git-ref>]

Prints one JSON object to stdout. Every number is computed from the live
repository / GitHub at invocation time; sections that cannot be obtained
(no network, no gh auth, missing baseline file) are reported as null with
an "omitted" reason — never guessed. STATUS.md numbers must come from
this output at generation time; CI verifies the collected-count line.
"""
import argparse
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run(args, timeout=60):
    r = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip()[:300])
    return r.stdout.strip()


def _git(*args):
    return _run(["git", *args])


def section(name, fn):
    try:
        return fn()
    except Exception as ex:
        return {"omitted": f"{name} unavailable: {ex}"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="27ad9a2d9061d1e1cc1140a6bb8055853ab8e890",
                    help="PR base ref for diff stats (default: PR #1 base main@27ad9a2)")
    args = ap.parse_args()
    out = {}

    out["head_sha"] = section("head_sha", lambda: _git("rev-parse", "HEAD"))
    out["branch"] = section("branch", lambda: _git("rev-parse", "--abbrev-ref", "HEAD"))
    out["generated_at_utc"] = section(
        "generated_at_utc",
        lambda: _run([sys.executable, "-c",
                      "import datetime;print(datetime.datetime.now(datetime.timezone.utc).isoformat())"]))

    def _collected():
        suite = unittest.TestLoader().discover(os.path.join(ROOT, "tests"))
        return suite.countTestCases()

    out["collected_tests"] = section("collected_tests", _collected)

    def _baseline():
        lines = [ln.strip() for ln in open(os.path.join(ROOT, "TEST_COUNT_BASELINE.txt"), encoding="utf-8")
                 if ln.strip() and not ln.strip().startswith("#")]
        return int(lines[0])

    out["test_count_baseline"] = section("test_count_baseline", _baseline)

    out["worktree_clean"] = section("worktree_clean", lambda: _git("status", "--porcelain") == "")

    def _diff():
        stat = _git("diff", "--shortstat", f"{args.base}..HEAD")
        ahead = _git("rev-list", "--count", f"{args.base}..HEAD")
        return {"base": args.base, "ahead": int(ahead), "shortstat": stat}

    out["diff"] = section("diff", _diff)

    def _ci_runs():
        head = out["head_sha"] if isinstance(out["head_sha"], str) else _git("rev-parse", "HEAD")
        raw = _run(["gh", "run", "list", "--commit", head, "--limit", "20",
                    "--json", "databaseId,event,conclusion,headSha"])
        runs = json.loads(raw)
        runs = [r for r in runs if r.get("headSha") == head]
        keep = []
        for ev in ("push", "pull_request"):
            cand = [r for r in runs if r.get("event") == ev]
            if cand:
                keep.append({"event": ev, "run_id": cand[0]["databaseId"],
                             "conclusion": cand[0].get("conclusion")})
        return keep

    out["ci_runs_at_head"] = section("ci_runs_at_head", _ci_runs)

    def _threads():
        q = ("query($o:String!,$r:String!,$n:Int!){repository(owner:$o,name:$r){"
             "pullRequest(number:$n){reviewThreads(first:100){totalCount nodes{isResolved}}}}}")
        raw = _run(["gh", "api", "graphql", "-f", f"query={q}",
                    "-f", "o=prateekm1007", "-f", "r=gst-close-associate", "-F", "n=1"])
        nodes = json.loads(raw)["data"]["repository"]["pullRequest"]["reviewThreads"]["nodes"]
        total = len(nodes)
        resolved = sum(1 for t in nodes if t.get("isResolved"))
        return {"total": total, "resolved": resolved, "unresolved": total - resolved}

    out["review_threads"] = section("review_threads", _threads)

    print(json.dumps(out, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
