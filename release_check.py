"""Release-discipline verifier (R10 §21).

Checks the live GitHub branch protection for `main`:
  * required status checks exactly cover the test matrix (3.11/3.12/3.13), strict
  * at least 1 required approving review
  * enforce_admins enabled (no routine administrator bypass)
  * force pushes and deletions disabled

Usage: GH_TOKEN=... python release_check.py [--repo owner/name] [--branch main]
Exit codes: 0 = compliant; 1 = non-compliant (readable but wrong);
2 = could not read protection (no token / insufficient scope) - an explicit
UNVERIFIED result, never a silent pass. CI runs this as a reporting step;
the authoritative run is performed with an authorised token before release
and its output is recorded in the round report.
"""
import argparse
import json
import os
import sys
import urllib.request

REQUIRED_CHECKS = {"test (3.11)", "test (3.12)", "test (3.13)"}


def fetch_protection(repo, branch, token):
    url = f"https://api.github.com/repos/{repo}/branches/{branch}/protection"
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def evaluate(p):
    problems = []
    checks = {c.get("context") for c in (p.get("required_status_checks") or {}).get("checks", [])}
    checks |= set((p.get("required_status_checks") or {}).get("contexts") or [])
    if not REQUIRED_CHECKS.issubset(checks):
        problems.append(f"required checks missing {sorted(REQUIRED_CHECKS - checks)} (have {sorted(x for x in checks if x)})")
    if not (p.get("required_status_checks") or {}).get("strict"):
        problems.append("required status checks are not strict (branch must be up to date)")
    reviews = (p.get("required_pull_request_reviews") or {}).get("required_approving_review_count") or 0
    if reviews < 1:
        problems.append(f"required approving reviews = {reviews} (< 1)")
    _prr = p.get("required_pull_request_reviews") or {}
    if not _prr.get("dismiss_stale_reviews"):
        problems.append("dismiss_stale_reviews is disabled (approvals survive new pushes)")
    if not _prr.get("require_last_push_approval"):
        problems.append("require_last_push_approval is disabled (latest push lacks approval)")
    if not (p.get("enforce_admins") or {}).get("enabled"):
        problems.append("enforce_admins is disabled (administrators can bypass)")
    if (p.get("allow_force_pushes") or {}).get("enabled"):
        problems.append("force pushes are allowed")
    if (p.get("allow_deletions") or {}).get("enabled"):
        problems.append("branch deletions are allowed")
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=os.environ.get("GST_RELEASE_REPO", "prateekm1007/gst-close-associate"))
    ap.add_argument("--branch", default="main")
    args = ap.parse_args()
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token:
        print("UNVERIFIED: no GH_TOKEN/GITHUB_TOKEN - branch protection not read (not a pass)")
        return 2
    try:
        protection = fetch_protection(args.repo, args.branch, token)
    except Exception as e:  # HTTPError 403/404 etc.
        print(f"UNVERIFIED: protection endpoint unreadable ({type(e).__name__}: {e}) - not a pass")
        return 2
    problems = evaluate(protection)
    if problems:
        print("NON-COMPLIANT branch protection for", args.branch)
        for prob in problems:
            print(" -", prob)
        return 1
    print(f"COMPLIANT: {args.branch} requires {sorted(REQUIRED_CHECKS)}, >=1 review, enforce_admins, no force-push/delete")
    return 0


if __name__ == "__main__":
    sys.exit(main())
