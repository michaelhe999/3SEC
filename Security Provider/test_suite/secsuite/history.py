"""Run the suite on past commits:  python -m secsuite.history <repo> --last 10 -o history.json

Each commit is checked out into a temporary `git worktree` (your working tree is never touched),
scanned, and removed again. Results are written after every commit, so a run can be stopped and
continued with --resume.

NOTE: vulnerability data (Trivy/OSV databases, CISA KEV, EPSS) is as of *today*, not the commit date.
A row answers "what do we know today about the code as it was at that commit?".
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import __version__
from .cli import add_scan_options, scan, setup_logging
from .features import FEATURE_ORDER

log = logging.getLogger("secsuite")
DEP_FEATURES = ["vulnerable_dependencies", "direct_dependencies", "transitive_dependencies",
                "unpatched_dependencies", "dependency_impact"]
NOTE = ("Rows with measured.dependencies=false had no lockfile at that commit: the 5 dependency features are 0 "
        "because nothing was scanned (blank in the CSV), and severity/fixable/exposed counts exclude "
        "dependency findings. Vulnerability data (OSV/Trivy databases, CISA KEV, EPSS) is current as of the run date, not the "
        "commit date. branch_protection_failures is not measured per commit (current-state only) and is 0.")


def git(repo: Path, *a: str, check=True) -> str:
    p = subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, timeout=300)
    if check and p.returncode != 0:
        raise RuntimeError(f"git {' '.join(a)} failed: {p.stderr.strip()[-300:]}")
    return p.stdout.strip()


def select_commits(repo: Path, a) -> list[str]:
    """Return commit SHAs, newest first."""
    if a.refs:
        shas = [git(repo, "rev-parse", "--verify", f"{r}^{{commit}}") for r in a.refs]
    elif a.tags:
        tags = git(repo, "tag", "--sort=-creatordate", "--merged", a.branch).split()
        shas = list(dict.fromkeys(git(repo, "rev-list", "-n1", t) for t in tags))
    else:
        cmd = ["rev-list", "--first-parent"]
        if a.since:
            cmd += [f"--since={a.since}"]
        if a.until:
            cmd += [f"--until={a.until}"]
        shas = git(repo, *cmd, a.branch).split()
    shas = shas[::a.every]
    return shas[:a.last] if a.last else shas


def commit_meta(repo: Path, sha: str) -> dict:
    h, ts, date, subj = git(repo, "log", "-1", "--format=%H%x09%ct%x09%cI%x09%s", sha).split("\t", 3)
    # timestamp + commit depth give a stable chronological order even when commit dates tie
    return {"commit": h, "date": date, "timestamp": int(ts), "depth": int(git(repo, "rev-list", "--count", sha)),
            "subject": subj}


def write_outputs(path: Path, repo: Path, records: dict):
    rows = sorted(records.values(), key=lambda r: (r["timestamp"], r["depth"]))           # oldest -> newest
    doc = {"schema_version": 1, "suite_version": __version__, "repo": str(repo), "note": NOTE,
           "feature_order": FEATURE_ORDER, "commits": rows}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, default=sorted))
    with path.with_suffix(".csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["commit", "date", "subject", *FEATURE_ORDER, "dependencies_measured", "degraded_tools"])
        for r in rows:
            dep_ok = r.get("measured", {}).get("dependencies", True)
            vals = [("" if (not dep_ok and k in DEP_FEATURES) else v) for k, v in zip(FEATURE_ORDER, r["vector"])]
            w.writerow([r["commit"], r["date"], r["subject"], *vals, dep_ok, ";".join(r["degraded_tools"])])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="secsuite.history", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo")
    ap.add_argument("-o", "--output", default="history.json", help="also writes a .csv next to it")
    g = ap.add_argument_group("which commits (default: the 10 most recent first-parent commits)")
    g.add_argument("--branch", default="HEAD")
    g.add_argument("--last", type=int, default=10, help="at most N commits, newest first (0 = no limit)")
    g.add_argument("--every", type=int, default=1, metavar="K", help="sample every K-th commit")
    g.add_argument("--since", help='e.g. "2024-01-01"')
    g.add_argument("--until")
    g.add_argument("--tags", action="store_true", help="one commit per release tag instead of every commit")
    g.add_argument("--refs", nargs="+", metavar="REF", help="explicit commits/tags/branches")
    ap.add_argument("--resume", action="store_true", help="skip commits already present in --output")
    ap.add_argument("--workdir", help="where temporary checkouts go (default: system temp dir)")
    add_scan_options(ap)
    a = ap.parse_args(argv)
    setup_logging(a)

    repo = Path(a.repo).resolve()
    if not (repo / ".git").exists():
        ap.error(f"{repo} is not a git repository (no .git)")
    if git(repo, "rev-parse", "--is-shallow-repository") == "true":
        log.warning("shallow clone: older commits are unavailable and Gitleaks history is truncated "
                    "(run `git fetch --unshallow` for full history)")

    shas = select_commits(repo, a)
    if not shas:
        ap.error("no commits selected")
    out = Path(a.output).resolve()
    records: dict = {}
    if a.resume and out.exists():
        records = {r["commit"]: r for r in json.loads(out.read_text()).get("commits", [])}
        log.info("resuming: %d commits already done", len(records))

    # Scorecard/branch protection describe the repo today, so they are skipped for past commits.
    shared = {"skip": {"scorecard"}, "gitleaks_log_opts": "HEAD",   # no look-ahead into newer commits
               "skip_reason": {"scorecard": "current-state only (not per commit)"}}
    todo = [s for s in shas if s not in records]
    log.info("history: %d commits selected, %d to scan", len(shas), len(todo))
    try:
        for i, sha in enumerate(todo, 1):
            meta = commit_meta(repo, sha)
            log.info("=== commit %d/%d  %s  %s  %s", i, len(todo), sha[:7], meta["date"][:10], meta["subject"][:60])
            wt = tempfile.mkdtemp(prefix="secsuite-wt-", dir=a.workdir)
            try:
                git(repo, "worktree", "add", "--detach", "--quiet", wt, sha)
                res = scan(Path(wt), a, shared, sha=sha, label=sha[:7])
                records[sha] = {**meta, "vector": res["vector"], "features": res["features"],
                                "degraded_tools": res["degraded_tools"], "measured": res["measured"], "policies": res["policies"],
                                "ci_lint": res["ci_lint"]}
            except Exception as e:  # noqa: BLE001 - keep going with the other commits
                log.warning("commit %s failed: %s", sha[:7], str(e)[:300])
            finally:
                git(repo, "worktree", "remove", "--force", wt, check=False)
                shutil.rmtree(wt, ignore_errors=True)
                git(repo, "worktree", "prune", check=False)
            write_outputs(out, repo, records)             # incremental: safe to Ctrl-C at any point
    except KeyboardInterrupt:
        log.warning("aborted; partial results saved (continue with --resume)")
        write_outputs(out, repo, records)
        return 130
    log.info("done: %d commits -> %s (+ .csv)", len(records), out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
