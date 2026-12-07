"""CLI: python -m secsuite <repo> -o result.json"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from . import __version__, collectors as C
from .common import DEFAULT_TIMEOUTS, TIMEOUTS, Inventory, ToolMissing, have, http_json, run
from .features import FEATURE_ORDER, build_features, to_vector

log = logging.getLogger("secsuite")
VERSION_CMD = {"semgrep": ["semgrep", "--version"], "trivy": ["trivy", "--version"],
               "gitleaks": ["gitleaks", "version"], "osv-scanner": ["osv-scanner", "--version"],
               "checkov": ["checkov", "--version"], "scorecard": ["scorecard", "version"]}
SECURITY_WF_RE = re.compile(r"security|codeql|semgrep|trivy|scan|gitleaks|osv|checkov|scorecard", re.I)
STEPS = ["semgrep", "trivy", "osv-scanner", "checkov", "gitleaks", "kev", "epss", "scorecard", "github-actions"]


def failed_security_runs(slug, sha=None):
    """Latest run per workflow whose name looks like a security pipeline and which failed."""
    if not slug:
        raise ToolMissing("no github.com origin remote")
    token = os.environ.get("GITHUB_AUTH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    d = http_json(f"https://api.github.com/repos/{slug}/actions/runs?per_page=100&status=completed" + (f"&head_sha={sha}" if sha else ""),
                  token=token)
    latest = {}
    for r in d.get("workflow_runs", []):
        latest.setdefault(r["workflow_id"], r)      # API returns newest first
    return sum(r["conclusion"] == "failure" and bool(SECURITY_WF_RE.search(r["name"])) for r in latest.values())


def _summ(r) -> str:
    if isinstance(r, tuple) and len(r) == 2 and all(isinstance(x, list) for x in r):
        if r and isinstance(r[1], list) and r[0] and isinstance(r[0][0], dict):
            return f"{len(r[0])} tree / {len(r[1])} history secrets"
        return f"{len(r[0])} items"
    if isinstance(r, tuple) and r and isinstance(r[0], list):
        return f"{len(r[0])} findings"
    if isinstance(r, (list, set)):
        return f"{len(r)} findings" if isinstance(r, list) else f"{len(r)} entries"
    return str(r)


def add_scan_options(ap):
    ap.add_argument("--image", help="also scan this container image with Trivy")
    ap.add_argument("--semgrep-config", action="append", help="repeatable; default: security-audit/owasp-top-ten/js/ts/secrets")
    ap.add_argument("--repo-slug", help="owner/name for Scorecard & Actions API (default: git origin)")
    ap.add_argument("--kev-file", help="local CISA KEV JSON (for offline use)")
    ap.add_argument("--epss-threshold", type=float, default=0.5)
    ap.add_argument("--offline", action="store_true", help="skip KEV download, EPSS, Scorecard, Actions API")
    ap.add_argument("--skip", action="append", default=[], choices=STEPS, metavar="STEP",
                    help=f"skip a step (repeatable): {', '.join(STEPS)}")
    ap.add_argument("--timeout", action="append", default=[], metavar="TOOL=SECS",
                    help=f"override a tool's time limit; defaults: {DEFAULT_TIMEOUTS}")
    ap.add_argument("-q", "--quiet", action="store_true", help="no progress logging")


def setup_logging(args):
    logging.basicConfig(level=logging.WARNING if args.quiet else logging.INFO, stream=sys.stderr,
                        format="%(asctime)s  %(message)s", datefmt="%H:%M:%S")
    for t in args.timeout:
        k, _, v = t.partition("=")
        TIMEOUTS[k] = int(v)


def scan(repo: Path, args, shared: dict | None = None, sha: str | None = None, label: str = "") -> dict:
    """Run every collector on `repo` (a working tree) and return the result dict.

    shared: cache across scans (KEV list is loaded once). shared["skip"] = extra steps to skip.
    sha:    commit being scanned (used to look up the CI runs of that exact commit).
    """
    shared = shared if shared is not None else {}
    skip = set(args.skip) | set(shared.get("skip", ()))
    slug = args.repo_slug or C.git_slug(repo)
    status: dict = {}
    t_all, last_int, n = time.time(), [0.0], [0]
    pre = f"[{label} " if label else "["

    def step(name, fn, default):
        n[0] += 1
        tag = f"{pre}{n[0]}/{len(STEPS)}] {name}"
        if name in skip:
            status[name] = {"status": "skipped", "detail": shared.get("skip_reason", {}).get(name, "--skip")}
            log.info("%s: skipped (%s)", tag, status[name]["detail"])
            return default
        log.info("%s: starting...", tag)
        t = time.time()
        try:
            r = fn()
            ver = ""
            if name in VERSION_CMD and have(VERSION_CMD[name][0]):
                try:
                    ver = (run(VERSION_CMD[name], ok=(0, 1), timeout=30).stdout.strip().splitlines() or [""])[0]
                except Exception:  # noqa: BLE001
                    pass
            status[name] = {"status": "ok", "version": ver, "seconds": round(time.time() - t, 1)}
            log.info("%s: OK in %.1fs -> %s", tag, time.time() - t, _summ(r))
            return r
        except ToolMissing as e:
            status[name] = {"status": "skipped", "detail": str(e)}
            log.warning("%s: SKIPPED (%s)", tag, e)
        except KeyboardInterrupt:
            if time.time() - last_int[0] < 3:
                raise
            last_int[0] = time.time()
            status[name] = {"status": "skipped", "detail": "interrupted by user"}
            log.warning("%s: interrupted - skipping this step (press Ctrl-C again within 3s to abort the run)", tag)
        except Exception as e:  # noqa: BLE001 - one broken tool must not kill the suite
            status[name] = {"status": "failed", "detail": str(e)[:600]}
            log.warning("%s: FAILED after %.1fs (%s)", tag, time.time() - t, str(e)[:400])
        return default

    def online(fn):
        def inner():
            if args.offline:
                raise ToolMissing("offline")
            return fn()
        return inner

    log.info("secsuite %s | repo=%s | slug=%s", __version__, repo, slug or "-")
    idx = C.index_source(repo)
    manifests = C.direct_names(repo)
    log.info("indexed: %d route files, exposed_surface=%s", len(idx["route_files"]), idx["exposed_surface"])

    findings, inv = [], Inventory()
    findings += step("semgrep", lambda: C.collect_semgrep(repo, args.semgrep_config), [])
    tr = step("trivy", lambda: C.collect_trivy(repo, args.image), ([], Inventory()))
    findings += tr[0]; inv.merge(tr[1])
    findings += step("osv-scanner", lambda: C.collect_osv(repo), [])
    findings += step("checkov", lambda: C.collect_checkov(repo), [])
    s_tree, s_hist = step("gitleaks", lambda: C.collect_gitleaks(repo, shared.get("gitleaks_log_opts")), ([], []))
    if "kev" in shared:                                   # loaded once per history run
        kev, status["kev"] = shared["kev"], shared["kev_status"]
        n[0] += 1
    else:
        kev = step("kev", lambda: C.load_kev(args.kev_file, args.offline), set())
        shared["kev"], shared["kev_status"] = kev, status["kev"]
    cves = sorted({i for f in findings for i in f.ids if i.startswith("CVE-")})
    if cves:
        epss = step("epss", online(lambda: C.load_epss(cves, args.epss_threshold)), set())
    else:
        epss = set()
        n[0] += 1
        status["epss"] = {"status": "skipped", "detail": "no CVEs found"}
        log.info("%s%d/%d] epss: skipped (no CVEs found)", pre, n[0], len(STEPS))
    gaps = step("scorecard", online(lambda: C.collect_scorecard(slug)), 0)
    ci_fail = step("github-actions", online(lambda: failed_security_runs(slug, sha)), 0)

    feats, meta = build_features(repo, findings, inv, manifests, idx, s_tree, s_hist, kev, epss, gaps, ci_fail, status)
    try:
        commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
                                text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        commit = ""
    degraded = [k for k, v in status.items() if v["status"] != "ok"]
    # Dependency features are only meaningful if at least one dependency scanner had a lockfile to read.
    measured = {"dependencies": any(status.get(k, {}).get("status") == "ok" for k in ("trivy", "osv-scanner"))}
    if not measured["dependencies"]:
        log.warning("%sdependency features NOT MEASURED (no lockfile/scanner result); they are 0 by default", pre.replace("[", "") if label else "")
    log.info("%sscan finished in %.0fs", pre.replace("[", "") if label else "", time.time() - t_all)
    return {"schema_version": 1, "suite_version": __version__, "repo": str(repo), "commit": commit,
            "feature_order": FEATURE_ORDER, "vector": to_vector(feats), "features": feats,
            "tool_status": status, "degraded_tools": degraded, "measured": measured, **meta}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="secsuite", description="Security test suite -> fixed-size feature vector")
    ap.add_argument("repo")
    ap.add_argument("-o", "--output", default="secsuite_result.json")
    ap.add_argument("--strict", action="store_true", help="exit 2 if any tool was skipped/failed")
    add_scan_options(ap)
    args = ap.parse_args(argv)
    setup_logging(args)
    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        ap.error(f"{repo} is not a directory")
    out = scan(repo, args)
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(out, indent=2, default=sorted))
    print(json.dumps(out["features"], indent=2))
    log.info("written -> %s", args.output)
    if out["degraded_tools"]:
        log.warning("degraded tools (their features default to 0): %s", ", ".join(out["degraded_tools"]))
    return 2 if (out["degraded_tools"] and args.strict) else 0
