"""Fixture-based unit tests (no external tools needed) + optional integration test."""
import json
import shutil
import textwrap
from pathlib import Path

import pytest

from secsuite import collectors as C
from secsuite.common import Inventory, pkgkey
from secsuite.features import FEATURE_ORDER, build_features, lint_workflow, merge_findings, to_vector

TRIVY = {"Results": [{"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm",
    "Packages": [
        {"ID": "app@1.0.0", "Name": "app", "Version": "1.0.0", "Relationship": "root", "DependsOn": ["express@4.0.0"]},
        {"ID": "express@4.0.0", "Name": "express", "Version": "4.0.0", "Relationship": "direct", "DependsOn": ["minimist@1.2.0"]},
        {"ID": "minimist@1.2.0", "Name": "minimist", "Version": "1.2.0", "Relationship": "indirect"},
        {"ID": "lodash@4.17.0", "Name": "lodash", "Version": "4.17.0", "Relationship": "direct"}],
    "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2021-44906", "PkgName": "minimist", "InstalledVersion": "1.2.0",
         "FixedVersion": "1.2.6", "Severity": "CRITICAL",
         "CVSS": {"nvd": {"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}},
        {"VulnerabilityID": "CVE-2021-23337", "PkgName": "lodash", "InstalledVersion": "4.17.0",
         "FixedVersion": "4.17.21", "Severity": "HIGH"}]}]}

OSV = {"results": [{"source": {"path": "/r/package-lock.json"}, "packages": [
    {"package": {"name": "lodash", "version": "4.17.0", "ecosystem": "npm"},
     "groups": [{"ids": ["GHSA-35jh-r3h4-6jhm"], "max_severity": "7.2"}],
     "vulnerabilities": [{"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"],
        "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}]},
    {"package": {"name": "crypto-js", "version": "3.1.9", "ecosystem": "npm"},
     "groups": [{"ids": ["GHSA-xwcq-pm8m-c4vf"], "max_severity": "9.1"}],
     "vulnerabilities": [{"id": "GHSA-xwcq-pm8m-c4vf", "aliases": [], "affected": [{"ranges": [{"events": [{"introduced": "0"}]}]}]}]}]}]}

SEMGREP = {"results": [
    {"check_id": "js.sqli", "path": "routes/login.ts", "start": {"line": 5},
     "extra": {"severity": "ERROR", "metadata": {"impact": "HIGH", "confidence": "HIGH"}}},
    {"check_id": "js.misc", "path": "lib/util.ts", "start": {"line": 9},
     "extra": {"severity": "WARNING", "metadata": {}, "fix": "x"}}]}

GITLEAKS_TREE = [{"RuleID": "aws-access-token", "File": "config/prod.yml", "Secret": "AKIA1"},
                 {"RuleID": "generic-api-key", "File": "test/fixtures/a.js", "Secret": "k2"}]
GITLEAKS_HIST = GITLEAKS_TREE + [{"RuleID": "github-pat", "File": "old.env", "Secret": "ghp_old"}]

CHECKOV = {"results": {"failed_checks": [
    {"check_id": "CKV_K8S_1", "check_name": "Service is exposed to the public internet", "file_path": "/k.yml",
     "file_line_range": [1, 2], "severity": "HIGH"},
    {"check_id": "CKV_DOCKER_2", "check_name": "HEALTHCHECK missing", "file_path": "/Dockerfile", "severity": None}]}}


def make_repo(tmp: Path) -> Path:
    (tmp / "routes").mkdir(); (tmp / "lib").mkdir()
    (tmp / "package.json").write_text(json.dumps({"dependencies": {"express": "4", "lodash": "4"}}))
    (tmp / "package-lock.json").write_text("{}")
    (tmp / "routes/login.ts").write_text("import express from 'express';\nrouter.get('/x', h)\n")
    (tmp / "lib/util.ts").write_text("const _ = require('lodash')\n")
    (tmp / "Dockerfile").write_text("FROM node\nEXPOSE 3000\nUSER node\n")
    (tmp / "SECURITY.md").write_text("x")
    wf = tmp / ".github/workflows"; wf.mkdir(parents=True)
    (wf / "ci.yml").write_text(textwrap.dedent("""
        on: [push]
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
              - run: echo "${{ github.event.pull_request.title }}"
    """))
    return tmp


def test_parsers():
    f, inv = C.parse_trivy(TRIVY)
    assert {x.severity for x in f} == {"critical", "high"}
    assert next(x for x in f if "44906" in x.rule).network
    assert inv.relationship[pkgkey("npm", "minimist", "1.2.0")] is False
    o = C.parse_osv(OSV)
    assert [x.fixable for x in o] == [True, False]
    assert o[0].severity == "high" and o[1].severity == "critical"
    s = C.parse_semgrep(SEMGREP)
    assert [x.severity for x in s] == ["critical", "medium"] and s[1].fixable
    k = C.parse_checkov(CHECKOV)
    assert k[0].exposed and not k[1].exposed and k[1].severity == "medium"


def test_merge_dedupes_trivy_osv_via_alias():
    f, _ = C.parse_trivy(TRIVY)
    merged = merge_findings(f + C.parse_osv(OSV))
    assert len([x for x in merged if x.pkg[1] == "lodash"]) == 1
    assert len(merged) == 3          # minimist, lodash, crypto-js


def test_workflow_lint():
    assert set(lint_workflow({"on": {"pull_request_target": {}}, "jobs": {"a": {"steps": [
        {"uses": "actions/checkout@v4", "with": {"ref": "${{ github.event.pull_request.head.sha }}"}}]}}})) >= \
        {"W1-missing-permissions", "W2-unpinned-actions", "W3-pr-target-checkout"}
    clean = {"permissions": {}, "on": ["push"], "jobs": {"a": {"steps": [{"uses": "a/b@" + "0" * 40}]}}}
    assert lint_workflow(clean) == []


def test_end_to_end_vector(tmp_path):
    repo = make_repo(tmp_path)
    f, inv = C.parse_trivy(TRIVY)
    findings = f + C.parse_osv(OSV) + C.parse_semgrep(SEMGREP) + C.parse_checkov(CHECKOV)
    status = {k: {"status": "ok"} for k in ("semgrep", "trivy", "osv-scanner", "checkov", "gitleaks", "kev")}
    feats, meta = build_features(
        repo, findings, inv, C.direct_names(repo), C.index_source(repo),
        C.parse_gitleaks(GITLEAKS_TREE), C.parse_gitleaks(GITLEAKS_HIST),
        kev={"CVE-2021-44906"}, epss_hot=set(), branch_gaps=2, ci_runs_failed=1, status=status)
    vec = to_vector(feats)
    assert len(vec) == len(FEATURE_ORDER) == 21
    # severities: critical = minimist, crypto-js, sqli ; high = lodash, checkov-exposed ; medium = semgrep warn, checkov
    assert (feats["critical_count"], feats["high_count"], feats["medium_count"]) == (3, 2, 2)
    assert feats["exploitable_count"] == 1
    assert feats["fixable_count"] == 3     # minimist, lodash, semgrep autofix (crypto-js unfixable)
    assert feats["exposed_count"] >= 3     # sqli in route file, minimist AV:N + surface, checkov public
    assert feats["vulnerable_dependencies"] == 3
    assert feats["direct_dependencies"] == 1 and feats["transitive_dependencies"] == 2  # lodash direct; minimist indirect; crypto-js unknown->transitive
    assert feats["unpatched_dependencies"] == 1
    assert 0 < feats["dependency_impact"] <= 1
    assert feats["secret_count"] == 2 and feats["production_secret_count"] == 1
    assert feats["high_risk_secret_count"] == 1 and feats["remediated_secret_count"] == 1
    assert feats["branch_protection_failures"] == 2
    assert feats["ci_security_failures"] == 3 + 1   # W1 perms, W2 unpinned, W4 injection + 1 failed run
    assert feats["mandatory_fail_count"] >= 3        # P01 critical, P02 secrets, P03 KEV
    assert feats["policy_pass_count"] + feats["policy_fail_count"] == len(meta["policies"])


def test_skipped_tool_policies_not_counted(tmp_path):
    repo = make_repo(tmp_path)
    feats, meta = build_features(repo, [], Inventory(), {}, C.index_source(repo), [], [], set(), set(), 0, 0,
                                 {"gitleaks": {"status": "skipped"}})
    assert "P02" in meta["policies_skipped"] and "P02" not in meta["policies"]


@pytest.mark.skipif(not all(shutil.which(t) for t in ("gitleaks", "trivy", "osv-scanner", "semgrep")),
                    reason="integration: install tools with install_tools.sh")
def test_cli_integration(tmp_path):
    from secsuite.cli import main
    (tmp_path / "r").mkdir()
    repo = make_repo(tmp_path / "r")
    out = tmp_path / "o.json"
    assert main([str(repo), "-o", str(out), "--offline"]) == 0
    assert len(json.loads(out.read_text())["vector"]) == 21


# ---------------------------------------------------------------- runner robustness
def test_run_kills_hung_tool():
    import time
    from secsuite.common import ToolError, run
    t = time.time()
    with pytest.raises(ToolError, match="timed out"):
        run(["sleep", "30"], timeout=1)
    assert time.time() - t < 5


def test_run_logs_heartbeat(caplog):
    import logging
    from secsuite.common import run
    with caplog.at_level(logging.INFO, logger="secsuite"):
        run(["sleep", "2.5"], timeout=10, heartbeat=1)
    assert "still running" in caplog.text


def test_scorecard_skipped_without_token(monkeypatch):
    from secsuite.common import ToolMissing
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_AUTH_TOKEN", raising=False)
    with pytest.raises(ToolMissing, match="GITHUB_TOKEN"):
        C.collect_scorecard("juice-shop/juice-shop")


def test_cli_progress_and_graceful_degradation(tmp_path, caplog, monkeypatch):
    """Missing tools must not hang or crash; progress lines are printed."""
    from secsuite.cli import main
    monkeypatch.setenv("PATH", "/nonexistent")
    (tmp_path / "r").mkdir()
    repo = make_repo(tmp_path / "r")
    import logging
    caplog.set_level(logging.INFO, logger="secsuite")
    assert main([str(repo), "-o", str(tmp_path / "o.json"), "--offline"]) == 0
    err = caplog.text
    assert "[1/9] semgrep: starting" in err and "SKIPPED" in err and "scan finished" in err
    assert len(json.loads((tmp_path / "o.json").read_text())["vector"]) == 21


# ---------------------------------------------------------------- tool-specific regressions
def _fake_run(monkeypatch, version, rc, stdout="", stderr=""):
    import subprocess
    calls = []

    def fake(cmd, **kw):
        calls.append(cmd)
        if "--version" in cmd:
            return subprocess.CompletedProcess(cmd, 0, f"osv-scanner version: {version}\n", "")
        return subprocess.CompletedProcess(cmd, rc, stdout, stderr)
    monkeypatch.setattr(C, "run", fake)
    return calls


def test_osv_v2_uses_no_ignore(monkeypatch, tmp_path):
    calls = _fake_run(monkeypatch, "2.7.1", 1, json.dumps(OSV))
    assert len(C.collect_osv(tmp_path)) == 2
    assert "--no-ignore" in calls[-1] and "source" in calls[-1]


def test_osv_exit_128_and_127_are_failures_not_empty_results(monkeypatch, tmp_path):
    from secsuite.common import ToolError
    _fake_run(monkeypatch, "2.7.1", 128, "", "No package sources found")
    with pytest.raises(ToolError, match="no package sources"):
        C.collect_osv(tmp_path)
    _fake_run(monkeypatch, "2.7.1", 127, '{"results": []}', "lookup api.osv.dev: no such host")
    with pytest.raises(ToolError, match="api.osv.dev"):   # must not silently report 0 vulns
        C.collect_osv(tmp_path)


def test_checkov_limited_frameworks(monkeypatch, tmp_path):
    import subprocess
    seen = {}

    def fake(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, json.dumps(CHECKOV), "")
    monkeypatch.setattr(C, "run", fake)
    assert len(C.collect_checkov(tmp_path)) == 2
    cmd = seen["cmd"]
    i = cmd.index("--framework")
    fw = cmd[i + 1:cmd.index("--skip-download")]
    assert fw == C.CHECKOV_FRAMEWORKS and not {"json", "cloudformation", "arm", "serverless"} & set(fw)


def test_error_message_keeps_last_lines():
    from secsuite.common import ToolError, run
    with pytest.raises(ToolError, match="TypeError: boom"):
        run(["python3", "-c", "import sys; print('x\\n'*50, file=sys.stderr); raise TypeError('boom')"])


# ---------------------------------------------------------------- history mode
def _git(repo, *a):
    import subprocess
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *a],
                          capture_output=True, text=True, check=True).stdout.strip()


def test_history_mode(tmp_path, monkeypatch):
    from secsuite.history import main as hmain
    repo = tmp_path / "r"; repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("a"); _git(repo, "add", "."); _git(repo, "commit", "-qm", "c1")
    (repo / "SECURITY.md").write_text("policy"); _git(repo, "add", "."); _git(repo, "commit", "-qm", "c2 add SECURITY.md")
    (repo / "x.txt").write_text("x"); _git(repo, "add", "."); _git(repo, "commit", "-qm", "c3")
    out = tmp_path / "out" / "h.json"
    base = ["--offline", "--skip", "checkov", "-q"]
    assert hmain([str(repo), "-o", str(out), "--last", "3", *base]) == 0
    doc = json.loads(out.read_text())
    rows = doc["commits"]
    assert [r["subject"][:2] for r in rows] == ["c1", "c2", "c3"]          # oldest -> newest
    assert len(rows[0]["vector"]) == 21 and "note" in doc
    assert rows[0]["measured"]["dependencies"] is False          # no scanners/lockfiles -> flagged
    header, first = out.with_suffix(".csv").read_text().splitlines()[:2]
    col = header.split(",").index("vulnerable_dependencies")
    assert first.split(",")[col] == ""                           # unmeasured -> blank, not 0
    # SECURITY.md appears in commit 2 -> policy P07 flips from fail to pass across history
    assert rows[0]["policies"]["P07"] is False and rows[1]["policies"]["P07"] is True
    assert out.with_suffix(".csv").read_text().count("\n") == 4           # header + 3 rows
    assert _git(repo, "worktree", "list").count("\n") == 0                # worktrees cleaned up
    # resume: nothing left to scan, file unchanged
    before = out.read_text()
    assert hmain([str(repo), "-o", str(out), "--last", "3", "--resume", *base]) == 0
    assert out.read_text() == before
    # --every / --refs
    out2 = tmp_path / "h2.json"
    assert hmain([str(repo), "-o", str(out2), "--refs", "HEAD~2", "HEAD", *base]) == 0
    assert len(json.loads(out2.read_text())["commits"]) == 2


def test_no_lockfile_is_not_measured_rather_than_clean(monkeypatch, tmp_path):
    import subprocess
    from secsuite.common import ToolMissing
    monkeypatch.setattr(C, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, json.dumps({"Results": None}), ""))
    with pytest.raises(ToolMissing, match="no lockfiles"):
        C.collect_trivy(tmp_path)
    _fake_run(monkeypatch, "2.7.1", 128, "", "No package sources found")
    with pytest.raises(ToolMissing, match="no package sources"):
        C.collect_osv(tmp_path)


def test_gitleaks_history_has_no_lookahead(monkeypatch, tmp_path):
    import subprocess
    seen = []

    def fake(cmd, **kw):
        seen.append(cmd)
        if cmd[1] == "version":
            return subprocess.CompletedProcess(cmd, 0, "8.30.1", "")
        rp = cmd[cmd.index("--report-path") + 1]
        open(rp, "w").write("[]")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(C, "run", fake)
    C.collect_gitleaks(tmp_path, "HEAD")
    hist = next(c for c in seen if len(c) > 1 and c[1] == "git")
    tree = next(c for c in seen if len(c) > 1 and c[1] == "dir")
    assert "--log-opts=HEAD" in hist and not any(a.startswith("--log-opts") for a in tree)
