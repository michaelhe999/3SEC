"""Aggregation: normalized findings -> fixed-size feature vector."""
from __future__ import annotations

import glob
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .common import RANK, SEVERITIES, Finding, Inventory
from .collectors import secret_flags

FEATURE_ORDER = [
    # A. vulnerability
    "critical_count", "high_count", "medium_count", "low_count",
    "exploitable_count", "exposed_count", "fixable_count",
    # B. dependency (the schema lists vulnerable_dependencies and direct_dependencies twice; de-duplicated)
    "vulnerable_dependencies", "direct_dependencies", "transitive_dependencies",
    "unpatched_dependencies", "dependency_impact",
    # C. secrets
    "secret_count", "production_secret_count", "high_risk_secret_count", "remediated_secret_count",
    # D. compliance
    "policy_pass_count", "policy_fail_count", "mandatory_fail_count",
    "branch_protection_failures", "ci_security_failures",
]


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """De-duplicate dependency findings across Trivy/OSV by (package, any shared CVE/GHSA id)."""
    out, idx = [], {}
    for f in findings:
        if f.pkg is None:
            out.append(f)
            continue
        hit = next((idx[(f.pkg, i)] for i in f.ids if (f.pkg, i) in idx), None)
        if hit is None:
            out.append(f)
            hit = f
        else:
            if RANK[f.severity] > RANK[hit.severity]:
                hit.severity = f.severity
            hit.fixable |= f.fixable
            hit.network |= f.network
            hit.ids |= f.ids
        for i in hit.ids:
            idx[(f.pkg, i)] = hit
    return out


def is_direct(key, inv: Inventory, manifests: dict) -> bool:
    rel = inv.relationship.get(key)
    if rel is not None:
        return rel
    eco, name, _ = key
    return name in manifests.get(eco, set())


def _imported(key, idx) -> bool | None:
    eco, name, _ = key
    if eco == "npm":
        return name in {x.lower() for x in idx["js"]}
    if eco == "pip":
        return name in idx["pip"]
    if eco == "go":
        return any(i == name or i.startswith(name + "/") for i in idx["go"])
    return None     # unsupported ecosystem -> treated as reachable (conservative)


def dependency_impact(pkg_sev: dict, inv: Inventory, manifests: dict, idx: dict) -> float:
    """Severity-weighted share of vulnerable packages reachable from first-party code.

    Seeds = direct packages imported by source; reachability then follows Trivy's DependsOn graph.
    Packages we cannot analyse (unsupported ecosystem, not in graph) count as reachable.
    """
    if not pkg_sev:
        return 0.0
    seeds = [k for k in inv.graph if is_direct(k, inv, manifests) and _imported(k, idx)]
    reach, stack = set(seeds), list(seeds)
    while stack:
        for nxt in inv.graph.get(stack.pop(), ()):
            if nxt not in reach:
                reach.add(nxt)
                stack.append(nxt)
    w = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    tot = hit = 0
    for k, sev in pkg_sev.items():
        tot += w[sev]
        imp = _imported(k, idx)
        if imp is None:                 # unsupported ecosystem: assume reachable
            ok = True
        elif k in inv.graph:            # graph known: reachable only via imported direct deps
            ok = k in reach
        else:                           # no graph: direct -> imported?, transitive -> assume reachable
            ok = imp if is_direct(k, inv, manifests) else True
        hit += w[sev] if ok else 0
    return round(hit / tot, 4)


# ---------------------------------------------------------------- CI / workflow lint
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
INJECT_RE = re.compile(r"\$\{\{\s*github\.(head_ref|event\.(issue|pull_request|comment|review|review_comment|"
                       r"head_commit|commits)[\w.\[\]*]*\.(title|body|message|name|email|label|ref))")


def lint_workflow(wf: dict) -> list[str]:
    """Return list of failed check ids for one parsed GitHub Actions workflow."""
    fails = []
    jobs = wf.get("jobs") or {}
    if "permissions" not in wf and not all("permissions" in j for j in jobs.values() if isinstance(j, dict)):
        fails.append("W1-missing-permissions")
    steps = [s for j in jobs.values() if isinstance(j, dict) for s in (j.get("steps") or [])]
    uses = [s["uses"] for s in steps if isinstance(s, dict) and "uses" in s]
    uses += [j["uses"] for j in jobs.values() if isinstance(j, dict) and "uses" in j]
    if any(not u.startswith(("./", "docker://")) and not SHA_RE.match(u.split("@")[-1]) for u in uses):
        fails.append("W2-unpinned-actions")
    on = wf.get("on", wf.get(True))
    triggers = on if isinstance(on, (list, dict)) else [on]
    if "pull_request_target" in triggers and any(
            str(s.get("uses", "")).startswith("actions/checkout") and "head" in str((s.get("with") or {}).get("ref", ""))
            for s in steps if isinstance(s, dict)):
        fails.append("W3-pr-target-checkout")
    if any(INJECT_RE.search(str(s.get("run", ""))) for s in steps if isinstance(s, dict)):
        fails.append("W4-script-injection")
    return fails


def ci_lint(repo: Path) -> list[tuple]:
    import yaml
    out = []
    for p in sorted(glob.glob(str(repo / ".github/workflows/*.y*ml"))):
        try:
            wf = yaml.safe_load(open(p)) or {}
        except Exception:
            out.append((os.path.basename(p), "W0-unparseable"))
            continue
        out += [(os.path.basename(p), c) for c in lint_workflow(wf)]
    return out


# ---------------------------------------------------------------- policies
@dataclass
class Policy:
    id: str
    desc: str
    mandatory: bool
    needs: tuple            # any-of tool names that must have run; () = filesystem-only
    check: callable


def _exists(repo, *globs):
    return any(glob.glob(str(repo / g), recursive=True) for g in globs)


def _ci_text(repo):
    files = glob.glob(str(repo / ".github/workflows/*.y*ml")) + [str(repo / n) for n in (
        ".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", ".circleci/config.yml")]
    return "\n".join(open(f, errors="ignore").read() for f in files if os.path.isfile(f)).lower()


def _lockfiles_ok(repo):
    pairs = [("package.json", ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json")),
             ("go.mod", ("go.sum",)), ("Cargo.toml", ("Cargo.lock",))]
    return all(any((repo / l).exists() for l in locks) for m, locks in pairs if (repo / m).exists())


def _dockerfile_nonroot(repo):
    dfs = [p for p in glob.glob(str(repo / "**/Dockerfile*"), recursive=True) if "node_modules" not in p]
    return all(re.search(r"^\s*USER\s+(?!root\b|0\b)\S+", open(p, errors="ignore").read(), re.M | re.I) for p in dfs)


def build_policies(repo: Path, c) -> list[Policy]:
    scanners = ("semgrep", "trivy", "osv-scanner")
    return [
        Policy("P01", "No critical findings", True, scanners, lambda: c["sev"]["critical"] == 0),
        Policy("P02", "No secrets in working tree", True, ("gitleaks",), lambda: c["secrets"] == 0),
        Policy("P03", "No known-exploited (KEV/EPSS) findings", True, ("kev",), lambda: c["exploitable"] == 0),
        Policy("P04", "Lockfile committed for every manifest", True, (), lambda: _lockfiles_ok(repo)),
        Policy("P05", "No high/critical finding with an available fix", False, scanners, lambda: c["fixable_hc"] == 0),
        Policy("P06", "No high/critical IaC misconfiguration", False, ("checkov",), lambda: c["iac_hc"] == 0),
        Policy("P07", "SECURITY.md present", False, (), lambda: _exists(repo, "SECURITY.md", ".github/SECURITY.md")),
        Policy("P08", "CODEOWNERS present", False, (), lambda: _exists(repo, "CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS")),
        Policy("P09", "Dependency update automation configured", False, (),
               lambda: _exists(repo, ".github/dependabot.y*ml", "renovate.json", ".renovaterc*", ".github/renovate.json*")),
        Policy("P10", "CI pipeline present", False, (), lambda: bool(_ci_text(repo))),
        Policy("P11", "Security scanning step in CI", False, (),
               lambda: bool(re.search(r"semgrep|codeql|trivy|snyk|sonar|gitleaks|osv-scanner|checkov", _ci_text(repo)))),
        Policy("P12", "Dockerfiles run as non-root", False, (),
               lambda: _dockerfile_nonroot(repo) if glob.glob(str(repo / "**/Dockerfile*"), recursive=True) else True),
    ]


# ---------------------------------------------------------------- vector
def build_features(repo: Path, findings: list[Finding], inv: Inventory, manifests: dict, idx: dict,
                   secrets_tree: list, secrets_hist: list, kev: set, epss_hot: set,
                   branch_gaps: int, ci_runs_failed: int, status: dict) -> tuple[dict, dict]:
    ok = {k for k, v in status.items() if v["status"] == "ok"}
    fs = merge_findings(findings)
    for f in fs:
        f.exploitable = bool(f.ids & (kev | epss_hot))
        if f.category == "sast":
            f.exposed = f.file in idx["route_files"]
        elif f.category in ("dependency", "container"):
            f.exposed = f.network and idx["exposed_surface"]
    sev = {s: sum(f.severity == s for f in fs) for s in SEVERITIES}

    pkgs = defaultdict(list)
    for f in fs:
        if f.pkg:
            pkgs[f.pkg].append(f)
    pkg_sev = {k: max((f.severity for f in v), key=RANK.get) for k, v in pkgs.items()}
    direct = {k for k in pkgs if is_direct(k, inv, manifests)}
    unpatched = {k for k, v in pkgs.items() if any(not f.fixable for f in v)}

    uniq = {(s["hash"], s["file"]) for s in secrets_tree}
    flags = [secret_flags(s) for s in {(s["hash"], s["file"]): s for s in secrets_tree}.values()]
    remediated = {s["hash"] for s in secrets_hist} - {s["hash"] for s in secrets_tree}

    ctx = {"sev": sev, "secrets": len(uniq), "exploitable": sum(f.exploitable for f in fs),
           "fixable_hc": sum(f.fixable and f.severity in ("critical", "high") for f in fs),
           "iac_hc": sum(f.category == "iac" and f.severity in ("critical", "high") for f in fs)}
    results, skipped = {}, []
    for p in build_policies(repo, ctx):
        if p.needs and not (set(p.needs) & ok):
            skipped.append(p.id)
            continue
        results[p.id] = bool(p.check())
    lint = ci_lint(repo)

    feats = {
        "critical_count": sev["critical"], "high_count": sev["high"],
        "medium_count": sev["medium"], "low_count": sev["low"],
        "exploitable_count": ctx["exploitable"], "exposed_count": sum(f.exposed for f in fs),
        "fixable_count": sum(f.fixable for f in fs),
        "vulnerable_dependencies": len(pkgs), "direct_dependencies": len(direct),
        "transitive_dependencies": len(pkgs) - len(direct), "unpatched_dependencies": len(unpatched),
        "dependency_impact": dependency_impact(pkg_sev, inv, manifests, idx),
        "secret_count": len(uniq), "production_secret_count": sum(p for p, _ in flags),
        "high_risk_secret_count": sum(h for _, h in flags), "remediated_secret_count": len(remediated),
        "policy_pass_count": sum(results.values()),
        "policy_fail_count": sum(not v for v in results.values()),
        "mandatory_fail_count": sum(not results[p.id] for p in build_policies(repo, ctx)
                                    if p.mandatory and p.id in results),
        "branch_protection_failures": branch_gaps,
        "ci_security_failures": len(lint) + ci_runs_failed,
    }
    meta = {"policies": results, "policies_skipped": skipped, "ci_lint": lint,
            "unknown_severity_dropped": True}
    return feats, meta


def to_vector(feats: dict) -> list:
    return [feats[k] for k in FEATURE_ORDER]
