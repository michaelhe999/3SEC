"""Tool runners + parsers. Parsers are pure functions so they can be unit-tested with fixtures."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from .common import (Finding, Inventory, ToolError, ToolMissing, http_json, norm_sev,
                     pkgkey, run, RANK)

SKIP_DIRS = {"node_modules", ".git", "dist", "build", "vendor", "__pycache__", ".venv", "venv",
             "coverage", ".next", "target"}
TEST_DIR_RE = re.compile(r"(^|/)(tests?|spec|__tests__|e2e|cypress|fixtures?|mocks?|examples?|samples?)(/|$)")

# ------------------------------------------------------------------ Semgrep (SAST)
DEFAULT_SEMGREP_CONFIGS = ["p/security-audit", "p/owasp-top-ten", "p/javascript", "p/typescript",
                           "p/secrets"]


def parse_semgrep(data: dict) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        raw = str(extra.get("severity", "INFO")).upper()
        sev = norm_sev(raw, "low")
        if raw == "ERROR" and str(meta.get("impact", "")).upper() == "HIGH" \
                and str(meta.get("confidence", "")).upper() == "HIGH":
            sev = "critical"
        out.append(Finding("semgrep", "sast", r.get("check_id", ""), sev,
                           file=r.get("path", ""), line=r.get("start", {}).get("line", 0),
                           fixable=bool(extra.get("fix"))))
    return out


def collect_semgrep(repo: Path, configs=None) -> list[Finding]:
    cmd = ["semgrep", "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check",
           *[f"--config={c}" for c in (configs or DEFAULT_SEMGREP_CONFIGS)],
           *[f"--exclude={d}" for d in sorted(SKIP_DIRS)], "."]
    p = run(cmd, cwd=repo, ok=(0, 1))
    return parse_semgrep(json.loads(p.stdout))


# ------------------------------------------------------------------ Trivy (deps / container)
def _network(cvss) -> bool:
    if not isinstance(cvss, dict):
        return False
    return any("AV:N" in str(v.get("V3Vector", "")) or "AV:N" in str(v.get("V2Vector", ""))
               for v in cvss.values() if isinstance(v, dict))


def parse_trivy(data: dict, category: str = "dependency") -> tuple[list[Finding], Inventory]:
    findings, inv = [], Inventory()
    for res in data.get("Results", []) or []:
        eco = res.get("Type", "")
        is_os = res.get("Class") == "os-pkgs"
        idmap = {}
        for p in res.get("Packages", []) or []:
            key = pkgkey(eco, p.get("Name", ""), p.get("Version", ""))
            idmap[p.get("ID", f'{p.get("Name")}@{p.get("Version")}')] = key
            rel = p.get("Relationship")
            if is_os:
                inv.relationship[key] = True
            elif rel in ("direct", "root", "workspace"):
                inv.relationship[key] = True
            elif rel == "indirect":
                inv.relationship[key] = False
        for p in res.get("Packages", []) or []:
            key = pkgkey(eco, p.get("Name", ""), p.get("Version", ""))
            deps = {idmap[d] for d in p.get("DependsOn", []) or [] if d in idmap}
            inv.graph.setdefault(key, set()).update(deps)
        for v in res.get("Vulnerabilities", []) or []:
            sev = norm_sev(v.get("Severity"))
            if not sev:                     # UNKNOWN
                continue
            findings.append(Finding(
                "trivy", "container" if is_os else category, v.get("VulnerabilityID", ""), sev,
                file=res.get("Target", ""),
                pkg=pkgkey(eco, v.get("PkgName", ""), v.get("InstalledVersion", "")),
                ids={v.get("VulnerabilityID", "")} - {""},
                fixable=bool(v.get("FixedVersion")), network=_network(v.get("CVSS"))))
    return findings, inv


def collect_trivy(repo: Path, image: str | None = None, extra_args=()):
    findings, inv = [], Inventory()
    skip = ",".join(sorted(SKIP_DIRS - {".git"}))
    p = run(["trivy", "fs", "--scanners", "vuln", "--format", "json", "--quiet", "--list-all-pkgs",
             "--skip-dirs", skip, *extra_args, str(repo)])
    data = json.loads(p.stdout)
    if not data.get("Results") and not image:
        raise ToolMissing("no lockfiles/manifests found for Trivy to scan (dependencies not measured)")
    f, i = parse_trivy(data); findings += f; inv.merge(i)
    if image:
        p = run(["trivy", "image", "--format", "json", "--quiet", "--list-all-pkgs", *extra_args, image])
        f, i = parse_trivy(json.loads(p.stdout), "container"); findings += f; inv.merge(i)
    return findings, inv


# ------------------------------------------------------------------ OSV-Scanner
def parse_osv(data: dict) -> list[Finding]:
    out = []
    for res in data.get("results", []):
        for entry in res.get("packages", []):
            pk = entry.get("package", {})
            key = pkgkey(pk.get("ecosystem", ""), pk.get("name", ""), pk.get("version", ""))
            gsev = {i: g.get("max_severity") for g in entry.get("groups", []) for i in g.get("ids", [])}
            for v in entry.get("vulnerabilities", []):
                vid = v.get("id", "")
                sev = (norm_sev(gsev.get(vid)) or
                       norm_sev((v.get("database_specific") or {}).get("severity")))
                if not sev:
                    continue
                fixed = any("fixed" in ev for a in v.get("affected", [])
                            for r in a.get("ranges", []) for ev in r.get("events", []))
                vec = " ".join(str(s.get("score", "")) for s in v.get("severity", []) or [])
                out.append(Finding("osv-scanner", "dependency", vid, sev, file=res.get("source", {}).get("path", ""),
                                   pkg=key, ids={vid, *v.get("aliases", [])} - {""},
                                   fixable=fixed, network="AV:N" in vec))
    return out


def collect_osv(repo: Path) -> list[Finding]:
    ver = run(["osv-scanner", "--version"], timeout=30).stdout
    m = re.search(r"(\d+)\.\d+\.\d+", ver)
    major = int(m.group(1)) if m else 2
    if major >= 2:
        # --no-ignore: osv-scanner honours .gitignore files of any *enclosing* git repo, so a scan
        # target that is git-ignored by an outer repo would otherwise be skipped entirely (exit 128).
        cmd = ["osv-scanner", "scan", "source", "-r", "--no-ignore", "--format", "json", str(repo)]
    else:
        cmd = ["osv-scanner", "--format", "json", "-r", str(repo)]
    p = run(cmd, ok=(0, 1, 127, 128))
    tail = " | ".join([ln.strip() for ln in p.stderr.splitlines() if ln.strip()][-2:])
    if p.returncode == 128:
        raise ToolMissing(f"no package sources (lockfile/manifest) found (exit 128): {tail}")
    if p.returncode == 127:        # general error, e.g. api.osv.dev unreachable: results would be empty
        raise ToolError(f"osv-scanner error (exit 127): {tail}")
    try:
        return parse_osv(json.loads(p.stdout))
    except json.JSONDecodeError:
        raise ToolError(f"osv-scanner produced no JSON (exit {p.returncode}): {tail}")


# ------------------------------------------------------------------ Gitleaks (secrets)
HIGH_RISK_PREFIX = ("private-key", "aws", "gcp", "gcs", "azure", "github", "gitlab", "stripe",
                    "slack", "twilio", "sendgrid", "openai", "anthropic", "npm", "pypi", "databricks")
NON_PROD_RE = re.compile(r"(^|/)(tests?|spec|__tests__|fixtures?|mocks?|examples?|samples?|docs?|testdata)(/|$)"
                         r"|\.(test|spec)\.|\.(md|example|sample)$", re.I)


def parse_gitleaks(entries: list) -> list[dict]:
    """Return secrets as dicts; the secret itself is hashed immediately and never kept."""
    out = []
    for e in entries or []:
        out.append({"rule": e.get("RuleID", ""), "file": e.get("File", ""),
                    "hash": hashlib.sha256((e.get("Secret") or e.get("Match", "")).encode()).hexdigest()})
    return out


def secret_flags(s: dict) -> tuple[bool, bool]:
    prod = not NON_PROD_RE.search(s["file"])
    high = s["rule"].lower().startswith(HIGH_RISK_PREFIX)
    return prod, high


def _gitleaks_version() -> tuple:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", run(["gitleaks", "version"], timeout=30).stdout)
    return tuple(int(x) for x in m.groups()) if m else (8, 0, 0)


def collect_gitleaks(repo: Path, log_opts: str | None = None) -> tuple[list[dict], list[dict]]:
    """log_opts: passed to `git log` for the history scan. By default Gitleaks scans ALL refs (incl.
    commits newer than a checked-out old commit); history mode passes "HEAD" to avoid that look-ahead."""
    new = _gitleaks_version() >= (8, 19, 0)
    modes = {"tree": ["dir", str(repo)] if new else ["detect", "--no-git", "--source", str(repo)],
             "history": ["git", str(repo)] if new else ["detect", "--source", str(repo)]}
    res = {}
    with tempfile.TemporaryDirectory() as td:       # raw reports contain secrets: delete after parsing
        for mode, base in modes.items():
            rp = os.path.join(td, f"{mode}.json")
            extra = [f"--log-opts={log_opts}"] if (log_opts and mode == "history") else []
            run(["gitleaks", *base, *extra, "--report-format", "json", "--report-path", rp,
                 "--exit-code", "0", "--no-banner", "--log-level", "error"])
            res[mode] = parse_gitleaks(json.load(open(rp)) if os.path.exists(rp) else [])
    return res["tree"], res["history"]


# ------------------------------------------------------------------ Checkov (IaC misconfig / exposure)
EXPOSURE_RE = re.compile(r"public|0\.0\.0\.0|exposed|internet|hostnetwork|privileged|loadbalancer|"
                         r"all traffic|ingress.*(open|any)", re.I)


def parse_checkov(data) -> list[Finding]:
    out = []
    for blk in (data if isinstance(data, list) else [data]):
        for c in (blk.get("results", {}) or {}).get("failed_checks", []) or []:
            sev = norm_sev(c.get("severity"), "medium")
            exposed = bool(EXPOSURE_RE.search(c.get("check_name", "")))
            out.append(Finding("checkov", "iac", c.get("check_id", ""), sev, file=c.get("file_path", ""),
                               line=(c.get("file_line_range") or [0])[0], fixable=bool(c.get("fixed_definition")),
                               network=exposed, exposed=exposed))
    return out


CHECKOV_FRAMEWORKS = ["dockerfile", "kubernetes", "helm", "kustomize", "terraform"]


def collect_checkov(repo: Path) -> list[Finding]:
    # Limited to infrastructure frameworks: Checkov's JSON-based frameworks (cloudformation, arm, json,
    # serverless, ...) crash on Python 3.15 (JSONArray() missing 'array_hook'), and --skip-download
    # stops it calling Prisma Cloud (slow/hangs offline).
    p = run(["checkov", "-d", str(repo), "--framework", *CHECKOV_FRAMEWORKS, "--skip-download",
             "--output", "json", "--quiet", "--soft-fail", "--skip-path", "node_modules"], ok=(0, 1))
    return parse_checkov(json.loads(p.stdout)) if p.stdout.strip() else []


# ------------------------------------------------------------------ Exploitability: CISA KEV + EPSS
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def load_kev(path: str | None = None, offline: bool = False) -> set:
    if path:
        data = json.load(open(path))
    elif offline:
        raise ToolMissing("offline and no --kev-file supplied")
    else:
        data = http_json(KEV_URL)
    return {v["cveID"] for v in data.get("vulnerabilities", [])}


def load_epss(cves: list, threshold: float, offline: bool = False) -> set:
    if offline:
        raise ToolMissing("offline")
    hot, cves = set(), sorted(c for c in cves if c.startswith("CVE-"))
    for i in range(0, len(cves), 80):
        d = http_json("https://api.first.org/data/v1/epss?cve=" + ",".join(cves[i:i + 80]))
        hot |= {r["cve"] for r in d.get("data", []) if float(r.get("epss", 0)) >= threshold}
    return hot


# ------------------------------------------------------------------ OpenSSF Scorecard (branch protection)
def git_slug(repo: Path) -> str | None:
    try:
        url = subprocess.run(["git", "-C", str(repo), "remote", "get-url", "origin"],
                             capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"github\.com[:/]([^/]+/[^/.]+)", url)
    return m.group(1) if m else None


def parse_scorecard_branch_protection(data: dict) -> int | None:
    """Number of protection gaps ('Warn:' details); None if inconclusive."""
    for c in data.get("checks", []):
        if c.get("name") == "Branch-Protection":
            if c.get("score", -1) < 0:
                return None
            if c["score"] >= 10:
                return 0
            warns = [d for d in (c.get("details") or []) if str(d).startswith("Warn")]
            return max(len(warns), 1)
    return None


def collect_scorecard(slug: str | None) -> int:
    if not slug:
        raise ToolMissing("no github.com origin remote (use --repo-slug owner/name)")
    token = os.environ.get("GITHUB_AUTH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:   # Scorecard cannot query branch protection (and can stall) without credentials
        raise ToolMissing("no GITHUB_TOKEN set; skipping Scorecard")
    env = dict(os.environ, GITHUB_AUTH_TOKEN=token)
    p = run(["scorecard", f"--repo=github.com/{slug}", "--checks=Branch-Protection", "--format=json"], env=env)
    n = parse_scorecard_branch_protection(json.loads(p.stdout))
    if n is None:
        raise ToolError("Branch-Protection check inconclusive (token lacks admin scope?)")
    return n


# ------------------------------------------------------------------ Source index (reachability + exposure)
ROUTE_RE = re.compile(r"\b(app|router|server|api)\.(get|post|put|delete|patch|use|all)\s*\(|"
                      r"@(app|router|bp|blueprint)\.(route|get|post|put|delete)|"
                      r"@(RestController|RequestMapping|GetMapping|PostMapping)|"
                      r"http\.HandleFunc|createServer\s*\(")
JS_IMPORT_RE = re.compile(r"""(?:require\(\s*|\bfrom\s+|\bimport\s+|\bimport\(\s*)['"]((?:@[\w.-]+/)?[\w.-]+)""")
PY_IMPORT_RE = re.compile(r"^\s*(?:import|from)\s+([A-Za-z_]\w*)", re.M)
GO_IMPORT_RE = re.compile(r'"([\w.-]+\.[\w.-]+/[^"\s]+)"')
EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".go", ".java", ".rb", ".php"}


def index_source(repo: Path) -> dict:
    idx = {"route_files": set(), "js": set(), "pip": set(), "go": set(), "exposed_surface": False}
    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            p = Path(root) / fn
            rel = p.relative_to(repo).as_posix()
            if fn.startswith("Dockerfile") or fn in ("docker-compose.yml", "docker-compose.yaml"):
                try:
                    txt = p.read_text(errors="ignore")
                    if re.search(r"^\s*EXPOSE\s|^\s*ports:", txt, re.M):
                        idx["exposed_surface"] = True
                except OSError:
                    pass
            if p.suffix not in EXT or TEST_DIR_RE.search(rel) or p.stat().st_size > 1_000_000:
                continue
            txt = p.read_text(errors="ignore")
            if ROUTE_RE.search(txt):
                idx["route_files"].add(rel)
                idx["exposed_surface"] = True
            if p.suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
                idx["js"].update(JS_IMPORT_RE.findall(txt))
            elif p.suffix == ".py":
                idx["pip"].update(re.sub(r"[-_.]+", "-", m.lower()) for m in PY_IMPORT_RE.findall(txt))
            elif p.suffix == ".go":
                idx["go"].update(GO_IMPORT_RE.findall(txt))
    return idx


def direct_names(repo: Path) -> dict:
    """Manifest-declared direct dependencies for npm / pip / go."""
    d = {"npm": set(), "pip": set(), "go": set()}
    for root, dirs, files in os.walk(repo):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for fn in files:
            p = Path(root) / fn
            try:
                if fn == "package.json":
                    j = json.loads(p.read_text())
                    for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                        d["npm"].update(n.lower() for n in (j.get(k) or {}))
                elif re.fullmatch(r"requirements.*\.txt", fn):
                    for ln in p.read_text().splitlines():
                        m = re.match(r"\s*([A-Za-z0-9_.-]+)", ln)
                        if m and not ln.lstrip().startswith(("#", "-")):
                            d["pip"].add(re.sub(r"[-_.]+", "-", m.group(1).lower()))
                elif fn == "go.mod":
                    for ln in p.read_text().splitlines():
                        m = re.match(r"\s*([\w.-]+\.[\w.-]+/\S+)\s+v\S+(.*)", ln)
                        if m and "// indirect" not in m.group(2):
                            d["go"].add(m.group(1).lower())
            except (OSError, ValueError):
                continue
    return d
