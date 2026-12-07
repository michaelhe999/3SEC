"""Shared models and helpers."""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import signal
import subprocess
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Optional

SEVERITIES = ("critical", "high", "medium", "low")
RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class ToolError(RuntimeError):
    pass


class ToolMissing(ToolError):
    pass


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


log = logging.getLogger("secsuite")

# Hard wall-clock limits (seconds). A tool that exceeds its limit is killed and marked "failed".
DEFAULT_TIMEOUTS = {"semgrep": 1800, "trivy": 1800, "osv-scanner": 900, "gitleaks": 600,
                    "checkov": 900, "scorecard": 60, "git": 30}
TIMEOUTS = dict(DEFAULT_TIMEOUTS)


def run(cmd, cwd=None, ok=(0,), timeout=None, env=None, heartbeat=30):
    """Run a tool with a hard timeout, no stdin, and a periodic 'still running' log line."""
    if not have(cmd[0]):
        raise ToolMissing(f"{cmd[0]} not found on PATH")
    timeout = timeout or TIMEOUTS.get(cmd[0], 600)
    p = subprocess.Popen(cmd, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True, env=env, start_new_session=True)
    start = time.monotonic()

    def kill():
        try:
            os.killpg(p.pid, signal.SIGKILL)      # also kills child processes
        except (ProcessLookupError, PermissionError, AttributeError):
            p.kill()
        try:
            p.communicate(timeout=5)
        except Exception:  # noqa: BLE001
            pass

    try:
        while True:
            left = timeout - (time.monotonic() - start)
            if left <= 0:
                kill()
                raise ToolError(f"{cmd[0]} timed out after {timeout}s and was killed")
            try:
                out, err = p.communicate(timeout=min(heartbeat, left))
                break
            except subprocess.TimeoutExpired:
                el = time.monotonic() - start
                if timeout - el > 1:
                    log.info("    %s still running... %ds elapsed (limit %ds)", cmd[0], el, timeout)
    except BaseException:       # incl. KeyboardInterrupt: never leave an orphan process
        if p.poll() is None:
            kill()
        raise
    if p.returncode not in ok:
        lines = [ln.strip() for ln in err.splitlines() if ln.strip()]
        raise ToolError(f"{cmd[0]} exited {p.returncode}: " + " | ".join(lines[-3:])[-600:])
    return subprocess.CompletedProcess(cmd, p.returncode, out, err)


def http_json(url: str, timeout: int = 20, token: Optional[str] = None):
    headers = {"User-Agent": "secsuite/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
        return json.load(r)


def cvss_bucket(score: float) -> Optional[str]:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return None


_SEV_WORDS = {
    "critical": "critical", "high": "high", "moderate": "medium", "medium": "medium",
    "low": "low", "error": "high", "warning": "medium", "info": "low", "note": "low",
}


def norm_sev(value, default: Optional[str] = None) -> Optional[str]:
    if value is None or value == "":
        return default
    try:
        return cvss_bucket(float(value)) or default
    except (TypeError, ValueError):
        return _SEV_WORDS.get(str(value).strip().lower(), default)


_ECO = {
    "pypi": "pip", "pip": "pip", "poetry": "pip", "pipenv": "pip", "python-pkg": "pip",
    "npm": "npm", "yarn": "npm", "pnpm": "npm", "node-pkg": "npm",
    "go": "go", "gomod": "go", "gobinary": "go",
    "maven": "maven", "jar": "maven", "pom": "maven", "gradle": "maven",
    "cargo": "cargo", "crates.io": "cargo", "rubygems": "gem", "bundler": "gem",
    "nuget": "nuget", "composer": "composer", "packagist": "composer",
}


def pkgkey(eco: str, name: str, version: str) -> tuple:
    e = _ECO.get((eco or "").lower(), (eco or "").lower())
    n = name.lower()
    if e == "pip":
        n = re.sub(r"[-_.]+", "-", n)
    return (e, n, version or "")


@dataclass
class Finding:
    tool: str
    category: str                 # sast | dependency | container | iac
    rule: str
    severity: str                 # critical | high | medium | low
    file: str = ""
    line: int = 0
    pkg: Optional[tuple] = None   # (ecosystem, name, version) for dependency findings
    ids: set = field(default_factory=set)   # CVE/GHSA ids incl. aliases
    fixable: bool = False
    network: bool = False         # network attack vector (CVSS AV:N) or public-facing IaC
    exploitable: bool = False
    exposed: bool = False


@dataclass
class Inventory:
    """Package relationship data (mostly from Trivy --list-all-pkgs)."""
    relationship: dict = field(default_factory=dict)   # pkgkey -> True(direct)/False(indirect)/None
    graph: dict = field(default_factory=dict)          # pkgkey -> set(pkgkey)

    def merge(self, other: "Inventory"):
        self.relationship.update(other.relationship)
        for k, v in other.graph.items():
            self.graph.setdefault(k, set()).update(v)
