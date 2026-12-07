# secsuite — security test suite → fixed-size feature vector

```bash
./install_tools.sh
pip install pyyaml
git clone https://github.com/juice-shop/juice-shop && cd ..
export GITHUB_TOKEN=...            # optional: branch protection (needs admin scope) + Actions runs
python -m secsuite ./juice-shop -o juice-shop.json          # add --image bkimminich/juice-shop to scan the container
python -m pytest tests -q                                   # unit tests (fixtures) + integration if tools installed
```
Output: `vector` (21 numbers, order in `feature_order`), `features`, `tool_status`, `degraded_tools`, policy results.
Use `--offline --kev-file kev.json` for air-gapped runs, `--strict` to fail CI if any tool is unavailable.

## Tool → feature coverage
| Tool | Features |
|---|---|
| Semgrep | severity counts, fixable, exposed (findings in HTTP-route files) |
| Trivy | severity counts, fixable, vulnerable/direct/transitive/unpatched deps, exposed (AV:N + exposed surface), dependency graph |
| OSV-Scanner | same as Trivy; cross-checks and is de-duplicated by CVE/GHSA alias |
| Gitleaks | secret_count, production_secret_count, high_risk_secret_count, remediated_secret_count (history ∖ working tree, compared by SHA-256 of the secret) |
| **Added:** CISA KEV + EPSS | exploitable_count (KEV listed or EPSS ≥ 0.5) |
| **Added:** Checkov | IaC misconfigs → severity counts, exposed_count (public/0.0.0.0/privileged) |
| **Added:** OpenSSF Scorecard | branch_protection_failures (count of "Warn" gaps on Branch-Protection) |
| **Added:** built-in policy engine | policy_pass/fail, mandatory_fail (P01–P12; P01–P04 mandatory) |
| **Added:** workflow linter + Actions API | ci_security_failures (missing permissions, unpinned actions, pull_request_target checkout, script injection, + failed latest security-workflow runs) |
| local analyzer | dependency_impact |

## Definitions / caveats
- Schema lists `vulnerable_dependencies` and `direct_dependencies` twice in section B; de-duplicated → 21 features.
- Severity counts are over de-duplicated findings (SAST + dependency + IaC); secrets are counted separately. UNKNOWN severities are dropped.
- `dependency_impact` ∈ [0,1]: severity-weighted (4/3/2/1) share of vulnerable packages reachable from first-party imports (npm/pip/go; Trivy DependsOn graph). Other ecosystems are assumed reachable.
- `unpatched_dependencies`: vulnerable packages with ≥1 vulnerability that has no fix.
- A tool that is missing/fails contributes 0 to its features and is listed in `degraded_tools`; policies depending on it are skipped rather than counted.
- Gitleaks history results depend on clone depth (shallow clones understate `remediated_secret_count`).
