#!/usr/bin/env bash
# Installs the tools the suite drives. Untested across all platforms - adjust for your OS.
set -euo pipefail
if command -v brew >/dev/null; then
  brew install semgrep trivy gitleaks osv-scanner checkov scorecard
else
  python3 -m pip install --user semgrep checkov pyyaml pytest
  curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b "$HOME/.local/bin"
  echo "Install gitleaks, osv-scanner and OpenSSF scorecard from their GitHub releases:"
  echo "  https://github.com/gitleaks/gitleaks/releases"
  echo "  https://github.com/google/osv-scanner/releases"
  echo "  https://github.com/ossf/scorecard/releases"
fi
