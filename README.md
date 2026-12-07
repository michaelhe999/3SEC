```bash
cd Security\ Provider/test_suite
python3 -m venv .venv
source .venv/bin/activate
pip install pyyaml pytest
./install_tools.sh
```
To check that all tools are installed, run: 
```bash
for t in semgrep trivy gitleaks osv-scanner checkov scorecard; do command -v $t >/dev/null && echo "ok  $t" || echo "MISSING  $t"; done
```
Next, we clone the Juice Shop repo: 
```bash
cd ../../
git clone https://github.com/juice-shop/juice-shop Company/juice-shop
mkdir -p Company/results
```
Normally, on an actual repository, getting a Github token with read permissions would allow us to perform branch protection checks. However, since this is not my repository, we will leave these values and fabricate them later for the purpose of testing. 
```bash
cd "Security Provider/test_suite"
python -m secsuite ../../Company/juice-shop -o ../../Company/results/juice-shop.json
```
To run with history, such that we can have our simulated history, use this; this is not complete because most of these tools cannot check the history of repositories: 
```bash
python -m secsuite.history ../../Company/juice-shop -o ../../Company/results/history.json --last 4 --every 100
```
Create simulated history; seed is optional
```bash
python generate_historical_scans.py \
    ../../Company/results/juice-shop.json \
    ../../Company/results/historical_scans \
    --seed 42
```