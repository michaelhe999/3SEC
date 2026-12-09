To start, install the security tools need for the scan:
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
Since these datasets are all based on the same repository, the security risk score for them will be relatively similar. For comparison sake, we create low risk and critical risk datasets.
```bash
python gen.py
```
To run FHE encryption, ensure these libraries exist, as well as the compiler and build tools:
```bash
brew install cmake libomp nlohmann-json
clang++ --version
cmake --version
```
Ensure OpenFHE is built and installed somewhere on the computer; recommended to cd outside of this Git repo: 
```bash
git clone https://github.com/openfheorg/openfhe-development.git
cd openfhe-development
mkdir build
cd build
cmake .. \
  -DBUILD_UNITTESTS=OFF \
  -DBUILD_EXAMPLES=OFF \
  -DBUILD_BENCHMARKS=OFF
make -j4
sudo make install
```
Build then compile the FHE tools: 
```bash
cmake -S . -B build \ -DCMAKE_PREFIX_PATH="/usr/local;/opt/homebrew"
cmake --build build -j4
```
Finally encrypt: 
```bash
./build/company_encrypt --all
```
To perform the encrypted evaluation, run 
```bash
./build/provider_evaluate --all
```
To view results after decryption, run
```bash
./build/company_decrypt --all
```
To see this results in a more coherent way, use the Security Provider's visualizer: 
```bash
cd ../../Security\ Provider/visualize
python visualizer.py
```