// Company side: decrypts the provider's results with the secret key, maps the
// recommendation flags to text locally, prints a report and saves
// DECRYPTED_DIR/<dataset>.json.
//
// Usage: company_decrypt --all | --file <dataset_name>

#include "common.h"
#include "schema.h"

#include <iomanip>

using namespace schema;
using CC = CryptoContext<DCRTPoly>;

namespace {

std::vector<double> decryptFile(const CC& cc, const PrivateKey<DCRTPoly>& sk,
                                const fs::path& path, size_t count) {
    Ciphertext<DCRTPoly> ct;
    if (!Serial::DeserializeFromFile(path.string(), ct, SerType::BINARY))
        throw std::runtime_error("Could not load result " + path.string());

    Plaintext pt;
    auto res = cc->Decrypt(sk, ct, &pt);
    if (!res.isValid)
        throw std::runtime_error("Decryption failed for " + path.string());

    pt->SetLength(count);
    return pt->GetRealPackedValue();
}

double round4(double v) { return std::round(v * 1e4) / 1e4; }

} // namespace

int main(int argc, char* argv[]) {
    try {
        createDirectories();

        auto datasets = selectDatasetDirectories(RESULTS_DIR, argc, argv);

        CC cc;
        checkFile(COMPANY_DIR / "crypto_context.bin");
        if (!Serial::DeserializeFromFile((COMPANY_DIR / "crypto_context.bin").string(),
                                         cc, SerType::BINARY))
            throw std::runtime_error("Could not load crypto context");

        PrivateKey<DCRTPoly> sk;
        checkFile(COMPANY_DIR / "secret_key.bin");
        if (!Serial::DeserializeFromFile((COMPANY_DIR / "secret_key.bin").string(),
                                         sk, SerType::BINARY))
            throw std::runtime_error("Could not load secret key");

        std::cout << std::fixed << std::setprecision(3);

        for (const auto& dir : datasets) {
            const std::string name = dir.filename().string();
            std::cout << "\n############ " << name << " ############\n";

            json report;
            report["dataset"] = name;

            // ---- Scalars (replicated in all slots; read slot 0) ----
            std::cout << "\n=== Scores ===\n";
            report["scalars"] = json::object();
            for (const auto& r : SCALAR_RESULTS) {
                double v = decryptFile(cc, sk, dir / (std::string(r.file) + ".bin"), 1)[0];
                std::cout << std::left << std::setw(18) << r.label << v << "\n";
                report["scalars"][r.file] = round4(v);
            }

            // ---- Trend vectors (slot i = feature i across the four scans) ----
            std::cout << "\n=== Trends per feature ===\n";
            std::vector<std::vector<double>> trends;
            std::cout << std::left << std::setw(28) << "feature";
            for (const auto& r : TREND_RESULTS) {
                trends.push_back(decryptFile(
                    cc, sk, dir / (std::string(r.file) + ".bin"), NUM_FEATURES));
                std::cout << std::setw(16) << r.label;
            }
            std::cout << "\n";

            report["trends"] = json::object();
            for (size_t i = 0; i < NUM_FEATURES; ++i) {
                std::cout << std::left << std::setw(28) << FEATURE_NAMES[i];
                for (size_t t = 0; t < trends.size(); ++t) {
                    std::cout << std::setw(16) << trends[t][i];
                    report["trends"][FEATURE_NAMES[i]][TREND_RESULTS[t].file] =
                        round4(trends[t][i]);
                }
                std::cout << "\n";
            }

            // ---- Recommendations: flag > 0.5 means "show this recommendation" ----
            std::cout << "\n=== Recommendations ===\n";
            auto flags = decryptFile(cc, sk, dir / (std::string(FLAGS_FILE) + ".bin"),
                                     cfg::NUM_FLAGS);
            report["recommendations"] = json::array();
            bool any = false;
            for (size_t i = 0; i < cfg::NUM_FLAGS; ++i) {
                if (flags[i] > 0.5) {
                    std::cout << " * " << cfg::FLAGS[i].text
                              << "  (flag = " << flags[i] << ")\n";
                    report["recommendations"].push_back(cfg::FLAGS[i].text);
                    any = true;
                }
            }
            if (!any) std::cout << " (none)\n";

            std::ofstream outFile(DECRYPTED_DIR / (name + ".json"));
            if (!outFile.is_open())
                throw std::runtime_error("Could not write decrypted report");
            outFile << report.dump(4);
            std::cout << "\nSaved " << (DECRYPTED_DIR / (name + ".json")).string() << "\n";
        }

    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << "\n";
        return 1;
    }
    return 0;
}