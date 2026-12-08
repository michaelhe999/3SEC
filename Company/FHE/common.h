#pragma once

#include <openfhe/pke/openfhe.h>
#include <openfhe/pke/cryptocontext-ser.h>
#include <openfhe/pke/cryptocontext-ser.h>
#include <openfhe/pke/ciphertext-ser.h>
#include <openfhe/pke/key/key-ser.h>
#include <openfhe/pke/scheme/ckksrns/ckksrns-ser.h>
#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#include <algorithm>
#include <cstdint>
#include <cmath>

using namespace lbcrypto;
using json = nlohmann::json;
namespace fs = std::filesystem;

constexpr size_t FEATURES_PER_SCAN = 21;
constexpr size_t SCAN_COUNT = 4;
constexpr size_t TOTAL_FEATURES = 84;
constexpr uint32_t BATCH_SIZE = 128;

const fs::path INPUT_DIR = "../results/historical_scans";
const fs::path COMPANY_DIR = "company_keys";
const fs::path PROVIDER_DIR = "provider_package";
const fs::path RESULTS_DIR = "results";
const fs::path DECRYPTED_DIR = "decrypted";

struct InputDataset {
    std::string name;
    std::vector<double> values;
    std::vector<std::string> featureOrder;
    json metadata;
};

inline void createDirectories() {
    fs::create_directories(INPUT_DIR);
    fs::create_directories(COMPANY_DIR);
    fs::create_directories(PROVIDER_DIR / "shared");
    fs::create_directories(RESULTS_DIR);
    fs::create_directories(DECRYPTED_DIR);
}

inline void checkSerialization(
    bool success,
    const std::string& filename
) {
    if (!success) {
        throw std::runtime_error(
            "Serialization failed: " + filename
        );
    }
}

inline void checkFile(const fs::path& path) {
    if (!fs::exists(path)) {
        throw std::runtime_error(
            "File does not exist: " + path.string()
        );
    }
}

// Discover all JSON files in input/.
inline std::vector<fs::path> discoverInputFiles() {
    std::vector<fs::path> files;

    if (!fs::exists(INPUT_DIR)) {
        throw std::runtime_error(
            "Input directory does not exist"
        );
    }

    for (const auto& entry :
         fs::directory_iterator(INPUT_DIR)) {

        if (entry.is_regular_file() &&
            entry.path().extension() == ".json") {

            files.push_back(entry.path());
        }
    }

    std::sort(files.begin(), files.end());

    if (files.empty()) {
        throw std::runtime_error(
            "No JSON files found in input/"
        );
    }

    return files;
}

// Select either all input files or one specific file.
//
// Usage:
//   --all
//   --file scan_a.json
//   --file scan_a
inline std::vector<fs::path> selectInputFiles(
    int argc,
    char* argv[]
) {
    if (argc == 2 &&
        std::string(argv[1]) == "--all") {

        return discoverInputFiles();
    }

    if (argc == 3 &&
        std::string(argv[1]) == "--file") {

        std::string requested = argv[2];

        for (const auto& file : discoverInputFiles()) {
            if (file.filename() == requested ||
                file.stem() == requested) {

                return {file};
            }
        }

        throw std::runtime_error(
            "Requested input file not found: " + requested
        );
    }

    throw std::runtime_error(
        "Usage: program --all | --file <filename>"
    );
}

// Select existing dataset directories.
//
// Used by provider_evaluate and company_decrypt.
inline std::vector<fs::path> selectDatasetDirectories(
    const fs::path& root,
    int argc,
    char* argv[]
) {
    if (!fs::exists(root)) {
        throw std::runtime_error(
            "Directory does not exist: " + root.string()
        );
    }

    std::vector<fs::path> directories;

    for (const auto& entry :
         fs::directory_iterator(root)) {

        if (entry.is_directory() &&
            entry.path().filename() != "shared") {

            directories.push_back(entry.path());
        }
    }

    std::sort(directories.begin(), directories.end());

    if (argc == 2 &&
        std::string(argv[1]) == "--all") {

        if (directories.empty()) {
            throw std::runtime_error(
                "No datasets found in " + root.string()
            );
        }

        return directories;
    }

    if (argc == 3 &&
        std::string(argv[1]) == "--file") {

        std::string requested = argv[2];

        for (const auto& dir : directories) {
            if (dir.filename() == requested) {
                return {dir};
            }
        }

        throw std::runtime_error(
            "Dataset not found: " + requested
        );
    }

    throw std::runtime_error(
        "Usage: program --all | --file <dataset_name>"
    );
}

// Load and validate one JSON dataset.
inline InputDataset loadDataset(
    const fs::path& file
) {
    std::ifstream input(file);

    if (!input.is_open()) {
        throw std::runtime_error(
            "Could not open: " + file.string()
        );
    }

    json data;
    input >> data;

    const auto& scans = data.at("scans");

    if (scans.size() != SCAN_COUNT) {
        throw std::runtime_error(
            file.string() +
            " must contain exactly four scans"
        );
    }

    InputDataset dataset;

    dataset.name = file.stem().string();
    dataset.metadata = json::object();

    dataset.metadata["schema_version"] = 1;
    dataset.metadata["scheme"] = "CKKS";
    dataset.metadata["input_file"] =
        file.filename().string();

    dataset.metadata["feature_count"] = TOTAL_FEATURES;
    dataset.metadata["features_per_scan"] =
        FEATURES_PER_SCAN;
    dataset.metadata["scan_count"] = SCAN_COUNT;
    dataset.metadata["batch_size"] = BATCH_SIZE;
    dataset.metadata["history_order"] =
        "oldest_to_newest";

    dataset.metadata["scans"] = json::array();

    for (size_t i = 0; i < SCAN_COUNT; i++) {
        const auto& scan = scans[i];

        const auto& vector = scan.at("vector");
        const auto& order = scan.at("feature_order");

        if (vector.size() != FEATURES_PER_SCAN ||
            order.size() != FEATURES_PER_SCAN) {

            throw std::runtime_error(
                "Each scan must contain 21 features"
            );
        }

        // Verify feature ordering across scans.
        if (i == 0) {
            for (const auto& feature : order) {
                dataset.featureOrder.push_back(
                    feature.get<std::string>()
                );
            }
        } else {
            for (size_t j = 0;
                 j < FEATURES_PER_SCAN; j++) {

                if (order[j].get<std::string>() !=
                    dataset.featureOrder[j]) {

                    throw std::runtime_error(
                        "Inconsistent feature ordering"
                    );
                }
            }
        }

        for (const auto& value : vector) {
            double number = value.get<double>();

            if (!std::isfinite(number)) {
                throw std::runtime_error(
                    "Non-finite feature value"
                );
            }

            dataset.values.push_back(number);
        }

        dataset.metadata["scans"].push_back({
            {"index", i},
            {"commit", scan.value("commit", "")},
            {"feature_offset",
                i * FEATURES_PER_SCAN},
            {"feature_count", FEATURES_PER_SCAN}
        });
    }

    if (dataset.values.size() != TOTAL_FEATURES) {
        throw std::runtime_error(
            "Expected exactly 84 features"
        );
    }

    dataset.metadata["feature_order_per_scan"] =
        dataset.featureOrder;

    return dataset;
}

// Check whether all company key files exist.
inline bool companyKeysExist() {
    return
        fs::exists(COMPANY_DIR / "secret_key.bin") &&
        fs::exists(COMPANY_DIR / "public_key.bin") &&
        fs::exists(COMPANY_DIR / "crypto_context.bin");
}

// Check whether all provider shared files exist.
inline bool providerKeysExist() {
    const fs::path shared = PROVIDER_DIR / "shared";

    return
        fs::exists(shared / "crypto_context.bin") &&
        fs::exists(shared / "eval_mult_keys.bin") &&
        fs::exists(shared / "eval_rotation_keys.bin");
}
