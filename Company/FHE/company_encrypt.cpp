// Company side: generates CKKS keys (first run), exports the provider package,
// and encrypts each input file (4 scans, 84 values) as ONE packed ciphertext.
//
// Usage: company_encrypt --all | --file <name>

#include "common.h"
#include "schema.h"

CryptoContext<DCRTPoly> initializeKeys(
    PublicKey<DCRTPoly>& publicKey
) {
    // Check whether keys already exist.
    if (companyKeysExist()) {
        std::cout << "Loading existing company keys.\n";

        CryptoContext<DCRTPoly> cc;

        if (!Serial::DeserializeFromFile(
            (COMPANY_DIR / "crypto_context.bin").string(),
            cc,
            SerType::BINARY
        )) {
            throw std::runtime_error("Could not load crypto context");
        }

        if (!Serial::DeserializeFromFile(
            (COMPANY_DIR / "public_key.bin").string(),
            publicKey,
            SerType::BINARY
        )) {
            throw std::runtime_error("Could not load public key");
        }

        if (!providerKeysExist()) {
            throw std::runtime_error(
                "Provider evaluation keys are missing. "
                "Regenerate the key package."
            );
        }

        return cc;
    }

    // Do not overwrite an incomplete key set.
    if (fs::exists(COMPANY_DIR / "secret_key.bin") ||
        fs::exists(COMPANY_DIR / "public_key.bin") ||
        fs::exists(COMPANY_DIR / "crypto_context.bin")) {

        throw std::runtime_error("Incomplete company key set detected");
    }

    std::cout << "Generating new CKKS keys.\n";

    // Depth/scale come from schema.h so company and provider agree.
    CCParams<CryptoContextCKKSRNS> parameters;

    parameters.SetMultiplicativeDepth(schema::cfg::MULT_DEPTH);
    parameters.SetScalingModSize(schema::cfg::SCALE_BITS);
    parameters.SetFirstModSize(schema::cfg::FIRST_MOD_BITS);
    parameters.SetBatchSize(BATCH_SIZE);
    parameters.SetSecurityLevel(HEStd_128_classic);

    auto cc = GenCryptoContext(parameters);

    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);   // Chebyshev evaluation and EvalSum

    auto keyPair = cc->KeyGen();

    if (!keyPair.good()) {
        throw std::runtime_error("Key generation failed");
    }

    publicKey = keyPair.publicKey;

    // Multiplication keys.
    cc->EvalMultKeyGen(keyPair.secretKey);

    // Summation keys (all power-of-two rotations up to BATCH_SIZE).
    cc->EvalSumKeyGen(keyPair.secretKey);

    // Rotation keys that align the four scans for the trend analysis:
    // rotating by 21, 42, 63 brings scans 1, 2, 3 on top of scan 0.
    cc->EvalRotateKeyGen(
        keyPair.secretKey,
        schema::trendRotations()
    );

    // Save company-only files.
    checkSerialization(
        Serial::SerializeToFile(
            (COMPANY_DIR / "secret_key.bin").string(),
            keyPair.secretKey,
            SerType::BINARY
        ),
        "secret_key.bin"
    );

    checkSerialization(
        Serial::SerializeToFile(
            (COMPANY_DIR / "public_key.bin").string(),
            keyPair.publicKey,
            SerType::BINARY
        ),
        "public_key.bin"
    );

    checkSerialization(
        Serial::SerializeToFile(
            (COMPANY_DIR / "crypto_context.bin").string(),
            cc,
            SerType::BINARY
        ),
        "company crypto_context.bin"
    );

    // =========================================
    // Export provider shared package
    // =========================================
    const fs::path shared = PROVIDER_DIR / "shared";
    fs::create_directories(shared);

    checkSerialization(
        Serial::SerializeToFile(
            (shared / "crypto_context.bin").string(),
            cc,
            SerType::BINARY
        ),
        "provider crypto_context.bin"
    );

    {
        std::ofstream file(shared / "eval_mult_keys.bin", std::ios::binary);

        if (!file.is_open()) {
            throw std::runtime_error("Could not create multiplication key file");
        }

        checkSerialization(
            cc->SerializeEvalMultKey(file, SerType::BINARY),
            "eval_mult_keys.bin"
        );
    }

    // Rotation and summation keys.
    {
        std::ofstream file(shared / "eval_rotation_keys.bin", std::ios::binary);

        if (!file.is_open()) {
            throw std::runtime_error("Could not create rotation key file");
        }

        checkSerialization(
            cc->SerializeEvalAutomorphismKey(file, SerType::BINARY),
            "eval_rotation_keys.bin"
        );
    }

    std::cout << "Company keys generated and exported.\n";

    return cc;
}

int main(int argc, char* argv[]) {
    try {
        createDirectories();

        auto files = selectInputFiles(argc, argv);

        PublicKey<DCRTPoly> publicKey;
        auto cc = initializeKeys(publicKey);

        std::cout
            << "\nProcessing " << files.size() << " dataset(s).\n";

        for (const auto& file : files) {
            std::cout
                << "\nEncrypting: " << file.filename().string() << "\n";

            // Validates 4 scans x 21 features and a consistent feature order.
            InputDataset dataset = loadDataset(file);

            // The packed layout is only meaningful if the scanner's feature
            // order is the one the provider's formulas assume.
            for (size_t i = 0; i < schema::NUM_FEATURES; ++i) {
                if (dataset.featureOrder[i] != schema::FEATURE_NAMES[i]) {
                    throw std::runtime_error(
                        dataset.name + ": feature " + std::to_string(i) +
                        " is '" + dataset.featureOrder[i] +
                        "', schema.h expects '" +
                        schema::FEATURE_NAMES[i] + "'"
                    );
                }
            }

            const size_t featureCount = dataset.values.size();

            // Zero-pad 84 values to the full batch.
            dataset.values.resize(BATCH_SIZE, 0.0);

            Plaintext plaintext =
                cc->MakeCKKSPackedPlaintext(dataset.values);

            auto ciphertext = cc->Encrypt(publicKey, plaintext);

            fs::path datasetDir = PROVIDER_DIR / dataset.name;
            fs::create_directories(datasetDir);

            checkSerialization(
                Serial::SerializeToFile(
                    (datasetDir / "ciphertext.bin").string(),
                    ciphertext,
                    SerType::BINARY
                ),
                dataset.name + "/ciphertext.bin"
            );

            // NOTE: metadata.json is plaintext (it includes the input file
            // name and per-scan commit hashes from common.h).
            {
                std::ofstream metadataFile(datasetDir / "metadata.json");

                if (!metadataFile.is_open()) {
                    throw std::runtime_error("Could not save metadata");
                }

                metadataFile << dataset.metadata.dump(4);
            }

            std::cout << "Encrypted " << featureCount << " features.\n";
            std::cout << "Saved to: " << datasetDir.string() << "\n";
        }

        std::cout << "\nAll encryption operations completed.\n";

    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << "\n";
        return 1;
    }

    return 0;
}