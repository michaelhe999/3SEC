// Security provider: evaluates risk analytics on CKKS-encrypted, packed data.
// Needs only the public package (crypto context + evaluation keys). Never the secret key.
//
// Usage: provider_evaluate --all | --file <dataset_name>
//
// Each dataset is ONE ciphertext holding four scans (oldest first):
//     slot = scan * 21 + feature
// Single-period analyses read the newest scan (block 3) directly through
// masked inner products. Trend analyses rotate the ciphertext by 21/42/63 so the
// four scans line up in slots 0..20.

#include "common.h"
#include "schema.h"

#include <cmath>
#include <functional>
#include <utility>

using namespace schema;

using CC = CryptoContext<DCRTPoly>;
using CT = Ciphertext<DCRTPoly>;
using Weights = std::vector<double>;   // feature-level: size NUM_FEATURES

namespace {

// ===========================================================================
// Packing helpers
// ===========================================================================

Weights zeros() { return Weights(NUM_FEATURES, 0.0); }

Weights scaled(Weights w, double k) {
    for (double& x : w) x *= k;
    return w;
}

// Add feature-level weights into one scan block of a full-batch vector.
void placeInto(Weights& full, const Weights& w, size_t scan) {
    for (size_t f = 0; f < NUM_FEATURES; ++f)
        full[slotOf(scan, f)] += w[f];
}

// sum over all slots of (ct * full), replicated into every slot.  Depth 1.
CT packedSum(const CC& cc, const CT& ct, const Weights& full) {
    return cc->EvalSum(
        cc->EvalMult(ct, cc->MakeCKKSPackedPlaintext(full)),
        BATCH_SIZE);
}

// sum_f w[f] * feature_f of the chosen scan (default: newest).  Depth 1.
CT weightedSum(const CC& cc, const CT& ct, const Weights& w,
               size_t scan = CURRENT_SCAN) {
    Weights full(BATCH_SIZE, 0.0);
    placeInto(full, w, scan);
    return packedSum(cc, ct, full);
}

// scale * one feature of the chosen scan, replicated.  Depth 1.
CT extract(const CC& cc, const CT& ct, Slot feature, double scale = 1.0,
           size_t scan = CURRENT_SCAN) {
    Weights w = zeros();
    w[feature] = scale;
    return weightedSum(cc, ct, w, scan);
}

// sum_k k[i] * c[i] (skips zero coefficients).  Depth 1.
CT linearCombination(const CC& cc, const std::array<CT, 4>& c,
                     const std::array<double, 4>& k) {
    CT acc;
    for (size_t i = 0; i < 4; ++i) {
        if (k[i] == 0.0) continue;
        CT term = cc->EvalMult(c[i], k[i]);
        acc = acc ? cc->EvalAdd(acc, term) : term;
    }
    return acc;
}

// ===========================================================================
// Polynomial approximations (Chebyshev). Inputs MUST lie inside [lo, hi],
// otherwise the polynomial diverges and the result is garbage.
// ===========================================================================

CT approx(const CC& cc, const CT& x, const std::function<double(double)>& f,
          double lo, double hi, uint32_t degree) {
    return cc->EvalChebyshevFunction(f, x, lo, hi, degree);
}

// 1/x for x in [POLICY_MIN, POLICY_MAX]
CT reciprocal(const CC& cc, const CT& x) {
    return approx(cc, x, [](double v) { return 1.0 / v; },
                  cfg::POLICY_MIN, cfg::POLICY_MAX, cfg::RECIP_DEGREE);
}

// clamp(x, 0, 1); domain slightly wider than [0,1] to absorb approximation error
CT clip01(const CC& cc, const CT& x) {
    return approx(cc, x,
                  [](double v) { return std::min(std::max(v, 0.0), 1.0); },
                  -0.25, 1.25, cfg::CLIP01_DEGREE);
}

// smooth ReLU: 0.5 * (x + sqrt(x^2 + eps)). Always >= 0 (so "negative trend" can
// never go below zero); a flat trend reads as +0.5*sqrt(eps) = +RELU_SMOOTH*range/2.
CT softRelu(const CC& cc, const CT& x) {
    const double eps = std::pow(cfg::RELU_SMOOTH * cfg::TREND_RANGE, 2);
    return approx(cc, x,
                  [eps](double v) { return 0.5 * (v + std::sqrt(v * v + eps)); },
                  -cfg::TREND_RANGE, cfg::TREND_RANGE, cfg::RELU_DEGREE);
}

// Score = 100 - R_normalized, R_normalized = 100 * clip(R_total / R_MAX, 0, 1).
// Normalisation is folded into the polynomial (saves a level).
CT finalScore(const CC& cc, const CT& rTotal) {
    const double rmax = cfg::R_MAX;
    return approx(cc, rTotal,
                  [rmax](double r) {
                      return 100.0 * (1.0 - std::min(std::max(r / rmax, 0.0), 1.0));
                  },
                  -0.25 * rmax, 1.25 * rmax, cfg::SCORE_DEGREE);
}

// Generic 0-100 view of a "higher = worse" quantity: 100 * (1 - clip(x / maxValue, 0, 1)).
// Same construction as finalScore; the input must lie in [-0.25, 1.25] * maxValue.
CT toScore100(const CC& cc, const CT& x, double maxValue) {
    return approx(cc, x,
                  [maxValue](double v) {
                      return 100.0 * (1.0 - std::min(std::max(v / maxValue, 0.0), 1.0));
                  },
                  -0.25 * maxValue, 1.25 * maxValue, cfg::NORM_DEGREE);
}

// Soft threshold: sigmoid(steepness * (x - t) / maxValue), domain padded around [0, maxValue].
CT softFlag(const CC& cc, const CT& x, const cfg::FlagSpec& s) {
    const double steep = cfg::FLAG_STEEPNESS, t = s.threshold, m = s.maxValue;
    return approx(cc, x,
                  [=](double v) { return 1.0 / (1.0 + std::exp(-steep * (v - t) / m)); },
                  -0.1 * m, 1.2 * m, cfg::FLAG_DEGREE);
}

// ===========================================================================
// Weight vectors (feature level)
// ===========================================================================

Weights vulnWeights() {
    Weights w = zeros();
    w[V_CRITICAL] = cfg::W_VC; w[V_HIGH] = cfg::W_VH;
    w[V_MEDIUM] = cfg::W_VM;   w[V_LOW] = cfg::W_VL;
    return w;
}

Weights depWeights() {
    Weights w = zeros();
    w[D_DIRECT] = cfg::W_DDIRECT; w[D_TRANSITIVE] = cfg::W_DTRANS;
    w[D_UNPATCHED] = cfg::W_DUNPATCHED;
    return w;
}

Weights secretWeights() {
    Weights w = zeros();
    w[S_COUNT] = cfg::W_SCOUNT;          w[S_REMEDIATED] = cfg::W_SREMEDIATED;
    w[S_PRODUCTION] = cfg::W_SPROD;      w[S_HIGH_RISK] = cfg::W_SHIGH;
    return w;
}

// Linear risk functional used to turn per-feature slopes into one trend number.
Weights trendWeights() {
    Weights w = vulnWeights();
    w[V_EXPOSED] = cfg::W_VEXPOSED; w[V_EXPLOITABLE] = cfg::W_VEXPLOITABLE;
    w[D_DIRECT] = cfg::W_DDIRECT; w[D_TRANSITIVE] = cfg::W_DTRANS;
    w[D_UNPATCHED] = cfg::W_DUNPATCHED;
    w[P_FAILED] = 1; w[P_MANDATORY_FAILED] = 3;      // mandatory counts 4, other failures 1
    w[C_BRANCH_FAIL] = 3; w[C_CI_FAIL] = 0.5;
    const Weights s = secretWeights();
    for (size_t i = 0; i < NUM_FEATURES; ++i) w[i] += s[i];
    return w;
}

// ===========================================================================
// Key / data loading
// ===========================================================================

// Runs one load step and, on failure, reports WHICH file failed and its size on
// disk (a truncated file is the usual cause of "Failed to read N bytes").
template <typename F>
void loadStep(const fs::path& path, F&& load) {
    if (!fs::exists(path))
        throw std::runtime_error("Missing file: " + path.string());
    try {
        if (!load())
            throw std::runtime_error("deserialization returned false");
    } catch (const std::exception& e) {
        throw std::runtime_error(
            "Failed loading " + path.string() + " (" +
            std::to_string(fs::file_size(path)) + " bytes on disk): " + e.what() +
            "\nThe file is probably truncated: delete company_keys/ and "
            "provider_package/ and rerun company_encrypt, checking that it "
            "finishes and that the disk has space.");
    }
}

CC loadProviderContext() {
    const fs::path shared = PROVIDER_DIR / "shared";
    CC cc;

    loadStep(shared / "crypto_context.bin", [&] {
        return Serial::DeserializeFromFile(
            (shared / "crypto_context.bin").string(), cc, SerType::BINARY);
    });

    loadStep(shared / "eval_mult_keys.bin", [&] {
        std::ifstream f(shared / "eval_mult_keys.bin", std::ios::binary);
        return f.is_open() && cc->DeserializeEvalMultKey(f, SerType::BINARY);
    });

    loadStep(shared / "eval_rotation_keys.bin", [&] {
        std::ifstream f(shared / "eval_rotation_keys.bin", std::ios::binary);
        return f.is_open() &&
               CryptoContextImpl<DCRTPoly>::DeserializeEvalAutomorphismKey(
                   f, SerType::BINARY);
    });

    return cc;
}

CT loadCiphertext(const fs::path& datasetDir) {
    CT ct;
    const fs::path path = datasetDir / "ciphertext.bin";
    loadStep(path, [&] {
        return Serial::DeserializeFromFile(path.string(), ct, SerType::BINARY);
    });
    return ct;
}

// ===========================================================================
// The evaluation itself: one packed ciphertext in, named encrypted results out
// ===========================================================================

std::vector<std::pair<std::string, CT>> evaluate(const CC& cc, const CT& data) {
    std::vector<std::pair<std::string, CT>> out;
    auto emit = [&](const std::string& name, const CT& ct) {
        out.emplace_back(name, ct);
        std::cout << "  " << name << " (levels used: " << ct->GetLevel() << ")\n";
    };

    // ---------------- A. Vulnerability risk ----------------
    std::cout << "A. Vulnerability risk\n";
    CT vRisk = weightedSum(cc, data, vulnWeights());

    Weights vLinW = vulnWeights();
    vLinW[V_EXPOSED] = cfg::W_VEXPOSED;
    vLinW[V_EXPLOITABLE] = cfg::W_VEXPLOITABLE;
    CT vRiskAdj = cc->EvalAdd(
        weightedSum(cc, data, vLinW),
        cc->EvalMult(extract(cc, data, V_CRITICAL, cfg::W_VC_X_EXPOSED),
                     extract(cc, data, V_EXPOSED)));
    emit("v_risk", vRisk);
    emit("v_risk_adjusted", vRiskAdj);
    emit("v_risk_score", toScore100(cc, vRisk, cfg::NORM_V_RISK_MAX));
    emit("v_risk_adjusted_score", toScore100(cc, vRiskAdj, cfg::NORM_V_ADJ_MAX));

    // ---------------- B. Dependency risk ----------------
    std::cout << "B. Dependency risk\n";
    CT dRisk = weightedSum(cc, data, depWeights());
    CT dAdj = cc->EvalAdd(
        dRisk,
        cc->EvalMult(extract(cc, data, D_IMPACT, cfg::ALPHA_D),
                     extract(cc, data, D_UNPATCHED)));
    emit("d_risk", dRisk);
    emit("d_adjusted", dAdj);
    emit("d_risk_score", toScore100(cc, dRisk, cfg::NORM_D_RISK_MAX));
    emit("d_adjusted_score", toScore100(cc, dAdj, cfg::NORM_D_ADJ_MAX));

    // ---------------- C. Compliance ----------------
    std::cout << "C. Compliance\n";
    Weights totW = zeros();
    totW[P_PASSED] = 1; totW[P_FAILED] = 1;
    CT recipTotal = reciprocal(cc, weightedSum(cc, data, totW));

    CT compliance = cc->EvalMult(extract(cc, data, P_PASSED), recipTotal);

    Weights penW = zeros();
    // other failures = failed - mandatory, so this is linear in the slots
    penW[P_FAILED] = cfg::W_PEN_OTHER;
    penW[P_MANDATORY_FAILED] = cfg::W_PEN_MANDATORY - cfg::W_PEN_OTHER;
    CT penalty = clip01(cc, cc->EvalMult(weightedSum(cc, data, penW), recipTotal));
    emit("c_compliance", compliance);
    emit("c_penalty", penalty);

    // ---------------- Secrets (needed by D, E, F) ----------------
    CT sRisk = weightedSum(cc, data, secretWeights());
    emit("s_risk", sRisk);

    // ---------------- D. Historical trends ----------------
    std::cout << "D. Trends\n";
    // Line the four scans up: rotating left by k*21 puts scan k in slots 0..20.
    // (Slots 21.. of these ciphertexts hold other scans; the client reads 0..20.)
    std::array<CT, 4> period;
    period[0] = data;
    for (size_t k = 1; k < SCAN_COUNT; ++k)
        period[k] = cc->EvalRotate(data, static_cast<int32_t>(k * FEATURES_PER_SCAN));

    const double a = cfg::ALPHA_EMA, b = 1.0 - a;
    CT ma    = linearCombination(cc, period, {0.25, 0.25, 0.25, 0.25});
    CT ema   = linearCombination(cc, period, {a * b * b * b, a * b * b, a * b, a});
    CT delta = cc->EvalSub(period[3], period[0]);                       // no level used
    CT slope = linearCombination(cc, period, {-0.3, -0.1, 0.1, 0.3});   // (-3,-1,1,3)/10
    emit("trend_ma", ma);
    emit("trend_ema", ema);
    emit("trend_delta", delta);
    emit("trend_slope", slope);

    // One number: slope of the weighted risk functional, computed directly as a
    // single masked inner product over all four blocks (no rotation needed):
    //   sum_f w_f * slope_f = sum_k sum_f (coef_k * w_f) * x[k][f]
    const std::array<double, 4> slopeCoef = {-0.3, -0.1, 0.1, 0.3};
    Weights trendFull(BATCH_SIZE, 0.0);
    for (size_t k = 0; k < SCAN_COUNT; ++k)
        placeInto(trendFull, scaled(trendWeights(), slopeCoef[k]), k);
    // Keep only the worsening part.
    CT tNeg = softRelu(cc, packedSum(cc, data, trendFull));
    emit("t_negative", tNeg);

    // ---------------- E. Cross-category risk ----------------
    // Betas are folded into the weight vectors, so they cost no levels.
    std::cout << "E. Cross-category\n";
    CT cross1 = cc->EvalMult(weightedSum(cc, data, scaled(vulnWeights(), cfg::BETA1)), dRisk);
    CT cross2 = cc->EvalMult(weightedSum(cc, data, scaled(vulnWeights(), cfg::BETA2)), penalty);
    CT cross3 = cc->EvalMult(weightedSum(cc, data, scaled(secretWeights(), cfg::BETA3)), tNeg);
    CT rCross = cc->EvalAdd(cc->EvalAdd(cross1, cross2), cross3);
    emit("r_cross", rCross);
    emit("r_cross_score", toScore100(cc, rCross, cfg::NORM_CROSS_MAX));

    // ---------------- F. Total and score ----------------
    std::cout << "F. Total score\n";
    CT rV = vRiskAdj;
    CT rD = dAdj;
    CT rC = cc->EvalMult(
        cc->EvalAdd(cc->EvalAdd(cc->EvalNegate(compliance), 1.0), penalty),
        cfg::K_COMPLIANCE);
    CT rS = sRisk;
    CT rT = cc->EvalMult(tNeg, cfg::K_TREND);

    CT rTotal = cc->EvalAdd(
        cc->EvalAdd(cc->EvalAdd(rV, rD), cc->EvalAdd(rC, rS)),
        cc->EvalAdd(rCross, rT));
    emit("r_total", rTotal);
    emit("score", finalScore(cc, rTotal));

    // ---------------- Recommendation flags (packed into one ciphertext) ----------------
    std::cout << "Flags\n";
    const std::array<const CT*, cfg::NUM_FLAGS> flagInputs = { &rV, &rD, &rC, &rS, &tNeg };
    CT flags;
    for (size_t i = 0; i < cfg::NUM_FLAGS; ++i) {
        Weights onehot(BATCH_SIZE, 0.0);
        onehot[i] = 1.0;
        CT placed = cc->EvalMult(softFlag(cc, *flagInputs[i], cfg::FLAGS[i]),
                                 cc->MakeCKKSPackedPlaintext(onehot));
        flags = flags ? cc->EvalAdd(flags, placed) : placed;
    }
    emit(FLAGS_FILE, flags);

    return out;
}

} // namespace

// ===========================================================================
int main(int argc, char* argv[]) {
    try {
        createDirectories();

        auto datasets = selectDatasetDirectories(PROVIDER_DIR, argc, argv);
        CC cc = loadProviderContext();

        for (const auto& dir : datasets) {
            const std::string name = dir.filename().string();
            std::cout << "\nEvaluating: " << name << "\n";

            auto results = evaluate(cc, loadCiphertext(dir));

            const fs::path outDir = RESULTS_DIR / name;
            fs::create_directories(outDir);

            for (const auto& [file, ct] : results) {
                checkSerialization(
                    Serial::SerializeToFile((outDir / (file + ".bin")).string(),
                                            ct, SerType::BINARY),
                    name + "/" + file + ".bin");
            }
            std::cout << "Wrote " << results.size() << " encrypted results to "
                      << outDir.string() << "\n";
        }

    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << "\n";
        return 1;
    }
    return 0;
}