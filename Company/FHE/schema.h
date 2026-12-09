#pragma once
// Shared between company encryption, provider evaluation and company decryption.
// Everything here is public information (layout + tuning constants), not data.

#include "common.h"

#include <array>
#include <string>
#include <vector>

namespace schema {

// ---------------------------------------------------------------------------
// Packed slot layout (matches common.h loadDataset): ONE ciphertext per input
// file holding all four scans, oldest first:
//     slot = scan * FEATURES_PER_SCAN + feature        (scan 0..3, feature 0..20)
// Slots 84..BATCH_SIZE-1 are zero padding. The newest scan (index 3) is "current".
// To add a feature (e.g. remediation backlog) append a slot before NUM_FEATURES
// and a name below; trend analysis picks it up automatically.
// ---------------------------------------------------------------------------
enum Slot : size_t {
    V_CRITICAL = 0, V_HIGH, V_MEDIUM, V_LOW, V_EXPLOITABLE, V_EXPOSED, V_FIXABLE,
    V_VULN_DEPS, D_DIRECT, D_TRANSITIVE, D_UNPATCHED, D_IMPACT,
    S_COUNT, S_PRODUCTION, S_HIGH_RISK, S_REMEDIATED,
    P_PASSED, P_FAILED, P_MANDATORY_FAILED, C_BRANCH_FAIL, C_CI_FAIL,
    NUM_FEATURES
};

// Feature index within one scan; must match "feature_order" in the scanner JSON
// exactly (checked at encryption time).
inline constexpr std::array<const char*, NUM_FEATURES> FEATURE_NAMES = {
    "critical_count", "high_count", "medium_count", "low_count",
    "exploitable_count", "exposed_count", "fixable_count",
    "vulnerable_dependencies", "direct_dependencies", "transitive_dependencies",
    "unpatched_dependencies", "dependency_impact",
    "secret_count", "production_secret_count", "high_risk_secret_count",
    "remediated_secret_count",
    "policy_pass_count", "policy_fail_count", "mandatory_fail_count",
    "branch_protection_failures", "ci_security_failures"
};

static_assert(NUM_FEATURES == FEATURES_PER_SCAN,
              "schema.h and common.h disagree on features per scan");
static_assert(FEATURES_PER_SCAN * SCAN_COUNT == TOTAL_FEATURES,
              "TOTAL_FEATURES must be FEATURES_PER_SCAN * SCAN_COUNT");
static_assert(SCAN_COUNT == 4, "trend formulas assume exactly four periods");
static_assert((BATCH_SIZE & (BATCH_SIZE - 1)) == 0 && BATCH_SIZE >= TOTAL_FEATURES,
              "BATCH_SIZE must be a power of two holding all features");

inline constexpr size_t CURRENT_SCAN = SCAN_COUNT - 1;

constexpr size_t slotOf(size_t scan, size_t feature) {
    return scan * FEATURES_PER_SCAN + feature;
}

// Rotation indices needed to line the four scans up on top of each other
// (rotating left by k*21 brings scan k into slots 0..20).
inline std::vector<int32_t> trendRotations() {
    std::vector<int32_t> r;
    for (size_t k = 1; k < SCAN_COUNT; ++k)
        r.push_back(static_cast<int32_t>(k * FEATURES_PER_SCAN));
    return r;
}

// ---------------------------------------------------------------------------
// Tuning constants. The "vibes" weights live here so provider and tests agree.
// ---------------------------------------------------------------------------
namespace cfg {

// CKKS parameters (used by the company key generation).
// Depth budget: the deepest chain is the compliance penalty -> cross term ->
// total -> score clip (~19 levels). 60 + 20*40 = 860 bits fits N = 2^15 at
// 128-bit security; if OpenFHE complains about levels, raise MULT_DEPTH (it
// will pick N = 2^16 automatically, with much larger keys).
inline constexpr uint32_t MULT_DEPTH     = 20;
inline constexpr uint32_t SCALE_BITS     = 40;
inline constexpr uint32_t FIRST_MOD_BITS = 60;

// A. Vulnerabilities:  V_risk = 10Vc + 6Vh + 3Vm + Vl
inline constexpr double W_VC = 10, W_VH = 6, W_VM = 3, W_VL = 1;
//    V' = V_risk + W_VEXPOSED*Vexposed + W_VEXPLOITABLE*Vexploitable + W_VC_X_EXPOSED*(Vc*Vexposed)
//    NOTE: exposed_count is a COUNT (~200-300), not a 0/1 flag, so the weights are
//    much smaller than the 4/5/3 in the spec; otherwise Vc*Vexposed dominates (~15000).
inline constexpr double W_VEXPOSED = 0.5, W_VEXPLOITABLE = 5, W_VC_X_EXPOSED = 0.03;

// B. Dependencies: D_risk = 3 Ddirect + 2 Dtransitive + 5 Dunpatched
inline constexpr double W_DDIRECT = 3, W_DTRANS = 2, W_DUNPATCHED = 5;
//    D_adj = D_risk + ALPHA_D * (D_impact * D_unpatched);  dependency_impact is in [0,1]
inline constexpr double ALPHA_D = 5.0;

// C. Compliance. Total policies (passed + failed) must lie in this interval
//    (your data has 12). The reciprocal polynomial is only valid inside it.
inline constexpr double   POLICY_MIN = 6, POLICY_MAX = 24;
inline constexpr uint32_t RECIP_DEGREE = 13;       // 6..13 -> depth 5
//    C_penalty = clip01((W1*mandatory + W2*(failed - mandatory)) / total)
inline constexpr double W_PEN_MANDATORY = 1.0, W_PEN_OTHER = 0.4;
inline constexpr uint32_t CLIP01_DEGREE = 13;

// S. Secrets: S_risk = 1*(secrets - remediated) + 3*production + 8*high_risk
inline constexpr double W_SCOUNT = 1, W_SREMEDIATED = -1, W_SPROD = 3, W_SHIGH = 8;

// D. Trends
inline constexpr double ALPHA_EMA = 0.5;
//    Slope of the weighted risk functional (risk points per period) must lie in
//    [-TREND_RANGE, TREND_RANGE]. Your data's slope is about -250. T_negative =
//    smooth ReLU of the slope (always >= 0; a flat trend reads about +12).
inline constexpr double   TREND_RANGE  = 500.0;
inline constexpr double   RELU_SMOOTH  = 0.05;     // eps = (RELU_SMOOTH*range)^2
inline constexpr uint32_t RELU_DEGREE  = 27;

// E. Cross-category
inline constexpr double BETA1 = 0.002;   // V_risk * D_risk
inline constexpr double BETA2 = 0.1;     // V_risk * C_penalty
inline constexpr double BETA3 = 0.01;    // S_risk * T_negative

// F. Final score
inline constexpr double K_COMPLIANCE = 50.0;   // R_C = K * ((1 - C) + C_penalty)
inline constexpr double K_TREND      = 0.5;    // R_T = K * T_negative
inline constexpr double R_MAX        = 5000.0; // R_total at which Score hits 0
inline constexpr uint32_t SCORE_DEGREE = 27;   // 14..27 -> depth 6

// Normalised 0-100 scores for readability (same convention as Score: 100 = best).
// score = 100 * (1 - clip(x / MAX, 0, 1)), so MAX is the raw value at which you want
// the score to hit 0. These are display scales only; raw values are unchanged.
inline constexpr double NORM_V_RISK_MAX = 3000.0;   // V_risk
inline constexpr double NORM_V_ADJ_MAX  = 4000.0;   // V'
inline constexpr double NORM_D_RISK_MAX = 500.0;    // D_risk
inline constexpr double NORM_D_ADJ_MAX  = 500.0;    // D_adjusted
inline constexpr double NORM_CROSS_MAX  = 2500.0;   // R_cross
inline constexpr uint32_t NORM_DEGREE   = 27;       // 14..27 -> depth 6

// Recommendation flags (soft step: sigmoid, client thresholds at 0.5)
inline constexpr double    FLAG_STEEPNESS = 12.0;  // in units of the input range
inline constexpr uint32_t  FLAG_DEGREE    = 27;
inline constexpr size_t    NUM_FLAGS      = 5;

struct FlagSpec { double maxValue; double threshold; const char* text; };
inline const std::array<FlagSpec, NUM_FLAGS> FLAGS = {{
    { 4000.0, 1200.0, "Prioritize critical vulnerability remediation" },   // f1(R_V)
    {  400.0,  120.0, "Update vulnerable dependencies"                },   // f2(R_D)
    {  100.0,   25.0, "Improve CI/CD compliance"                      },   // f3(R_C)
    {  400.0,   80.0, "Rotate exposed credentials"                    },   // f4(R_S)
    { TREND_RANGE, 50.0, "Address deteriorating security trends"      },   // f5(T_negative)
}};

} // namespace cfg

// ---------------------------------------------------------------------------
// Provider output files: RESULTS_DIR / <dataset name> / <file>.bin
// (RESULTS_DIR is defined in common.h)
// ---------------------------------------------------------------------------

struct ResultSpec { const char* file; const char* label; };

// Scalars: the value is replicated in every slot, client reads slot 0.
inline const std::vector<ResultSpec> SCALAR_RESULTS = {
    { "v_risk",          "V_risk"            },
    { "v_risk_adjusted", "V_risk'"           },
    { "d_risk",          "D_risk"            },
    { "d_adjusted",      "D_adjusted"        },
    { "c_compliance",    "C_compliance"      },
    { "c_penalty",       "C_penalty"         },
    { "s_risk",          "S_risk"            },
    { "t_negative",      "T_negative"        },
    { "r_cross",         "R_cross"           },
    { "r_total",         "R_total"           },
    { "score",           "Score (0-100)"     },
    // Normalised 0-100 views (100 = best) of the raw numbers above
    { "v_risk_score",          "V_risk score"       },
    { "v_risk_adjusted_score", "V_risk' score"      },
    { "d_risk_score",          "D_risk score"       },
    { "d_adjusted_score",      "D_adjusted score"   },
    { "r_cross_score",         "R_cross score"      },
};

// Packed vectors: slot i (0..20) is the statistic of feature i across the four scans.
inline const std::vector<ResultSpec> TREND_RESULTS = {
    { "trend_ma",    "Moving average" },
    { "trend_ema",   "EMA"            },
    { "trend_delta", "Delta (V4-V1)"  },
    { "trend_slope", "Slope"          },
};

inline const char* FLAGS_FILE = "flags";   // packed: slot i = flag i

} // namespace schema