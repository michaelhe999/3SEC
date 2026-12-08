
import argparse
import copy
import json
import random
from pathlib import Path


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

TRENDS = ("positive", "negative", "neutral")

TREND_KEYS = [
    "critical_count",
    "high_count",
    "medium_count",
    "low_count",
    "exploitable_count",
    "exposed_count",
    "fixable_count",
    "vulnerable_dependencies",
    "unpatched_dependencies",
    "secret_count",
    "production_secret_count",
    "high_risk_secret_count",
    "ci_security_failures",
    "branch_protection_failures",
]


# ---------------------------------------------------------
# Utility functions
# ---------------------------------------------------------

def scaled_value(value, factor):
    return max(0, round(value * factor))


def random_factor(rng, bounds):
    return rng.uniform(*bounds)


def random_value(rng, bounds):
    return rng.randint(*bounds)


def enforce_trend(value, previous, baseline, trend):
    """Enforce monotonic trends without crossing the real baseline."""

    if baseline <= 0:
        return value

    if trend == "positive":
        # Historical values must decrease toward the real scan.
        value = min(value, previous - 1)
        return max(baseline + 1, value)

    if trend == "negative":
        # Historical values must increase toward the real scan.
        value = max(value, previous + 1)
        return min(baseline - 1, value)

    return value


# ---------------------------------------------------------
# Historical profiles
# ---------------------------------------------------------

def get_profiles(trend):

    if trend == "positive":
        return [
            {
                "severity": (1.40, 1.65),
                "dependencies": (1.35, 1.60),
                "secrets": (1.30, 1.55),
                "remediated": (1, 4),
                "policy_pass": (2, 4),
                "mandatory_fail": (3, 5),
                "ci_failures": (28, 38),
                "branch_failures": (2, 4),
            },
            {
                "severity": (1.20, 1.38),
                "dependencies": (1.18, 1.32),
                "secrets": (1.15, 1.28),
                "remediated": (4, 7),
                "policy_pass": (3, 5),
                "mandatory_fail": (2, 4),
                "ci_failures": (23, 27),
                "branch_failures": (1, 2),
            },
            {
                "severity": (1.05, 1.17),
                "dependencies": (1.05, 1.15),
                "secrets": (1.04, 1.13),
                "remediated": (7, 9),
                "policy_pass": (5, 6),
                "mandatory_fail": (1, 3),
                "ci_failures": (19, 22),
                "branch_failures": (1, 2),
            },
        ]

    if trend == "negative":
        return [
            {
                "severity": (0.45, 0.60),
                "dependencies": (0.45, 0.60),
                "secrets": (0.45, 0.60),
                "remediated": (19, 23),
                "policy_pass": (9, 11),
                "mandatory_fail": (0, 1),
                "ci_failures": (2, 6),
                "branch_failures": (0, 0),
            },
            {
                "severity": (0.62, 0.76),
                "dependencies": (0.62, 0.76),
                "secrets": (0.62, 0.76),
                "remediated": (14, 17),
                "policy_pass": (8, 9),
                "mandatory_fail": (1, 2),
                "ci_failures": (7, 10),
                "branch_failures": (0, 1),
            },
            {
                "severity": (0.80, 0.94),
                "dependencies": (0.80, 0.94),
                "secrets": (0.80, 0.94),
                "remediated": (11, 13),
                "policy_pass": (7, 7),
                "mandatory_fail": (2, 2),
                "ci_failures": (12, 17),
                "branch_failures": (0, 1),
            },
        ]

    if trend == "neutral":
        return [
            {
                "severity": (0.94, 1.06),
                "dependencies": (0.94, 1.06),
                "secrets": (0.94, 1.06),
                "remediated": (8, 12),
                "policy_pass": (5, 7),
                "mandatory_fail": (1, 3),
                "ci_failures": (16, 20),
                "branch_failures": (0, 1),
            },
            {
                "severity": (0.94, 1.06),
                "dependencies": (0.94, 1.06),
                "secrets": (0.94, 1.06),
                "remediated": (8, 12),
                "policy_pass": (5, 7),
                "mandatory_fail": (1, 3),
                "ci_failures": (16, 20),
                "branch_failures": (0, 1),
            },
            {
                "severity": (0.94, 1.06),
                "dependencies": (0.94, 1.06),
                "secrets": (0.94, 1.06),
                "remediated": (8, 12),
                "policy_pass": (5, 7),
                "mandatory_fail": (1, 3),
                "ci_failures": (16, 20),
                "branch_failures": (0, 1),
            },
        ]

    raise ValueError(f"Unknown trend: {trend}")


# ---------------------------------------------------------
# Scan generation
# ---------------------------------------------------------

def generate_scan(baseline, changes, rng):

    scan = copy.deepcopy(baseline)

    scan["commit"] = "HISTORICAL"

    scan["features"].update(changes)

    # Keep the feature vector consistent.
    scan["vector"] = [
        scan["features"][feature]
        for feature in scan["feature_order"]
    ]

    # Generate policy booleans consistent with pass/fail counts.
    policy_names = list(scan["policies"].keys())
    passed_count = scan["features"]["policy_pass_count"]

    passed_names = set(
        rng.sample(policy_names, passed_count)
    )

    scan["policies"] = {
        name: name in passed_names
        for name in policy_names
    }

    return scan


def generate_history(baseline, trend, rng):

    original = baseline["features"]
    profiles = get_profiles(trend)

    scans = []
    previous = None

    for profile in profiles:

        changes = {}

        # ---------------------------------------------
        # Vulnerability severity and exposure
        # ---------------------------------------------

        for severity in ("critical", "high", "medium", "low"):

            key = f"{severity}_count"

            factor = random_factor(rng, profile["severity"])

            changes[key] = scaled_value(original[key], factor)

        for key in (
            "exploitable_count",
            "exposed_count",
            "fixable_count",
        ):

            factor = random_factor(rng, profile["severity"])

            changes[key] = scaled_value(original[key], factor)

        # ---------------------------------------------
        # Dependency security
        # ---------------------------------------------

        for key in (
            "vulnerable_dependencies",
            "unpatched_dependencies",
        ):

            factor = random_factor(
                rng,
                profile["dependencies"]
            )

            changes[key] = scaled_value(original[key], factor)

        factor = random_factor(
            rng,
            profile["dependencies"]
        )

        changes["dependency_impact"] = round(
            min(1.0, original["dependency_impact"] * factor),
            4
        )

        # ---------------------------------------------
        # Secret detection
        # ---------------------------------------------

        for key in (
            "secret_count",
            "production_secret_count",
            "high_risk_secret_count",
        ):

            factor = random_factor(rng, profile["secrets"])

            changes[key] = scaled_value(original[key], factor)

        # ---------------------------------------------
        # Policy compliance
        # ---------------------------------------------

        policy_count = len(baseline["policies"])

        changes["policy_pass_count"] = min(
            random_value(rng, profile["policy_pass"]),
            policy_count
        )

        # Ensure pass + fail equals the total policy count.
        changes["policy_fail_count"] = (
            policy_count - changes["policy_pass_count"]
        )

        changes["mandatory_fail_count"] = min(
            random_value(rng, profile["mandatory_fail"]),
            changes["policy_fail_count"]
        )

        # ---------------------------------------------
        # Remediation
        # ---------------------------------------------

        changes["remediated_secret_count"] = min(
            random_value(rng, profile["remediated"]),
            changes["secret_count"]
        )

        # ---------------------------------------------
        # CI/CD security
        # ---------------------------------------------

        changes["ci_security_failures"] = random_value(
            rng,
            profile["ci_failures"]
        )

        changes["branch_protection_failures"] = random_value(
            rng,
            profile["branch_failures"]
        )

        # ---------------------------------------------
        # Enforce positive / negative trends
        # ---------------------------------------------

        if trend != "neutral" and previous is not None:

            for key in TREND_KEYS:

                if original[key] <= 0:
                    continue

                changes[key] = enforce_trend(
                    changes[key],
                    previous[key],
                    original[key],
                    trend
                )

        # ---------------------------------------------
        # Preserve logical relationships
        # ---------------------------------------------

        changes["production_secret_count"] = min(
            changes["production_secret_count"],
            changes["secret_count"]
        )

        changes["high_risk_secret_count"] = min(
            changes["high_risk_secret_count"],
            changes["production_secret_count"]
        )

        changes["fixable_count"] = min(
            changes["fixable_count"],
            changes["exposed_count"]
        )

        changes["remediated_secret_count"] = min(
            changes["remediated_secret_count"],
            changes["secret_count"]
        )

        # Keep remediation direction consistent.
        if previous is not None:

            if trend == "positive":

                changes["remediated_secret_count"] = max(
                    changes["remediated_secret_count"],
                    previous["remediated_secret_count"] + 1
                )

            elif trend == "negative":

                changes["remediated_secret_count"] = min(
                    changes["remediated_secret_count"],
                    previous["remediated_secret_count"] - 1
                )

        # Ensure remediation does not exceed detected secrets.
        changes["remediated_secret_count"] = min(
            changes["remediated_secret_count"],
            changes["secret_count"]
        )

        # Generate scan.
        scan = generate_scan(baseline, changes, rng)

        scans.append(scan)
        previous = changes

    return scans


# ---------------------------------------------------------
# Output generation
# ---------------------------------------------------------

def save_history(baseline, trend, output_dir, rng):

    historical_scans = generate_history(
        baseline,
        trend,
        rng
    )

    # The real scan is always the newest scan.
    all_scans = historical_scans + [
        copy.deepcopy(baseline)
    ]

    trend_dir = output_dir / trend
    trend_dir.mkdir(parents=True, exist_ok=True)

    # Save individual historical scans.
    for index, scan in enumerate(historical_scans, start=1):

        path = trend_dir / f"scan_{index}.json"

        with path.open("w") as f:
            json.dump(scan, f, indent=2)

        print(f"Created: {path}")

    # Generate combined dataset.
    combined = {
        "schema_version": baseline["schema_version"],
        "suite_version": baseline["suite_version"],
        "repo": baseline["repo"],
        "history_order": "oldest_to_newest",
        "scans": all_scans,
    }

    combined_path = output_dir / f"{trend}_combined.json"

    with combined_path.open("w") as f:
        json.dump(combined, f, indent=2)

    print(f"Created: {combined_path}")


# ---------------------------------------------------------
# Main
# ---------------------------------------------------------

def main():

    parser = argparse.ArgumentParser(
        description="Generate synthetic historical security scans."
    )

    parser.add_argument(
        "input",
        help="Path to the existing security scan JSON"
    )

    parser.add_argument(
        "output",
        nargs="?",
        default="historical_scans",
        help="Output directory"
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Optional random seed for reproducible datasets"
    )

    args = parser.parse_args()

    rng = random.Random(args.seed)

    input_path = Path(args.input)
    output_dir = Path(args.output)

    with input_path.open() as f:
        baseline = json.load(f)

    # Validate basic schema.
    required = [
        "schema_version",
        "suite_version",
        "repo",
        "commit",
        "feature_order",
        "features",
        "vector",
        "policies",
    ]

    for key in required:
        if key not in baseline:
            raise ValueError(f"Missing required scan field: {key}")

    # Generate all three scenarios.
    for trend in TRENDS:

        print(f"\nGenerating {trend} trend...")

        save_history(
            baseline,
            trend,
            output_dir,
            rng
        )

    print("\nGeneration complete!")
    print("Generated:")
    print("- 3 positive historical scans")
    print("- 3 negative historical scans")
    print("- 3 neutral historical scans")
    print("- 3 combined datasets (4 scans each)")


if __name__ == "__main__":
    main()
