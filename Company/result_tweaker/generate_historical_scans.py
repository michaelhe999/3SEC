
import argparse
import copy
import json
import random
from pathlib import Path


def scaled_value(value, factor):
    return max(0, round(value * factor))


def generate_scan(baseline, changes, rng):
    """Create a synthetic historical scan."""
    scan = copy.deepcopy(baseline)
    scan["commit"] = "HISTORICAL"

    for feature, value in changes.items():
        scan["features"][feature] = value

    # Rebuild feature vector in the original feature order.
    scan["vector"] = [
        scan["features"][feature]
        for feature in scan["feature_order"]
    ]

    # Make policy results agree with the pass/fail counts.
    policy_names = list(scan["policies"].keys())
    passed = scan["features"]["policy_pass_count"]

    passed_names = set(rng.sample(policy_names, passed))

    scan["policies"] = {
        name: name in passed_names
        for name in policy_names
    }

    return scan


def generate_history(baseline, trend, rng):
    """
    Generate three synthetic scans, ordered oldest to newest.
    The real baseline scan is appended separately.
    """
    original = baseline["features"]

    if trend == "positive":
        # Each successive scan has fewer vulnerabilities.
        profiles = [
            {
                "severity": (1.40, 1.65),
                "dependencies": (1.35, 1.60),
                "secrets": (1.30, 1.55),
                "remediated": (0, 4),
                "policy_pass": (2, 4),
                "policy_fail": (8, 10),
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
                "policy_fail": (7, 8),
                "mandatory_fail": (2, 4),
                "ci_failures": (23, 27),
                "branch_failures": (1, 2),
            },
            {
                "severity": (1.05, 1.17),
                "dependencies": (1.05, 1.15),
                "secrets": (1.04, 1.13),
                "remediated": (7, 9),
                "policy_pass": (5, 5),
                "policy_fail": (6, 7),
                "mandatory_fail": (2, 3),
                "ci_failures": (19, 22),
                "branch_failures": (0, 1),
            },
        ]

    elif trend == "negative":
        # Each successive scan has more vulnerabilities.
        profiles = [
            {
                "severity": (0.45, 0.60),
                "dependencies": (0.45, 0.60),
                "secrets": (0.45, 0.60),
                "remediated": (17, 23),
                "policy_pass": (10, 11),
                "policy_fail": (1, 2),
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
                "policy_fail": (3, 4),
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
                "policy_fail": (5, 5),
                "mandatory_fail": (2, 2),
                "ci_failures": (12, 17),
                "branch_failures": (0, 1),
            },
        ]

    else:
        raise ValueError(f"Unknown trend: {trend}")

    scans = []
    previous = None

    for profile in profiles:
        changes = {}

        # Severity and exposure metrics.
        for severity in ("critical", "high", "medium", "low"):
            key = f"{severity}_count"
            factor = rng.uniform(*profile["severity"])
            changes[key] = scaled_value(original[key], factor)

        for key in (
            "exploitable_count",
            "exposed_count",
            "fixable_count",
        ):
            factor = rng.uniform(*profile["severity"])
            changes[key] = scaled_value(original[key], factor)

        # Dependency metrics.
        for key in (
            "vulnerable_dependencies",
            "unpatched_dependencies",
        ):
            factor = rng.uniform(*profile["dependencies"])
            changes[key] = scaled_value(original[key], factor)

        factor = rng.uniform(*profile["dependencies"])
        changes["dependency_impact"] = round(
            min(1.0, original["dependency_impact"] * factor),
            4
        )

        # Secret metrics.
        for key in (
            "secret_count",
            "production_secret_count",
            "high_risk_secret_count",
        ):
            factor = rng.uniform(*profile["secrets"])
            changes[key] = scaled_value(original[key], factor)

        # Keep secret counts logically consistent.
        changes["production_secret_count"] = min(
            changes["production_secret_count"],
            changes["secret_count"]
        )

        changes["high_risk_secret_count"] = min(
            changes["high_risk_secret_count"],
            changes["production_secret_count"]
        )

        changes["remediated_secret_count"] = min(
            rng.randint(*profile["remediated"]),
            changes["secret_count"]
        )

        # Policy compliance.
        changes["policy_pass_count"] = rng.randint(
            *profile["policy_pass"]
        )
        changes["policy_fail_count"] = rng.randint(
            *profile["policy_fail"]
        )
        changes["mandatory_fail_count"] = min(
            rng.randint(*profile["mandatory_fail"]),
            changes["policy_fail_count"]
        )

        # Branch protection and CI/CD.
        changes["branch_protection_failures"] = rng.randint(
            *profile["branch_failures"]
        )
        changes["ci_security_failures"] = rng.randint(
            *profile["ci_failures"]
        )

        # Ensure vulnerability counts move consistently over time.
        # This avoids random values accidentally reversing the trend.
        trend_keys = [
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

        for key in trend_keys:
            current = changes[key]

            if previous is not None:
                if trend == "positive":
                    if original[key] > 0:
                        current = min(current, previous[key] - 1)
                        current = max(0, current)
                else:
                    if original[key] > 0:
                        current = max(current, previous[key] + 1)

            changes[key] = current

        # Preserve logical relationships after trend adjustments.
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

        # Remediated secrets increase in the positive scenario
        # and decrease in the negative scenario.
        if previous is not None:
            if trend == "positive":
                changes["remediated_secret_count"] = max(
                    changes["remediated_secret_count"],
                    previous["remediated_secret_count"] + 1
                )
            else:
                changes["remediated_secret_count"] = min(
                    changes["remediated_secret_count"],
                    previous["remediated_secret_count"] - 1
                )

        changes["remediated_secret_count"] = min(
            changes["remediated_secret_count"],
            changes["secret_count"]
        )

        scan = generate_scan(baseline, changes, rng)

        scans.append(scan)
        previous = changes

    return scans


def save_history(baseline, trend, output_dir, rng):
    historical_scans = generate_history(baseline, trend, rng)

    # Append the real scan last, without modifying it.
    all_scans = historical_scans + [copy.deepcopy(baseline)]

    trend_dir = output_dir / trend
    trend_dir.mkdir(parents=True, exist_ok=True)

    # Save the three individual historical scans.
    for index, scan in enumerate(historical_scans, start=1):
        path = trend_dir / f"scan_{index}.json"

        with path.open("w") as f:
            json.dump(scan, f, indent=2)

        print(f"Created: {path}")

    # Combined dataset containing all four scans.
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

    return all_scans


def main():
    parser = argparse.ArgumentParser(
        description="Generate synthetic historical security scans."
    )

    parser.add_argument("input", help="Path to existing scan JSON")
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

    save_history(baseline, "positive", output_dir, rng)
    save_history(baseline, "negative", output_dir, rng)

    print("\nSuccessfully generated:")
    print("- 3 positive historical scans")
    print("- 3 negative historical scans")
    print("- 1 positive combined dataset (4 scans)")
    print("- 1 negative combined dataset (4 scans)")


if __name__ == "__main__":
    main()
