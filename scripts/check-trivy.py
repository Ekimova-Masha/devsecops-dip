import json
import sys
from pathlib import Path


BLOCKING_LEVELS = {"HIGH", "CRITICAL"}
VALID_LEVELS = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}


def normalize_severity(value):
    """Normalize Trivy severity."""
    if value is None:
        return "UNKNOWN"

    severity = str(value).strip().upper()

    if severity in VALID_LEVELS:
        return severity

    return "UNKNOWN"


def main():
    if len(sys.argv) != 2:
        print(
            "Usage: python check-trivy.py <report.json>",
            file=sys.stderr,
        )
        return 2

    report_path = Path(sys.argv[1])

    if not report_path.is_file():
        print(f"ERROR: Report not found: {report_path}")
        return 2

    try:
        with report_path.open("r", encoding="utf-8") as file:
            report = json.load(file)
    except (OSError, json.JSONDecodeError) as error:
        print(f"ERROR: Cannot read valid JSON report: {error}")
        return 2

    if not isinstance(report, dict):
        print("ERROR: Invalid Trivy report format.")
        return 2

    results = report.get("Results")

    if results is None:
        results = []

    if not isinstance(results, list):
        print("ERROR: 'Results' must be a list.")
        return 2

    total_findings = 0
    severity_counts = {
        level: 0 for level in VALID_LEVELS
    }

    blocking_findings = []
    unknown_findings = []

    for result in results:
        if not isinstance(result, dict):
            print("ERROR: Invalid entry in Results.")
            return 2

        vulnerabilities = result.get("Vulnerabilities") or []

        if not isinstance(vulnerabilities, list):
            print("ERROR: 'Vulnerabilities' must be a list.")
            return 2

        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                print("ERROR: Invalid vulnerability entry.")
                return 2

            severity = normalize_severity(
                vulnerability.get("Severity")
            )

            total_findings += 1
            severity_counts[severity] += 1

            if severity in BLOCKING_LEVELS:
                blocking_findings.append(
                    (vulnerability, severity, result)
                )

            elif severity == "UNKNOWN":
                unknown_findings.append(
                    (vulnerability, result)
                )

    print("=" * 60)
    print("TRIVY SCA SECURITY REPORT")
    print("=" * 60)

    print(f"Total vulnerabilities: {total_findings}")

    for level in (
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "UNKNOWN",
    ):
        print(f"{level}: {severity_counts[level]}")

    if unknown_findings:
        print("\nWARNING: Vulnerabilities with UNKNOWN severity:")

        for vulnerability, result in unknown_findings:
            vuln_id = vulnerability.get(
                "VulnerabilityID", "Unknown ID"
            )
            package = vulnerability.get(
                "PkgName", "Unknown package"
            )
            target = result.get("Target", "Unknown target")

            print(
                f"  UNKNOWN: {vuln_id} | "
                f"Package: {package} | Target: {target}"
            )

    if blocking_findings:
        print("\nBLOCKING VULNERABILITIES:")

        for vulnerability, severity, result in blocking_findings:
            vuln_id = vulnerability.get(
                "VulnerabilityID", "Unknown ID"
            )
            package = vulnerability.get(
                "PkgName", "Unknown package"
            )
            target = result.get("Target", "Unknown target")
            installed_version = vulnerability.get(
                "InstalledVersion", "Unknown"
            )

            print(f"\n[{severity}] {vuln_id}")
            print(f"  Package: {package}")
            print(f"  Installed version: {installed_version}")
            print(f"  Target: {target}")

        print("\nRESULT: PIPELINE BLOCKED")
        return 1

    print("\nRESULT: NO BLOCKING VULNERABILITIES")
    return 0


if __name__ == "__main__":
    sys.exit(main())
