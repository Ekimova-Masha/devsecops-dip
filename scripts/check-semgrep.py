
import json
import sys
from pathlib import Path


BLOCKING_LEVELS = {"HIGH", "CRITICAL"}


def normalize_level(value):
    """Convert security-severity into a standard security level."""
    if value is None:
        return None

    text = str(value).strip().upper()

    # Named security categories
    if text in {"HIGH", "CRITICAL", "MEDIUM", "LOW"}:
        return text

    # Numeric CVSS-like score
    try:
        score = float(text)
    except (ValueError, TypeError):
        return None

    if 9.0 <= score <= 10.0:
        return "CRITICAL"
    elif 7.0 <= score < 9.0:
        return "HIGH"
    elif 4.0 <= score < 7.0:
        return "MEDIUM"
    elif 0.1 <= score < 4.0:
        return "LOW"

    return None


def get_finding_level(result):
    """
    Read only security-severity from Semgrep rule metadata.
    Ordinary severity must not influence blocking decisions.
    """
    extra = result.get("extra") or {}
    metadata = extra.get("metadata") or {}

    if not isinstance(metadata, dict):
        return None

    value = metadata.get("security-severity")

    if value is None:
        value = metadata.get("security_severity")

    return normalize_level(value)


def main():
    if len(sys.argv) != 2:
        print(
            "Usage: python check-semgrep.py <report.json>",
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
        print("ERROR: Invalid report format: expected a JSON object.")
        return 2

    results = report.get("results")

    if not isinstance(results, list):
        print("ERROR: Invalid report format: 'results' must be a list.")
        return 2

    blocking_findings = []
    unknown_findings = []

    for finding in results:
        if not isinstance(finding, dict):
            print("ERROR: Invalid finding entry in report.")
            return 2

        level = get_finding_level(finding)

        if level in BLOCKING_LEVELS:
            blocking_findings.append((finding, level))
        elif level is None:
            unknown_findings.append(finding)

    print("=" * 60)
    print("SEMGREP SECURITY REPORT")
    print("=" * 60)
    print(f"Total findings: {len(results)}")
    print(f"Blocking findings: {len(blocking_findings)}")
    print(f"Findings with unknown severity: {len(unknown_findings)}")

    if unknown_findings:
        print("\nWARNING: Findings without recognized security-severity:")

        for finding in unknown_findings:
            check_id = finding.get("check_id", "Unknown rule")
            path = finding.get("path", "Unknown path")

            print(f"  UNKNOWN: {check_id} | {path}")

    if blocking_findings:
        print("\nBLOCKING VULNERABILITIES:")

        for finding, level in blocking_findings:
            check_id = finding.get("check_id", "Unknown rule")
            path = finding.get("path", "Unknown path")
            start = finding.get("start") or {}
            line = start.get("line", "?")

            print(f"\n[{level}] {check_id}")
            print(f"  File: {path}")
            print(f"  Line: {line}")

        print("\nRESULT: PIPELINE BLOCKED")
        return 1

    print("\nRESULT: NO BLOCKING VULNERABILITIES")
    return 0


if __name__ == "__main__":
    sys.exit(main())

