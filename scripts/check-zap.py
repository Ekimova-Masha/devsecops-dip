
import json
import sys
from pathlib import Path

BLOCKING_RISKS = {"3", "2"}

RISK_NAMES = {
    "3": "HIGH",
    "2": "MEDIUM",
    "1": "LOW",
    "0": "INFORMATIONAL",
}

def main():
    if len(sys.argv) != 2:
        print(
            "Usage: python check-zap.py <report.json>",
            file=sys.stderr,
        )
        return 2

    report_path = Path(sys.argv[1])

    if not report_path.is_file():
        print(f"ERROR: Report not found: {report_path}")
        return 2

    try:
        with report_path.open(encoding="utf-8") as file:
            report = json.load(file)

    except (json.JSONDecodeError, OSError) as error:
        print(f"ERROR: Cannot read report: {error}")
        return 2

    if not isinstance(report, dict):
        print("ERROR: Invalid ZAP report structure")
        return 2

    sites = report.get("site")

    if not isinstance(sites, list):
        print("ERROR: Missing or invalid 'site' field")
        return 2

    counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFORMATIONAL": 0,
        "UNKNOWN": 0,
    }

    blocking_found = False

    for site in sites:

        if not isinstance(site, dict):
            print("ERROR: Invalid site entry")
            return 2

        alerts = site.get("alerts", [])

        if not isinstance(alerts, list):
            print("ERROR: Invalid alerts structure")
            return 2

        for alert in alerts:

            if not isinstance(alert, dict):
                print("ERROR: Invalid alert entry")
                return 2

            riskcode = alert.get("riskcode")

            if riskcode is None:
                risk = "UNKNOWN"
            else:
                risk = RISK_NAMES.get(
                    str(riskcode).strip(),
                    "UNKNOWN"
                )

            counts[risk] += 1

            if risk in {"HIGH", "MEDIUM"}:
                blocking_found = True

            if risk == "UNKNOWN":
                print(
                    "WARNING: Alert has missing or unknown riskcode:",
                    alert.get("alert", "Unnamed alert")
                )

    total = sum(counts.values())

    print(f"\nTotal alerts: {total}")

    for risk, count in counts.items():
        print(f"{risk}: {count}")

    if blocking_found:
        print("\nRESULT: PIPELINE BLOCKED")
        return 1

    print("\nRESULT: NO BLOCKING ALERTS")
    return 0

if __name__ == "__main__":
    sys.exit(main())