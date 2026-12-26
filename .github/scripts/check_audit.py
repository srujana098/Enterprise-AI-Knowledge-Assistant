"""Check pip-audit JSON against the installed application package inventory."""
import json
import re
import sys
from pathlib import Path


def check_report(expected, report, status):
    rows = report.get("dependencies") if isinstance(report, dict) else None
    if not isinstance(expected, dict) or not expected or not isinstance(rows, list):
        raise ValueError("Missing package inventory or dependency report")

    observed = {}
    findings = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str):
            raise ValueError("Invalid dependency entry")
        name = re.sub(r"[-_.]+", "-", row["name"]).lower()
        if "skip_reason" in row:
            raise ValueError(f"Dependency skipped: {name}")
        if name in observed or not name or not isinstance(row.get("version"), str):
            raise ValueError(f"Duplicate or invalid package: {name}")
        observed[name] = row["version"]
        vulnerabilities = row.get("vulns")
        if not isinstance(vulnerabilities, list):
            raise ValueError(f"Missing or invalid vulnerability list: {name}")
        for finding in vulnerabilities:
            if not isinstance(finding, dict) or not isinstance(finding.get("id"), str) or not finding["id"]:
                raise ValueError(f"Invalid vulnerability entry: {name}")
            findings.append((name, finding["id"]))

    if observed != expected:
        raise ValueError("Audited packages or versions differ from the runtime inventory")
    print(f"Expected {len(expected)}, audited {len(observed)}, skipped 0, findings {findings}")
    if findings or status != 0:
        raise ValueError(f"Dependency audit failed with {len(findings)} findings and scanner exit {status}")


if __name__ == "__main__":
    try:
        check_report(
            json.loads(Path(sys.argv[1]).read_text()),
            json.loads(Path(sys.argv[2]).read_text()),
            int(sys.argv[3]),
        )
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error
