#!/usr/bin/env python3
"""Check possible logging dependencies before changing a shared AWS setting."""
import json
import os
from pathlib import Path
import subprocess
import sys

REGION = "us-east-1"
DASHBOARD = "EnterpriseAI-Bedrock-Monitoring"
KB = "enterprise-ai-knowledge-base"


def aws(service, operation, *args):
    result = subprocess.run(
        ["aws", service, operation, *args, "--region", REGION,
         "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True,
    )
    if result.returncode:
        raise RuntimeError(f"{service} {operation} failed; audit incomplete.")
    return json.loads(result.stdout)


def backup_dashboard(body):
    path = Path.home() / "enterprise-ai-dashboard-backup.json"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print("Existing private dashboard backup preserved.")
    else:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(body, f, indent=2)
            f.write("\n")
        print("Private project dashboard backup saved.")


def main():
    print("Stage 3.3 dependency review: read-only AWS calls.", flush=True)
    config = aws("bedrock", "get-model-invocation-logging-configuration").get("loggingConfig") or {}
    print("Text logging enabled:", bool(config.get("textDataDeliveryEnabled")))
    if not config.get("textDataDeliveryEnabled"):
        raise RuntimeError("Text logging is already off. Review the change before proceeding.")
    group = (config.get("cloudWatchConfig") or {}).get("logGroupName")
    if not group:
        raise RuntimeError("Expected CloudWatch destination was not found.")

    groups = aws("logs", "describe-log-groups", "--log-group-name-prefix", group)["logGroups"]
    exact = [item for item in groups if item["logGroupName"] == group]
    if len(exact) != 1:
        raise RuntimeError("Expected exactly one log group.")
    print("Log metric filters:", exact[0].get("metricFilterCount", "Unknown"))
    subscriptions = aws("logs", "describe-subscription-filters", "--log-group-name", group)
    print("Log subscription filters:", len(subscriptions["subscriptionFilters"]))

    dashboards = aws("cloudwatch", "list-dashboards")["DashboardEntries"]
    names = [item["DashboardName"] for item in dashboards]
    print("Dashboards in account:", len(names))
    if len(names) > 30:
        raise RuntimeError("More than 30 dashboards; review separately before changing logging.")
    if DASHBOARD not in names:
        raise RuntimeError("Project dashboard not found.")
    project_logs = project_direct = project_metrics = other_direct = other_uncertain = 0
    for name in names:
        body = json.loads(aws("cloudwatch", "get-dashboard",
                              "--dashboard-name", name)["DashboardBody"])
        if name == DASHBOARD:
            backup_dashboard(body)
        for widget in body.get("widgets", []):
            if widget.get("type") == "metric" and name == DASHBOARD:
                project_metrics += 1
            if widget.get("type") != "log":
                continue
            properties = widget.get("properties") or {}
            # A direct match is evidence of a possible dependency, not proof
            # that any query has been used. Prefix queries and region variables
            # may not be resolvable, so other ambiguous widgets are counted.
            query = json.dumps(properties, sort_keys=True)
            direct = group in query and properties.get("region", REGION) == REGION
            if name == DASHBOARD:
                project_logs += 1
                project_direct += int(direct)
            elif direct:
                other_direct += 1
            else:
                other_uncertain += 1
    print("Project log-query widgets:", project_logs)
    print("Project widgets referencing configured log group:", project_direct)
    print("Project metric widgets:", project_metrics)
    print("Other dashboard widgets referencing configured log group:", other_direct)
    print("Other log widgets requiring manual dependency review:", other_uncertain)

    knowledge_bases = aws("bedrock-agent", "list-knowledge-bases")["knowledgeBaseSummaries"]
    print("Other Knowledge Bases in region:", sum(k["name"] != KB for k in knowledge_bases))
    print("Bedrock agents in region:", len(aws("bedrock-agent", "list-agents")["agentSummaries"]))
    print("Bedrock flows in region:", len(aws("bedrock-agent", "list-flows")["flowSummaries"]))

    # Recent model metric definitions indicate model activity, not which
    # applications rely on logs. Missing metrics do not prove inactivity.
    metrics = aws("cloudwatch", "list-metrics", "--namespace", "AWS/Bedrock",
                  "--metric-name", "Invocations")["Metrics"]
    print("Recent Bedrock invocation metric series:", len(metrics))
    print("Audit complete: no AWS settings changed; no log contents read.")
    print("Important: these checks cannot prove that no other workload depends on raw logs.")
    print("Review the results before changing regional text logging.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, KeyError, ValueError, OSError) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        sys.exit(1)
