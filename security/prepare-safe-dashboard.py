#!/usr/bin/env python3
"""Add privacy-safe AWS Bedrock metrics to the existing project dashboard."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys

REGION = "us-east-1"
NAME = "EnterpriseAI-Bedrock-Monitoring"
BACKUP = Path.home() / "enterprise-ai-dashboard-backup.json"
NAMESPACE = "AWS/Bedrock"


def aws(service, operation, *args):
    result = subprocess.run(
        ["aws", service, operation, *args, "--region", REGION,
         "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True,
    )
    if result.returncode:
        raise RuntimeError(f"{service} {operation} failed. Review before continuing.")
    return json.loads(result.stdout)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def get_dashboard():
    response = aws("cloudwatch", "get-dashboard", "--dashboard-name", NAME)
    return json.loads(response["DashboardBody"])


def statistics(metric, stat):
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=14)
    result = aws("cloudwatch", "get-metric-statistics", "--namespace", NAMESPACE,
                 "--metric-name", metric, "--statistics", stat,
                 "--start-time", start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                 "--end-time", end.strftime("%Y-%m-%dT%H:%M:%SZ"),
                 "--period", "3600")
    return result.get("Datapoints", [])


def metric_widget(title, metrics, stat, x, y):
    return {
        "type": "metric", "x": x, "y": y, "width": 8, "height": 6,
        "properties": {
            "metrics": [[NAMESPACE, metric] for metric in metrics],
            "view": "timeSeries", "stacked": False, "region": REGION,
            "period": 300, "stat": stat, "title": title,
        },
    }


def desired_dashboard(baseline):
    widgets = baseline["widgets"]
    require(len([w for w in widgets if w.get("type") == "log"]) == 1,
            "Expected the original single log-query widget.")
    require(not any(w.get("type") == "metric" for w in widgets),
            "The dashboard backup already has metric widgets. Review before proceeding.")
    y = max((int(w.get("y", 0)) + int(w.get("height", 6)) for w in widgets), default=0)
    new_widgets = [
        metric_widget("Bedrock requests - region-wide", ["Invocations"], "Sum", 0, y),
        metric_widget("Bedrock latency (milliseconds) - region-wide",
                      ["InvocationLatency"], "Average", 8, y),
        metric_widget("Bedrock errors and throttles - region-wide",
                      ["InvocationClientErrors", "InvocationServerErrors", "InvocationThrottles"],
                      "Sum", 16, y),
    ]
    return {**baseline, "widgets": widgets + new_widgets}


def put_dashboard(body):
    return aws("cloudwatch", "put-dashboard", "--dashboard-name", NAME,
               "--dashboard-body", json.dumps(body, separators=(",", ":")))


def main():
    require(sys.argv[1:] in ([], ["--apply"]), "Use no arguments for preview or --apply to update.")
    apply = sys.argv[1:] == ["--apply"]
    require(BACKUP.is_file(), "Run the dependency review to save the original dashboard first.")
    baseline = json.loads(BACKUP.read_text(encoding="utf-8"))
    desired = desired_dashboard(baseline)
    current = get_dashboard()
    require(current in (baseline, desired), "Dashboard changed since backup. Stop and review.")
    print("Existing dashboard backup matches the expected starting state.", flush=True)

    # These are existing AWS service metrics. No model calls or custom metric
    # creation are needed. No dimensions means account/region totals, not
    # project-specific counts. No prompts, answers or log events are read.
    invocations = statistics("Invocations", "Sum")
    latency = statistics("InvocationLatency", "Average")
    print("Invocation metric datapoints (last 14 days):", len(invocations))
    print("Latency metric datapoints (last 14 days):", len(latency))
    require(any(point.get("Sum", 0) > 0 for point in invocations) and bool(latency),
            "Historical request or latency data is missing. No dashboard change made.")

    if current == desired:
        print("The intended metric widgets already exist.")
    elif not apply:
        print("Preview passed. The original dashboard is unchanged.")
        print("Run with --apply to add three metric widgets to the existing dashboard.")
        return
    else:
        require(get_dashboard() == baseline, "Dashboard changed during review. Stop.")
        result = put_dashboard(desired)
        after = get_dashboard()
        if result.get("DashboardValidationMessages"):
            if after == desired:
                rollback = put_dashboard(baseline)
                require(not rollback.get("DashboardValidationMessages")
                        and get_dashboard() == baseline,
                        "Dashboard validation reported issues; rollback needs review.")
                raise RuntimeError("Dashboard validation reported issues; original dashboard restored.")
            raise RuntimeError("Dashboard validation returned issues; review current dashboard.")
        require(after == desired, "Dashboard readback differs from expected configuration.")
        print("CloudWatch accepted the update without validation messages.")

    verified = get_dashboard()
    require(verified == desired, "Dashboard verification failed.")
    print("Verified: original log widget preserved; 3 metric widgets added.")
    print("Regional AWS runtime metrics have historical data.")
    print("No new dashboard, custom metrics, alarms or model calls were created.")
    print("Text invocation logging was NOT changed. Privacy-safe dashboard is ready for review.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, KeyError, ValueError, OSError) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        sys.exit(1)
