#!/usr/bin/env python3
"""Review model invocation logging and save a private configuration backup."""
import json
import os
from pathlib import Path
import subprocess
import sys

REGION = "us-east-1"


def aws(service, operation, *args):
    result = subprocess.run(
        ["aws", service, operation, *args, "--region", REGION,
         "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True,
    )
    if result.returncode:
        raise RuntimeError(f"{service} {operation} failed. Check access.")
    return json.loads(result.stdout)


def main():
    print("Read-only logging review. No log contents will be read.", flush=True)
    config = aws("bedrock", "get-model-invocation-logging-configuration").get("loggingConfig")
    if not config:
        print("No model invocation logging configuration exists.")
        return

    # Keep the original configuration for rollback. Never overwrite an existing backup.
    path = Path.home() / "enterprise-ai-invocation-logging-backup.json"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print("Existing private logging backup preserved.")
    else:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
            f.write("\n")
        print("Private logging configuration backup saved.")

    for key, value in sorted(config.items()):
        if key.endswith("DataDeliveryEnabled"):
            print(f"{key}: {value}")
    cloudwatch = config.get("cloudWatchConfig") or {}
    print("CloudWatch destination configured:", bool(cloudwatch))
    print("Direct S3 destination configured:", bool(config.get("s3Config")))
    print("Large-data S3 destination configured:",
          bool(cloudwatch.get("largeDataDeliveryS3Config")))

    if cloudwatch:
        name = cloudwatch["logGroupName"]
        result = aws("logs", "describe-log-groups", "--log-group-name-prefix", name)
        groups = [g for g in result["logGroups"] if g["logGroupName"] == name]
        if len(groups) != 1:
            raise RuntimeError("Expected one configured CloudWatch log group.")
        group = groups[0]
        retention = group.get("retentionInDays")
        print("Retention:", f"{retention} days" if retention is not None else "Never expires")
        print("Stored bytes:", group.get("storedBytes", "Unknown"))
        print("Customer KMS key configured:", bool(group.get("kmsKeyId")))
        print("Log metric filter count:", group.get("metricFilterCount", "Unknown"))
        subscriptions = aws("logs", "describe-subscription-filters", "--log-group-name", name)
        print("Log subscription filter count:", len(subscriptions["subscriptionFilters"]))

        # Check for widgets that may depend on raw logs without printing queries.
        dashboard = aws("cloudwatch", "get-dashboard",
                        "--dashboard-name", "EnterpriseAI-Bedrock-Monitoring")
        widgets = json.loads(dashboard["DashboardBody"]).get("widgets", [])
        print("Existing dashboard log-query widgets:",
              sum(widget.get("type") == "log" for widget in widgets))
        print("Existing dashboard metric widgets:",
              sum(widget.get("type") == "metric" for widget in widgets))

    print("No AWS logging settings or existing log records were changed.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, KeyError, ValueError, OSError) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        sys.exit(1)
