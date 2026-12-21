#!/usr/bin/env python3
"""Turn off raw text delivery only after verifying backups and safe monitoring."""
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import time

REGION = "us-east-1"
NAME = "EnterpriseAI-Bedrock-Monitoring"
HOME = Path.home()
LOG_BACKUP = HOME / "enterprise-ai-invocation-logging-backup.json"
DASH_BACKUP = HOME / "enterprise-ai-dashboard-backup.json"
HELPER = HOME / "prepare-safe-dashboard.py"
HELPER_SHA256 = "efe9b6b76bdf422f756db3725a44a78a60877e85598f0fcbfdb99ac83b2f21eb"


def aws(service, operation, *args):
    result = subprocess.run(
        ["aws", service, operation, *args, "--region", REGION,
         "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True,
    )
    if result.returncode:
        code = re.search(r"An error occurred \(([A-Za-z0-9_]+)\)", result.stderr)
        detail = code.group(1) if code else "CLI error"
        raise RuntimeError(f"{service} {operation} failed ({detail}); review current settings.")
    return json.loads(result.stdout) if result.stdout.strip() else {}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def config():
    return aws("bedrock", "get-model-invocation-logging-configuration").get("loggingConfig") or {}


def dashboard():
    return json.loads(aws("cloudwatch", "get-dashboard",
                          "--dashboard-name", NAME)["DashboardBody"])


def log_group_settings(name):
    items = aws("logs", "describe-log-groups", "--log-group-name-prefix", name)["logGroups"]
    matches = [item for item in items if item["logGroupName"] == name]
    require(len(matches) == 1, "Original CloudWatch log group not found.")
    return {key: matches[0].get(key) for key in ("retentionInDays", "kmsKeyId", "metricFilterCount")}


def main():
    require(sys.argv[1:] in ([], ["--approve-disable-text"]),
            "Use no arguments to preview, or --approve-disable-text to make the approved change.")
    apply = sys.argv[1:] == ["--approve-disable-text"]
    require(LOG_BACKUP.is_file() and DASH_BACKUP.is_file(), "Private backups are missing.")
    require(HELPER.is_file() and hashlib.sha256(HELPER.read_bytes()).hexdigest() == HELPER_SHA256,
            "The original tested dashboard helper is missing or changed.")
    helper = runpy.run_path(str(HELPER))
    original = json.loads(LOG_BACKUP.read_text(encoding="utf-8"))
    require(original.get("textDataDeliveryEnabled") is True, "Unexpected original logging settings.")
    for kind in ("audio", "embedding", "image", "video"):
        require(original.get(kind + "DataDeliveryEnabled") is False,
                f"Unexpected {kind} logging configuration; stop and review.")
    cloudwatch = original.get("cloudWatchConfig") or {}
    require(bool(cloudwatch.get("logGroupName")) and not original.get("s3Config")
            and not cloudwatch.get("largeDataDeliveryS3Config"),
            "Logging destinations changed or differ from the audit.")
    desired = {**original, "textDataDeliveryEnabled": False}

    before = config()
    require(before in (original, desired), "Regional logging configuration changed since backup.")
    expected_dashboard = helper["desired_dashboard"](json.loads(DASH_BACKUP.read_text(encoding="utf-8")))
    require(dashboard() == expected_dashboard, "The verified replacement dashboard changed.")
    group = cloudwatch["logGroupName"]
    group_before = log_group_settings(group)
    require(group_before["retentionInDays"] == 14 and group_before["metricFilterCount"] == 0,
            "Log retention or metric filters changed since audit.")
    subscriptions = aws("logs", "describe-subscription-filters", "--log-group-name", group)
    require(len(subscriptions["subscriptionFilters"]) == 0, "A log subscription was added. Stop and review.")
    print("Backup, safe dashboard, and log destination checks passed.", flush=True)
    print("Scope: all supported model calls in this AWS account, us-east-1.", flush=True)

    if before == desired:
        print("Text delivery is already disabled. No logging write needed.", flush=True)
    elif not apply:
        print("Preview passed; no AWS change made.", flush=True)
        return
    else:
        require(config() == original, "Logging changed during review.")
        # The current configuration is copied in full; only the text switch
        # changes. Do not delete the logging configuration or the log group.
        aws("bedrock", "put-model-invocation-logging-configuration",
            "--logging-config", json.dumps(desired, separators=(",", ":")))
        for _ in range(10):
            observed = config()
            if observed == desired:
                break
            require(observed == original, "Unexpected readback. Review before another change.")
            time.sleep(3)
        else:
            raise RuntimeError("The new configuration has not been verified yet. Stop and review.")

    require(config() == desired, "Logging verification failed.")
    require(dashboard() == expected_dashboard, "The project dashboard changed.")
    require(log_group_settings(group) == group_before, "Log group properties changed.")
    print("Text data delivery enabled: False", flush=True)
    print("Audio, embedding, image and video data delivery: False", flush=True)
    print("Other logging configuration fields unchanged.", flush=True)
    print("Existing log group, 14-day retention and dashboard preserved.", flush=True)
    print("No log events were read or deleted.", flush=True)
    print("Configuration-level verification passed. Live app tests remain pending.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, KeyError, ValueError, OSError) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        sys.exit(1)
