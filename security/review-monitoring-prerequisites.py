#!/usr/bin/env python3
"""Stage 5.1: inspect the project's monitoring, alerts and cost controls."""
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

REGION = "us-east-1"
DASHBOARD = "EnterpriseAI-Bedrock-Monitoring"
MARKER = "enterprise-ai-security-posture"
KMS_ALIAS = "alias/enterprise-ai-document-integrity"
PROJECT_TOPIC = re.compile(r"enterprise[-_ ]?ai|bedrock", re.I)
READ_ONLY = {
    ("sts", "get-caller-identity"), ("cloudwatch", "get-dashboard"),
    ("cloudwatch", "describe-alarms"), ("sns", "list-topics"),
    ("sns", "list-subscriptions-by-topic"), ("cloudtrail", "describe-trails"),
    ("cloudtrail", "lookup-events"), ("bedrock", "get-model-invocation-logging-configuration"),
    ("logs", "describe-log-groups"), ("budgets", "describe-budgets"),
    ("lambda", "list-functions"), ("scheduler", "list-schedules"),
    ("kms", "describe-key"),
}


def aws(service, operation, *args):
    if (service, operation) not in READ_ONLY:
        raise RuntimeError("Unexpected operation outside the read-only audit.")
    result = subprocess.run(
        ["aws", service, operation, *args, "--region", REGION,
         "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True,
    )
    if result.returncode:
        raise RuntimeError(f"{service} {operation} failed; audit incomplete.")
    return json.loads(result.stdout.strip() or "{}")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    print("Stage 5.1: read-only monitoring and budget audit.", flush=True)
    identity = aws("sts", "get-caller-identity")
    account = identity["Account"]
    require(bool(re.fullmatch(r"[0-9]{12}", account))
            and identity.get("Arn") == f"arn:aws:iam::{account}:user/srujana-bedrock-lab",
            "Use the project lab IAM user.")
    dashboard = json.loads(aws("cloudwatch", "get-dashboard",
                               "--dashboard-name", DASHBOARD)["DashboardBody"])
    widgets = dashboard.get("widgets", [])
    metric_widgets = sum(w.get("type") == "metric" for w in widgets)
    log_widgets = sum(w.get("type") == "log" for w in widgets)
    print(f"Project dashboard: found; metric widgets={metric_widgets}; log widgets={log_widgets}", flush=True)
    config = aws("bedrock", "get-model-invocation-logging-configuration").get("loggingConfig") or {}
    print("Regional raw text delivery enabled:", config.get("textDataDeliveryEnabled", False), flush=True)
    require(config.get("textDataDeliveryEnabled") is False,
            "Text-delivery configuration differs from the verified Stage 3 setting.")
    group = (config.get("cloudWatchConfig") or {}).get("logGroupName")
    require(bool(group), "Previously configured model log group not found.")
    groups = aws("logs", "describe-log-groups", "--log-group-name-prefix", group)["logGroups"]
    exact = [g for g in groups if g["logGroupName"] == group]
    require(len(exact) == 1, "Expected one model log group.")
    print("Existing model log retention days:", exact[0].get("retentionInDays", "Never expires"), flush=True)

    alarms = aws("cloudwatch", "describe-alarms", "--alarm-types", "MetricAlarm", "CompositeAlarm")
    all_alarms = alarms.get("MetricAlarms", []) + alarms.get("CompositeAlarms", [])
    # Name matching only identifies candidates; it is not authorization to reuse a topic.
    candidates = [a for a in all_alarms if PROJECT_TOPIC.search(a["AlarmName"])]
    print("Regional CloudWatch alarms:", len(all_alarms), flush=True)
    print("Project/Bedrock-named alarm candidates:", len(candidates), flush=True)
    sns_arns = {
        action for a in candidates
        for action in a.get("AlarmActions", [])
        if action.startswith(f"arn:aws:sns:{REGION}:{account}:")
    }
    topics = aws("sns", "list-topics")["Topics"]
    source = []
    for topic in topics:
        arn = topic["TopicArn"]
        if not arn.startswith(f"arn:aws:sns:{REGION}:{account}:"):
            continue
        name = arn.rsplit(":", 1)[-1]
        if PROJECT_TOPIC.search(name) or arn in sns_arns:
            source.append((arn, name))
    print("Project-related SNS topic candidates:", len(source), flush=True)
    require(len(source) <= 10, "Too many SNS candidates; review separately.")
    for index, (arn, name) in enumerate(sorted(source), 1):
        # SNS names may be identifying; show only a numbered option and safe attributes.
        subscriptions = aws("sns", "list-subscriptions-by-topic", "--topic-arn", arn)["Subscriptions"]
        confirmed = [s for s in subscriptions
                     if s.get("SubscriptionArn", "").startswith("arn:aws:sns:")]
        confirmed_email = sum(s.get("Protocol") in ("email", "email-json") for s in confirmed)
        pending = sum(s.get("SubscriptionArn") == "PendingConfirmation" for s in subscriptions)
        print(f"Topic candidate {index}: attached to detected alarm={'yes' if arn in sns_arns else 'no'}; "
              f"confirmed subscriptions={len(confirmed)}; confirmed email={confirmed_email}; pending={pending}", flush=True)

    trails = aws("cloudtrail", "describe-trails", "--no-include-shadow-trails").get("trailList", [])
    print("CloudTrail trails (non-shadow, returned in region):", len(trails), flush=True)
    start = (datetime.now(timezone.utc)-timedelta(days=2)).isoformat()
    history = aws("cloudtrail", "lookup-events", "--lookup-attributes",
                  "AttributeKey=EventName,AttributeValue=CreateAlias", "--start-time", start,
                  "--max-items", "50")
    matched = 0
    for record in history.get("Events", []):
        event = json.loads(record["CloudTrailEvent"])
        if (event.get("eventSource") == "kms.amazonaws.com"
                and (event.get("requestParameters") or {}).get("aliasName") == KMS_ALIAS
                and not event.get("errorCode")):
            matched += 1
    print("Project successful CreateAlias events in recent sampled history:", matched, flush=True)
    print("CloudTrail lookup truncated:", bool(history.get("NextToken")), flush=True)
    print("CloudTrail alias check is informational; event delivery can be delayed.", flush=True)
    key = aws("kms", "describe-key", "--key-id", KMS_ALIAS)["KeyMetadata"]
    require(key["KeyState"] == "Enabled" and key["KeyUsage"] == "SIGN_VERIFY"
            and key["KeySpec"] == "ECC_NIST_P256", "Signing key differs from the verified design.")
    print("Project signing key: enabled; signing-only; ECC P-256", flush=True)

    budgets = aws("budgets", "describe-budgets", "--account-id", account)["Budgets"]
    print("Budget definitions found:", len(budgets), flush=True)
    for i, b in enumerate(budgets, 1):
        limit = b.get("BudgetLimit") or {}
        actual = (b.get("CalculatedSpend") or {}).get("ActualSpend") or {}
        # Budget names and notification addresses are not displayed.
        print(f"Budget {i}: period={b.get('TimeUnit', 'Unknown')}; "
              f"limit={limit.get('Amount', 'Unknown')} {limit.get('Unit', '')}; "
              f"reported actual={actual.get('Amount', 'Unknown')} {actual.get('Unit', '')}", flush=True)
    functions = aws("lambda", "list-functions")["Functions"]
    project_functions = sum(f["FunctionName"].startswith(MARKER) for f in functions)
    schedules = aws("scheduler", "list-schedules", "--name-prefix", MARKER)["Schedules"]
    print("Existing proposed posture Lambda name-prefix matches:", project_functions, flush=True)
    print("Existing proposed posture schedules:", len(schedules), flush=True)
    print("No AWS resources created or changed. No model prompts, answers or model log contents read.", flush=True)
    print("Stage 5.1 audit completed; review scope, SNS destination and cost before creating monitoring.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, KeyError, ValueError, TypeError, OSError) as exc:
        print("STOP:", str(exc) if isinstance(exc, RuntimeError)
              else "Unexpected response; audit incomplete.", file=sys.stderr)
        sys.exit(1)
