#!/usr/bin/env python3
"""Stage 5.3c1: enable only the verified hourly scheduler; verify its real run."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone

REGION = "us-east-1"
STACK = "enterprise-ai-security-posture"
PROJECT = "EnterpriseAIKnowledgeAssistant"
DEPLOY_SHA = "5bc552abdc66b43f0a9752387c1a7f8cf7d4a762117275152b1ce9306c826f1e"
TEST_SHA = "0266152647f0269a3cd2c5b762d8da3b60a0bdf206f61ce59933c794a87da725"
IST = timezone(timedelta(hours=5, minutes=30))


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_script(name, pin):
    path = Path.home() / name
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and 0 < path.stat().st_size <= 40000, "Missing verified prerequisite script.")
    data = path.read_bytes()
    require(sha(data) == pin, "Prerequisite script digest mismatch.")
    ns = {"__name__": "verified_prerequisite"}
    exec(compile(data, name, "exec"), ns)
    return ns


def read_receipt(path):
    require(path.is_file() and not path.is_symlink()
            and path.stat().st_uid == os.getuid() and not path.stat().st_mode & 0o077
            and 0 < path.stat().st_size <= 4096, "Missing private verification receipt.")
    return json.loads(path.read_bytes())


def aws(service, operation, *args):
    require((service, operation) in {
        ("cloudformation", "update-stack"), ("scheduler", "list-schedules"),
        ("cloudwatch", "get-metric-statistics"), ("logs", "filter-log-events")},
        "Unexpected scheduler test operation.")
    result = subprocess.run(
        ["aws", service, operation, *args, "--region", REGION,
         "--output", "json", "--no-cli-pager"], capture_output=True, text=True)
    require(result.returncode == 0, f"{service} {operation} failed; stop and review.")
    return json.loads(result.stdout.strip() or "{}")


def resource_digest(d, t):
    resources = d["aws"]("cloudformation", "list-stack-resources", "--stack-name", STACK)["StackResourceSummaries"]
    require({r["LogicalResourceId"]: r["ResourceType"] for r in resources} ==
            {k: v["Type"] for k, v in t["Resources"].items()}
            and len(resources) == 8
            and all(r["ResourceStatus"] in ("CREATE_COMPLETE", "UPDATE_COMPLETE") for r in resources),
            "Expected eight completed stack resources.")
    # Check that the physical resources were not replaced, without printing identifiers.
    entries = sorted((r["LogicalResourceId"], r["PhysicalResourceId"]) for r in resources)
    return sha(json.dumps(entries, separators=(",", ":")).encode())


def verify_schedule(d, t, account, receipt):
    info = d["stack_info"]()
    require(info["StackStatus"] == "UPDATE_COMPLETE", "Schedule update not complete.")
    params = {p["ParameterKey"]: p["ParameterValue"] for p in info["Parameters"]}
    require(params == {"EnableSchedule": "true", "EnableAlarmActions": "false"},
            "Stack parameters do not match schedule-only activation.")
    body = d["aws"]("cloudformation", "get-template", "--stack-name", STACK,
                    "--template-stage", "Original")["TemplateBody"]
    if isinstance(body, str):
        body = json.loads(body)
    require(body == t and resource_digest(d, t) == receipt["resource_sha256"],
            "Stack template or physical resource inventory changed unexpectedly.")
    p = {k: v["Properties"] for k, v in t["Resources"].items()}
    s = p["MonitorSchedule"]
    group = p["ScheduleGroup"]["Name"]
    rows = aws("scheduler", "list-schedules", "--group-name", group)["Schedules"]
    require(len(rows) == 1 and rows[0]["Name"] == s["Name"] and rows[0]["State"] == "ENABLED",
            "Expected only the enabled project schedule in its group.")
    actual = d["aws"]("scheduler", "get-schedule", "--name", s["Name"], "--group-name", group)
    target = actual["Target"]
    require(actual["State"] == "ENABLED" and actual["ScheduleExpression"] == s["ScheduleExpression"]
            and actual["ScheduleExpressionTimezone"] == "UTC"
            and actual["FlexibleTimeWindow"]["Mode"] == "OFF"
            and target["Arn"] == f"arn:aws:lambda:{REGION}:{account}:function:{p['MonitorFunction']['FunctionName']}"
            and target["RoleArn"] == f"arn:aws:iam::{account}:role/{p['ScheduleRole']['RoleName']}"
            and json.loads(target["Input"]) == {"mode": "scheduled"}
            and target["RetryPolicy"] == s["Target"]["RetryPolicy"], "Schedule configuration mismatch.")
    a = p["MonitorAlarm"]
    alarms = d["aws"]("cloudwatch", "describe-alarms", "--alarm-names", a["AlarmName"])["MetricAlarms"]
    require(len(alarms) == 1, "Expected one project alarm.")
    alarm = alarms[0]
    for field in ("Namespace", "MetricName", "Dimensions", "Statistic", "Period",
                  "EvaluationPeriods", "DatapointsToAlarm", "Threshold", "ComparisonOperator",
                  "TreatMissingData", "AlarmActions", "OKActions"):
        require(alarm[field] == a[field], "Alarm configuration changed.")
    require(alarm["ActionsEnabled"] is False, "Alarm notifications are not disabled.")
    print("Stack: UPDATE_COMPLETE; same eight resources and approved template.", flush=True)
    print("Hourly schedule: ENABLED; alarm notifications: DISABLED.", flush=True)
    return p


def wait_update(d):
    for _ in range(61):
        state = d["stack_info"]()["StackStatus"]
        if state == "UPDATE_COMPLETE":
            return
        require(state in ("CREATE_COMPLETE", "UPDATE_IN_PROGRESS", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS"),
                f"Unexpected stack state: {state}; stop and review.")
        print("Stack update in progress...", flush=True)
        time.sleep(15)
    raise RuntimeError("Stack update still pending; check later, do not submit another update.")


def iso(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def next_check_time():
    now = datetime.now(timezone.utc)
    due = now.replace(minute=15, second=0, microsecond=0)
    if due <= now:
        due += timedelta(hours=1)
    return due.astimezone(IST).strftime("%d %b %Y, %I:%M %p IST")


def scheduled_evidence(p, receipt):
    start_ms = receipt["started_ms"]
    end_ms = int(time.time() * 1000)
    log_name = p["MonitorLogGroup"]["LogGroupName"]
    group = p["ScheduleGroup"]["Name"]
    logs = aws("logs", "filter-log-events", "--log-group-name", log_name,
               "--start-time", str(start_ms), "--end-time", str(end_ms),
               "--filter-pattern", '{ $.mode = "scheduled" }', "--max-items", "100")
    require(not logs.get("NextToken") and not logs.get("nextToken"), "Scheduled log readback incomplete.")
    expect = {"project": PROJECT, "status": "PASS", "checks": 12, "failed_checks": [], "mode": "scheduled"}
    events = logs.get("events", [])
    for event in events:
        require(json.loads(event["message"]) == expect, "A scheduled check reported an unsafe or unexpected result.")
    if not events:
        print("No scheduled healthy log event yet. Check after the next hourly run.", flush=True)
        return False
    # The group has exactly one schedule. Match a scheduler attempt and healthy custom
    # metric around the most recent completed scheduled log (allow async delivery delay).
    latest = max(e["timestamp"] for e in events)
    start = max(start_ms // 60000 * 60, latest // 60000 * 60 - 120)
    end = latest // 60000 * 60 + 60
    attempts = aws("cloudwatch", "get-metric-statistics", "--namespace", "AWS/Scheduler",
                   "--metric-name", "InvocationAttemptCount",
                   "--dimensions", f"Name=ScheduleGroup,Value={group}", "--start-time", iso(start),
                   "--end-time", iso(end), "--period", "60", "--statistics", "Sum").get("Datapoints", [])
    healthy = aws("cloudwatch", "get-metric-statistics", "--namespace", "EnterpriseAI/SecurityPosture",
                  "--metric-name", "PostureHealthy", "--dimensions", f"Name=Project,Value={PROJECT}",
                  "--start-time", iso(start), "--end-time", iso(end), "--period", "60",
                  "--statistics", "Minimum", "Maximum", "SampleCount", "--unit", "Count").get("Datapoints", [])
    require(all(x["Minimum"] == 1 and x["Maximum"] == 1 for x in healthy),
            "Unhealthy posture metric observed in the scheduled run window.")
    if not (sum(x["Sum"] for x in attempts) >= 1 and healthy):
        print("Scheduled healthy log found; waiting for Scheduler and CloudWatch metrics.", flush=True)
        return False
    print("EventBridge Scheduler invocation attempt: verified.", flush=True)
    print("Real scheduled Lambda invocation: 12/12 healthy checks.", flush=True)
    print("CloudWatch healthy status metric and safe scheduled log: verified.", flush=True)
    print("Observed scheduled log time:", datetime.fromtimestamp(latest/1000, IST).strftime("%d %b %Y, %I:%M:%S %p IST"), flush=True)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--enable-schedule", action="store_true")
    mode.add_argument("--check-scheduled-run", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    d = load_script("deploy-posture-monitor.py", DEPLOY_SHA)
    test = load_script("test-posture-monitor.py", TEST_SHA)
    identity = d["aws"]("sts", "get-caller-identity")
    account = identity["Account"]
    require(re.fullmatch(r"[0-9]{12}", account)
            and identity["Arn"] == f"arn:aws:iam::{account}:user/srujana-bedrock-lab",
            "Use the project lab IAM user.")
    plan = Path(args.plan).expanduser()
    pin = args.plan_sha256.lower()
    _, t, _, topic = d["load_plan"](plan, pin, account)
    d["check_topic"](topic, account)
    marker = plan.parent / "schedule-activation-receipt.json"
    if args.enable_schedule:
        require(not os.path.lexists(marker), "Schedule activation was already attempted; use the check mode.")
        d["verify"](t, topic, account)
        receipt = read_receipt(plan.parent / "monitor-test-receipt.json")
        require(receipt.get("plan_sha256") == pin and receipt.get("normal") == test["expected"]("manual")
                and receipt.get("simulation") == test["expected"]("test-failure")
                and 0 < receipt["started_ms"] <= receipt["finished_ms"] <= int(time.time()*1000)
                and int(time.time()*1000) - receipt["started_ms"] < 86400000,
                "Successful manual test receipt is missing or too old.")
        require(test["metric_readback"](receipt["started_ms"], receipt["finished_ms"])
                and test["logs_readback"](t["Resources"]["MonitorLogGroup"]["Properties"]["LogGroupName"],
                                         receipt["started_ms"], receipt["finished_ms"]),
                "Manual test metric/log evidence no longer matches.")
        record = {"plan_sha256": pin, "started_ms": int(time.time()*1000),
                  "resource_sha256": resource_digest(d, t)}
        with marker.open("xb") as out:
            out.write(json.dumps(record, sort_keys=True).encode())
        print("Manual test evidence verified. Enabling only the hourly schedule.", flush=True)
        # Update just the parameters using the exact deployed template.
        aws("cloudformation", "update-stack", "--stack-name", STACK, "--use-previous-template",
            "--parameters", "ParameterKey=EnableSchedule,ParameterValue=true",
            "ParameterKey=EnableAlarmActions,ParameterValue=false",
            "--capabilities", "CAPABILITY_NAMED_IAM",
            "--client-request-token", "posture-schedule-" + pin)
        wait_update(d)
        verify_schedule(d, t, account, record)
        print("Stage 5.3c1a: hourly schedule activated; email alerts still OFF.", flush=True)
        print("Next hourly check:", next_check_time(), flush=True)
        print("After that time, allow a few minutes and run --check-scheduled-run.", flush=True)
        return 0
    record = read_receipt(marker)
    require(record.get("plan_sha256") == pin
            and re.fullmatch(r"[0-9a-f]{64}", record["resource_sha256"])
            and 0 < record["started_ms"] <= int(time.time()*1000)
            and int(time.time()*1000) - record["started_ms"] < 172800000,
            "Schedule activation receipt is invalid or too old.")
    p = verify_schedule(d, t, account, record)
    if not scheduled_evidence(p, record):
        print("Next hourly check:", next_check_time(), flush=True)
        return 2
    print("Stage 5.3c1b: scheduled execution verified; alerts still OFF.", flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, KeyError, ValueError, OSError, TypeError) as exc:
        print("STOP:", str(exc) if isinstance(exc, RuntimeError)
              else "Unexpected response; scheduler verification incomplete.", file=sys.stderr)
        print("Do not repeat an attempted stack update blindly.", file=sys.stderr)
        sys.exit(1)
