#!/usr/bin/env python3
"""Stage 5.3c2: enable project email alerts, test once, and verify AWS action history."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from uuid import uuid4

REGION = "us-east-1"
STACK = "enterprise-ai-security-posture"
SCHEDULE_SHA = "653bd7fd8049d3d2db14fb2f28bd42519df9eb3aa2ce1b12e0f7397978956e6e"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def load_schedule():
    path = Path.home() / "activate-posture-schedule.py"
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and 0 < path.stat().st_size <= 40000, "Missing verified schedule activation script.")
    source = path.read_bytes()
    require(hashlib.sha256(source).hexdigest() == SCHEDULE_SHA, "Schedule script digest mismatch.")
    ns = {"__name__": "verified_schedule"}
    exec(compile(source, "verified-schedule.py", "exec"), ns)
    return ns


def aws(service, operation, *args):
    require((service, operation) in {
        ("cloudformation", "update-stack"), ("cloudwatch", "set-alarm-state"),
        ("cloudwatch", "describe-alarm-history")}, "Unexpected alert test operation.")
    result = subprocess.run(["aws", service, operation, *args, "--region", REGION,
                             "--output", "json", "--no-cli-pager"],
                            capture_output=True, text=True)
    require(result.returncode == 0, f"{service} {operation} failed; stop and review.")
    return json.loads(result.stdout.strip() or "{}")


def get_alarm(d, p, notifications):
    expected = p["MonitorAlarm"]
    rows = d["aws"]("cloudwatch", "describe-alarms", "--alarm-names", expected["AlarmName"])["MetricAlarms"]
    require(len(rows) == 1, "Expected exactly one project metric alarm.")
    alarm = rows[0]
    for field in ("Namespace", "MetricName", "Dimensions", "Statistic", "Period",
                  "EvaluationPeriods", "DatapointsToAlarm", "Threshold", "ComparisonOperator",
                  "TreatMissingData", "AlarmActions", "OKActions"):
        require(alarm[field] == expected[field], "Alarm configuration differs from approved plan.")
    require(alarm["ActionsEnabled"] is notifications
            and not alarm.get("InsufficientDataActions")
            and alarm["AlarmActions"] == alarm["OKActions"]
            and len(alarm["AlarmActions"]) == 1,
            "Unexpected alarm actions; do not test.")
    return alarm


def verify_enabled(d, s, t, account, record):
    info = d["stack_info"]()
    require(info["StackStatus"] == "UPDATE_COMPLETE", "Alert update not complete.")
    params = {x["ParameterKey"]: x["ParameterValue"] for x in info["Parameters"]}
    require(params == {"EnableSchedule": "true", "EnableAlarmActions": "true"},
            "Unexpected stack activation parameters.")
    body = d["aws"]("cloudformation", "get-template", "--stack-name", STACK,
                    "--template-stage", "Original")["TemplateBody"]
    if isinstance(body, str):
        body = json.loads(body)
    require(body == t and s["resource_digest"](d, t) == record["resource_sha256"],
            "Stack template or physical resource inventory changed.")
    p = {k: v["Properties"] for k, v in t["Resources"].items()}
    sch = p["MonitorSchedule"]
    group = p["ScheduleGroup"]["Name"]
    schedules = s["aws"]("scheduler", "list-schedules", "--group-name", group)["Schedules"]
    require(len(schedules) == 1 and schedules[0]["Name"] == sch["Name"]
            and schedules[0]["State"] == "ENABLED", "Unexpected schedule group inventory.")
    actual = d["aws"]("scheduler", "get-schedule", "--name", sch["Name"], "--group-name", group)
    target = actual["Target"]
    require(actual["State"] == "ENABLED" and actual["ScheduleExpression"] == sch["ScheduleExpression"]
            and actual["ScheduleExpressionTimezone"] == "UTC"
            and actual["FlexibleTimeWindow"]["Mode"] == "OFF"
            and target["Arn"] == f"arn:aws:lambda:{REGION}:{account}:function:{p['MonitorFunction']['FunctionName']}"
            and target["RoleArn"] == f"arn:aws:iam::{account}:role/{p['ScheduleRole']['RoleName']}"
            and json.loads(target["Input"]) == {"mode": "scheduled"}
            and target["RetryPolicy"] == sch["Target"]["RetryPolicy"],
            "Hourly schedule configuration changed.")
    alarm = get_alarm(d, p, True)
    print("Stack: UPDATE_COMPLETE; same eight resources and approved template.", flush=True)
    print("Hourly schedule: ENABLED; alarm notifications: ENABLED.", flush=True)
    return p, alarm


def wait_update(d):
    for _ in range(61):
        info = d["stack_info"]()
        status = info["StackStatus"]
        if status == "UPDATE_COMPLETE":
            params = {x["ParameterKey"]: x["ParameterValue"] for x in info["Parameters"]}
            if params == {"EnableSchedule": "true", "EnableAlarmActions": "true"}:
                return
        require(status in ("UPDATE_COMPLETE", "UPDATE_IN_PROGRESS", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS"),
                f"Unexpected stack state: {status}; stop and review.")
        print("Alert configuration update in progress...", flush=True)
        time.sleep(15)
    raise RuntimeError("Stack update still pending; do not submit another update.")


def timestamp(value):
    if isinstance(value, (int, float)):
        return float(value) / 1000 if value > 1e11 else float(value)
    if not isinstance(value, str):
        return None
    try:
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        result = datetime.fromisoformat(value)
        return result.timestamp() if result.tzinfo else None
    except ValueError:
        return None


def history(alarm_name, kind, start):
    result = aws("cloudwatch", "describe-alarm-history", "--alarm-name", alarm_name,
                 "--history-item-type", kind, "--start-date",
                 datetime.fromtimestamp(start, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                 "--max-items", "100")
    require(not result.get("NextToken"), "Alarm history readback incomplete.")
    return result["AlarmHistoryItems"]


def action_matches(entry, topic, reason, state_time):
    data = json.loads(entry["HistoryData"])
    if data.get("notificationResource") != topic:
        return False
    # The published event can contain the unique test reason. If it is absent,
    # match the exact state transition timestamp instead (not the recovery event).
    published = data.get("publishedMessage") or ""
    update_time = timestamp(data.get("stateUpdateTimestamp"))
    same_transition = (isinstance(published, str) and reason in published
                       or update_time is not None and state_time is not None
                       and abs(update_time - state_time) < 0.002)
    if not same_transition:
        return False
    state = data.get("actionState")
    require(state != "Failed", "CloudWatch reported a failed SNS action for the controlled test.")
    return state == "Succeeded"


def read_alert_evidence(d, p, topic, receipt):
    name = p["MonitorAlarm"]["AlarmName"]
    reason = receipt["reason"]
    start = receipt["requested_ms"] / 1000 - 2
    state_seen = sent = recovered = False
    for attempt in range(17):
        states = history(name, "StateUpdate", start)
        test_states = []
        for entry in states:
            data = json.loads(entry["HistoryData"])
            if (data.get("oldState", {}).get("stateValue") == "OK"
                    and data.get("newState", {}).get("stateValue") == "ALARM"
                    and data.get("newState", {}).get("stateReason") == reason):
                test_states.append(entry)
        require(len(test_states) <= 1, "More than one controlled test transition found.")
        if test_states:
            state_seen = True
            state_time = timestamp(test_states[0]["Timestamp"])
            sent = any(action_matches(entry, topic, reason, state_time)
                       for entry in history(name, "Action", start))
        alarm = get_alarm(d, p, True)
        # Do not manually force OK; allow real CloudWatch evaluation to recover.
        recovered = state_seen and alarm["StateValue"] == "OK"
        if state_seen and sent and recovered:
            print("Controlled OK-to-ALARM test transition: verified.", flush=True)
            print("CloudWatch SNS action: Succeeded for the labelled test.", flush=True)
            print("Alarm automatically returned to OK; real metric remains authoritative.", flush=True)
            return True
        if attempt < 16:
            print("Waiting for alert evidence: "
                  f"test={'verified' if state_seen else 'pending'}, "
                  f"SNS={'succeeded' if sent else 'pending'}, "
                  f"recovery={'OK' if recovered else 'pending'}.", flush=True)
            time.sleep(15)
    print("Alert evidence is not complete. Use --check-test without sending another test.", flush=True)
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--enable-and-test", action="store_true")
    mode.add_argument("--check-test", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    s = load_schedule()
    d = s["load_script"]("deploy-posture-monitor.py", s["DEPLOY_SHA"])
    identity = d["aws"]("sts", "get-caller-identity")
    account = identity["Account"]
    require(re.fullmatch(r"[0-9]{12}", account)
            and identity["Arn"] == f"arn:aws:iam::{account}:user/srujana-bedrock-lab",
            "Use the project lab IAM user.")
    plan = Path(args.plan).expanduser()
    pin = args.plan_sha256.lower()
    _, t, _, topic = d["load_plan"](plan, pin, account)
    d["check_topic"](topic, account)
    record = s["read_receipt"](plan.parent / "schedule-activation-receipt.json")
    require(record.get("plan_sha256") == pin
            and re.fullmatch(r"[0-9a-f]{64}", record["resource_sha256"])
            and 0 < record["started_ms"] <= int(time.time()*1000)
            and int(time.time()*1000) - record["started_ms"] < 172800000,
            "Schedule activation receipt is invalid or too old.")
    marker = plan.parent / "alert-activation-receipt.json"
    receipt_path = plan.parent / "alert-test-receipt.json"
    if args.enable_and_test:
        require(not os.path.lexists(marker) and not os.path.lexists(receipt_path),
                "Alert activation/test was already attempted; do not repeat it.")
        p = s["verify_schedule"](d, t, account, record)
        require(s["scheduled_evidence"](p, record), "A healthy real scheduled run must be verified first.")
        require(get_alarm(d, p, False)["StateValue"] == "OK",
                "Alarm is not currently healthy; investigate before enabling notifications.")
        with marker.open("xb") as out:
            out.write(json.dumps({"plan_sha256": pin, "started_ms": int(time.time()*1000)}).encode())
        print("Healthy scheduled run and current OK state verified. Enabling only alarm actions.", flush=True)
        aws("cloudformation", "update-stack", "--stack-name", STACK, "--use-previous-template",
            "--parameters", "ParameterKey=EnableSchedule,ParameterValue=true",
            "ParameterKey=EnableAlarmActions,ParameterValue=true",
            "--capabilities", "CAPABILITY_NAMED_IAM",
            "--client-request-token", "posture-alerts-" + pin)
        wait_update(d)
        p, alarm = verify_enabled(d, s, t, account, record)
        require(alarm["StateValue"] == "OK", "Alarm is no longer OK; do not send a synthetic test.")
        reason = "CONTROLLED PROJECT TEST - no detected security incident. Test ID " + uuid4().hex
        receipt = {"plan_sha256": pin, "requested_ms": int(time.time()*1000), "reason": reason}
        # Record before the one non-idempotent test call. If interrupted, only read back.
        with receipt_path.open("xb") as out:
            out.write(json.dumps(receipt, sort_keys=True).encode())
        print("Sending one labelled CloudWatch ALARM test to the approved SNS email.", flush=True)
        aws("cloudwatch", "set-alarm-state", "--alarm-name", p["MonitorAlarm"]["AlarmName"],
            "--state-value", "ALARM", "--state-reason", reason)
    else:
        p, _ = verify_enabled(d, s, t, account, record)
        receipt = s["read_receipt"](receipt_path)
        require(receipt.get("plan_sha256") == pin
                and re.fullmatch(r"CONTROLLED PROJECT TEST - no detected security incident\. Test ID [0-9a-f]{32}", receipt["reason"])
                and 0 < receipt["requested_ms"] <= int(time.time()*1000)
                and int(time.time()*1000)-receipt["requested_ms"] < 86400000,
                "Invalid or expired alert test receipt.")
    if not read_alert_evidence(d, p, topic, receipt):
        return 2
    verify_enabled(d, s, t, account, record)
    print("Stage 5.3c2 AWS-side alert test: PASS.", flush=True)
    print("Owner must confirm the labelled email arrived in the inbox (a recovery email may also arrive).", flush=True)
    print("No source files or application settings changed; no extra resources created.", flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, KeyError, ValueError, OSError, TypeError) as exc:
        print("STOP:", str(exc) if isinstance(exc, RuntimeError)
              else "Unexpected response; alert verification incomplete.", file=sys.stderr)
        print("Do not repeat an attempted update or synthetic alert blindly.", file=sys.stderr)
        sys.exit(1)
