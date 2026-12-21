#!/usr/bin/env python3
"""Stage 5.3a: install the verified monitor in test-only mode, then verify it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

REGION = "us-east-1"
STACK = "enterprise-ai-security-posture"
PREVIEW_SHA = "22cd8711e523df999d8bc21eefaf729870561231b73f2ff43c5068c0aab2054b"
READ_ONLY = {
    ("sts", "get-caller-identity"),
    ("cloudformation", "list-stacks"), ("cloudformation", "describe-stacks"),
    ("cloudformation", "list-stack-resources"), ("cloudformation", "get-template"),
    ("iam", "list-roles"), ("iam", "get-role"), ("iam", "get-role-policy"),
    ("iam", "list-attached-role-policies"), ("iam", "list-role-policies"),
    ("lambda", "list-functions"), ("lambda", "get-function-configuration"),
    ("lambda", "get-function-event-invoke-config"),
    ("scheduler", "list-schedule-groups"), ("scheduler", "get-schedule"),
    ("logs", "describe-log-groups"), ("cloudwatch", "describe-alarms"),
    ("sns", "list-subscriptions-by-topic"), ("sns", "get-topic-attributes"),
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def aws(service, operation, *args, create=False):
    require((service, operation) in READ_ONLY or
            (create and (service, operation) == ("cloudformation", "create-stack")),
            "Operation is outside the deployment allowlist.")
    response = subprocess.run(
        ["aws", service, operation, *args, "--region", REGION,
         "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True,
    )
    require(response.returncode == 0, f"{service} {operation} failed. Stop and review AWS.")
    return json.loads(response.stdout.strip() or "{}")


def safe_read(path, max_bytes):
    require(path.is_file() and not path.is_symlink()
            and path.stat().st_uid == os.getuid()
            and 0 < path.stat().st_size <= max_bytes, "Unexpected local file.")
    return path.read_bytes()


def load_plan(path, pin, account):
    home = Path.home()
    require(path.name == "monitoring-template.json" and path.parent.is_dir()
            and not path.parent.is_symlink() and path.parent.resolve().parent == home.resolve()
            and bool(re.fullmatch(r"enterprise-ai-posture-plan-[a-z0-9_]+", path.parent.name))
            and path.parent.stat().st_uid == os.getuid()
            and not path.parent.stat().st_mode & 0o077, "Use the verified private plan folder.")
    raw = safe_read(path, 51200)
    require(not path.stat().st_mode & 0o077, "Plan is not private.")
    require(re.fullmatch(r"[0-9a-f]{64}", pin) and hashlib.sha256(raw).hexdigest() == pin,
            "Plan digest mismatch. Do not deploy.")
    # Rebuild the exact template with the already verified preview script.
    source = safe_read(home / "prepare-posture-monitor.py", 60000)
    require(hashlib.sha256(source).hexdigest() == PREVIEW_SHA, "Preview script digest mismatch.")
    ns = {"__name__": "verified_preview"}
    exec(compile(source, "verified-preview.py", "exec"), ns)
    t = json.loads(raw)
    r = t["Resources"]
    cfg = json.loads(r["MonitorFunction"]["Properties"]["Environment"]["Variables"]["POSTURE_CONFIG"])
    topic = r["MonitorAlarm"]["Properties"]["AlarmActions"][0]
    require(cfg["account"] == account and topic.startswith(f"arn:aws:sns:{REGION}:{account}:"),
            "Plan belongs to another account or region.")
    regenerated, monitor_policy, scheduler_policy = ns["template"](cfg, topic)
    require(t == regenerated and len(r) == 8, "Plan is not the approved disabled monitor template.")
    return raw, t, cfg, topic


def matching_stacks():
    return [s for s in aws("cloudformation", "list-stacks")["StackSummaries"]
            if s["StackName"] == STACK and s["StackStatus"] != "DELETE_COMPLETE"]


def check_collisions(t):
    p = {k: v["Properties"] for k, v in t["Resources"].items()}
    require(not matching_stacks(), "The monitoring stack already exists; use --verify-only.")
    roles = {r["RoleName"] for r in aws("iam", "list-roles")["Roles"]}
    require(not roles.intersection({p["MonitorRole"]["RoleName"], p["ScheduleRole"]["RoleName"]}),
            "A proposed IAM role name already exists.")
    functions = aws("lambda", "list-functions")["Functions"]
    require(not any(x["FunctionName"] == p["MonitorFunction"]["FunctionName"] for x in functions),
            "Proposed Lambda name already exists.")
    group = p["ScheduleGroup"]["Name"]
    groups = aws("scheduler", "list-schedule-groups", "--name-prefix", group)["ScheduleGroups"]
    require(not any(x["Name"] == group for x in groups), "Proposed schedule group already exists.")
    log_name = p["MonitorLogGroup"]["LogGroupName"]
    logs = aws("logs", "describe-log-groups", "--log-group-name-prefix", log_name)["logGroups"]
    require(not any(x["logGroupName"] == log_name for x in logs), "Proposed log group already exists.")
    alarms = aws("cloudwatch", "describe-alarms", "--alarm-names", p["MonitorAlarm"]["AlarmName"],
                 "--alarm-types", "MetricAlarm", "CompositeAlarm")
    require(not alarms.get("MetricAlarms") and not alarms.get("CompositeAlarms"),
            "Proposed alarm already exists.")
    print("Resource name collision review: PASS", flush=True)


def check_topic(topic, account):
    subs = aws("sns", "list-subscriptions-by-topic", "--topic-arn", topic)["Subscriptions"]
    require(len(subs) == 1 and subs[0]["Protocol"] in ("email", "email-json")
            and subs[0]["SubscriptionArn"].startswith("arn:aws:sns:"),
            "Approved SNS subscription changed.")
    attrs = aws("sns", "get-topic-attributes", "--topic-arn", topic)["Attributes"]
    require(attrs["TopicArn"] == topic and attrs.get("Owner") == account
            and attrs.get("FifoTopic", "false").lower() == "false" and not attrs.get("KmsMasterKeyId"),
            "Approved SNS topic configuration changed.")


def stack_info():
    stacks = aws("cloudformation", "describe-stacks", "--stack-name", STACK)["Stacks"]
    require(len(stacks) == 1, "Expected exactly one project monitoring stack.")
    return stacks[0]


def wait_for_stack():
    for _ in range(61):
        status = stack_info()["StackStatus"]
        if status == "CREATE_COMPLETE":
            return
        require(status == "CREATE_IN_PROGRESS",
                f"Stack status is {status}; stop and review, do not retry creation.")
        print("Stack creation in progress...", flush=True)
        time.sleep(15)
    raise RuntimeError("Stack still pending; use --verify-only later, do not create again.")


def verify(t, topic, account):
    p = {k: v["Properties"] for k, v in t["Resources"].items()}
    stack = stack_info()
    require(stack["StackStatus"] == "CREATE_COMPLETE",
            "Stack is not CREATE_COMPLETE; review its status first.")
    params = {x["ParameterKey"]: x["ParameterValue"] for x in stack["Parameters"]}
    require(params == {"EnableSchedule": "false", "EnableAlarmActions": "false"},
            "The stack is not in the initial disabled test state.")
    body = aws("cloudformation", "get-template", "--stack-name", STACK,
               "--template-stage", "Original")["TemplateBody"]
    if isinstance(body, str):
        body = json.loads(body)
    require(body == t, "Installed stack template differs from approved plan.")
    resources = aws("cloudformation", "list-stack-resources", "--stack-name", STACK)["StackResourceSummaries"]
    require({x["LogicalResourceId"]: x["ResourceType"] for x in resources} ==
            {k: v["Type"] for k, v in t["Resources"].items()}
            and all(x["ResourceStatus"] == "CREATE_COMPLETE" for x in resources),
            "Monitoring stack resource inventory differs.")
    print("CloudFormation: CREATE_COMPLETE; 8/8 expected resources verified.", flush=True)
    for logical in ("MonitorRole", "ScheduleRole"):
        expected = p[logical]
        name = expected["RoleName"]
        role = aws("iam", "get-role", "--role-name", name)["Role"]
        require(role["AssumeRolePolicyDocument"] == expected["AssumeRolePolicyDocument"],
                "Role trust policy differs from approved plan.")
        expected_policy = expected["Policies"][0]
        require(aws("iam", "list-attached-role-policies", "--role-name", name)["AttachedPolicies"] == []
                and aws("iam", "list-role-policies", "--role-name", name)["PolicyNames"] ==
                [expected_policy["PolicyName"]], "Unexpected role permission policy.")
        actual = aws("iam", "get-role-policy", "--role-name", name,
                     "--policy-name", expected_policy["PolicyName"])["PolicyDocument"]
        require(actual == expected_policy["PolicyDocument"], "Role permission policy differs.")
    print("Both deployed role trust and permission policies: MATCH.", flush=True)
    f = p["MonitorFunction"]
    actual = aws("lambda", "get-function-configuration", "--function-name", f["FunctionName"])
    require(actual["State"] == "Active" and actual["Runtime"] == f["Runtime"]
            and actual["Handler"] == f["Handler"] and actual["Timeout"] == f["Timeout"]
            and actual["MemorySize"] == f["MemorySize"]
            and actual["Role"] == f"arn:aws:iam::{account}:role/{p['MonitorRole']['RoleName']}"
            and actual["Environment"]["Variables"] == f["Environment"]["Variables"],
            "Lambda configuration differs from approved plan.")
    invoke = aws("lambda", "get-function-event-invoke-config", "--function-name", f["FunctionName"],
                 "--qualifier", "$LATEST")
    require(invoke["MaximumRetryAttempts"] == 0 and invoke["MaximumEventAgeInSeconds"] == 60,
            "Unexpected Lambda asynchronous retry configuration.")
    print("Lambda: Active; configuration and asynchronous retry settings verified.", flush=True)
    s = p["MonitorSchedule"]
    actual = aws("scheduler", "get-schedule", "--name", s["Name"],
                 "--group-name", p["ScheduleGroup"]["Name"])
    require(actual["State"] == "DISABLED" and actual["ScheduleExpression"] == s["ScheduleExpression"]
            and actual["ScheduleExpressionTimezone"] == "UTC"
            and actual["FlexibleTimeWindow"]["Mode"] == "OFF"
            and actual["Target"]["Arn"] == f"arn:aws:lambda:{REGION}:{account}:function:{f['FunctionName']}"
            and actual["Target"]["RoleArn"] == f"arn:aws:iam::{account}:role/{p['ScheduleRole']['RoleName']}"
            and json.loads(actual["Target"]["Input"]) == {"mode": "scheduled"}
            and actual["Target"]["RetryPolicy"] == s["Target"]["RetryPolicy"],
            "Schedule differs from the approved disabled configuration.")
    print("Hourly schedule: DISABLED (verified).", flush=True)
    a = p["MonitorAlarm"]
    alarms = aws("cloudwatch", "describe-alarms", "--alarm-names", a["AlarmName"])["MetricAlarms"]
    require(len(alarms) == 1, "Expected one project posture alarm.")
    alarm = alarms[0]
    for field in ("Namespace", "MetricName", "Dimensions", "Statistic", "Period",
                  "EvaluationPeriods", "DatapointsToAlarm", "Threshold", "ComparisonOperator",
                  "TreatMissingData", "AlarmActions", "OKActions"):
        require(alarm[field] == a[field], "Alarm configuration differs.")
    require(alarm["ActionsEnabled"] is False and alarm["AlarmActions"] == [topic],
            "Alarm actions are not safely disabled.")
    print("CloudWatch alarm notifications: DISABLED (verified).", flush=True)
    name = p["MonitorLogGroup"]["LogGroupName"]
    groups = [g for g in aws("logs", "describe-log-groups",
                             "--log-group-name-prefix", name)["logGroups"] if g["logGroupName"] == name]
    require(len(groups) == 1 and groups[0]["retentionInDays"] == 7, "Unexpected log retention.")
    print("Safe checker log retention: 7 days.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--deploy", action="store_true")
    mode.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    identity = aws("sts", "get-caller-identity")
    account = identity["Account"]
    require(bool(re.fullmatch(r"[0-9]{12}", account))
            and identity["Arn"] == f"arn:aws:iam::{account}:user/srujana-bedrock-lab",
            "Use the project lab IAM user.")
    pin = args.plan_sha256.lower()
    raw, t, cfg, topic = load_plan(Path(args.plan).expanduser(), pin, account)
    print("Verified approved private plan and safe disabled defaults.", flush=True)
    check_topic(topic, account)
    print("Existing approved SNS subscription: verified.", flush=True)
    if args.deploy:
        check_collisions(t)
        # Deploy the exact bytes from memory in a private, temporary file.
        # Named stack and deterministic client token prevent blind duplicate creation.
        with tempfile.TemporaryDirectory(prefix="posture-deploy-") as tmp:
            path = Path(tmp) / "template.json"
            path.write_bytes(raw)
            print("Creating the one approved monitor stack; schedule and alerts OFF.", flush=True)
            aws("cloudformation", "create-stack", "--stack-name", STACK,
                "--template-body", "file://" + str(path),
                "--capabilities", "CAPABILITY_NAMED_IAM",
                "--parameters", "ParameterKey=EnableSchedule,ParameterValue=false",
                "ParameterKey=EnableAlarmActions,ParameterValue=false",
                "--on-failure", "ROLLBACK", "--timeout-in-minutes", "15",
                "--client-request-token", "posture-" + pin, create=True)
        wait_for_stack()
    verify(t, topic, account)
    print("Stage 5.3a verified: deployed in test-only mode.", flush=True)
    print("No live chatbot, approved source objects or existing app policy changed.", flush=True)
    print("Next: test Lambda and alert delivery before enabling automation.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, KeyError, ValueError, OSError, TypeError) as exc:
        print("STOP:", str(exc) if isinstance(exc, RuntimeError)
              else "Unexpected response; verification incomplete.", file=sys.stderr)
        print("If stack creation was attempted, do not rerun --deploy. Review or use --verify-only.", file=sys.stderr)
        sys.exit(1)
