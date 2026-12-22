#!/usr/bin/env python3
"""Stage 6.4b1: re-review the existing CloudFormation preview; never execute it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

# This pin is computed against the corrected, verified GitHub script.
PREVIEW_PIN = "7f7b3afaee8ab85314e9383b85a17794a2082872d8ca8a4056d3f82dce189f1f"
REGION = "us-east-1"
STACK = "enterprise-ai-security-posture"
EXPECTED = {"MonitorRole": "AWS::IAM::Role", "MonitorFunction": "AWS::Lambda::Function",
            "MonitorSchedule": "AWS::Scheduler::Schedule"}
# Exact direct changes and reference-only changes observed in the AWS preview.
# No extra property changes, sources, causes or replacement risks are allowed.
DIRECT = ("DirectModification", "Static", None)
EXPECTED_DETAILS = {
    "MonitorRole": {("Policies", *DIRECT)},
    "MonitorFunction": {("Code", *DIRECT), ("Environment", *DIRECT), ("Timeout", *DIRECT),
                        ("Role", "ResourceAttribute", "Dynamic", "MonitorRole.Arn")},
    "MonitorSchedule": {("Target", "ResourceAttribute", "Dynamic", "MonitorFunction.Arn")},
}
PARAMS = {"EnableSchedule": "true", "EnableAlarmActions": "true"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def private_read(path, limit):
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and not path.stat().st_mode & 0o077 and 0 < path.stat().st_size <= limit,
            "Expected a private, regular plan file.")
    return path.read_bytes()


def load_preview():
    path = Path.home() / "prepare-final-posture.py"
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and 0 < path.stat().st_size <= 60000, "Corrected preview script missing.")
    code = path.read_bytes()
    require(sha(code) == PREVIEW_PIN, "Corrected preview script checksum differs.")
    ns = {"__name__": "verified_final_preview"}
    exec(compile(code, path.name, "exec"), ns)
    return ns


def checked_plan(path, pin, old, old_pin, p):
    require(path.name == "monitoring-template.json" and path.parent.is_dir()
            and not path.parent.is_symlink() and path.parent.resolve().parent == Path.home().resolve()
            and re.fullmatch(r"enterprise-ai-final-posture-plan-[a-z0-9_]+", path.parent.name)
            and path.parent.stat().st_uid == os.getuid() and not path.parent.stat().st_mode & 0o077,
            "Use the private final posture plan folder.")
    raw = private_read(path, 51200)
    require(sha(raw) == pin, "Candidate template checksum differs.")
    t = json.loads(raw)
    record = json.loads(private_read(path.parent / "preview-receipt.json", 4096))
    require(record["candidate_sha256"] == pin and record["source_plan_sha256"] == old_pin
            and all(re.fullmatch(r"[a-f0-9]{64}", record[k]) for k in
                    ("resource_sha256", "app_policy_sha256", "app_config_sha256")),
            "Preview receipt does not match the approved plan.")
    app = json.loads(t["Resources"]["MonitorFunction"]["Properties"]["Environment"]["Variables"]["POSTURE_CONFIG"])["app"]
    require(app["policy_sha256"] == record["app_policy_sha256"], "App policy pin differs.")
    expected, _ = p["build_template"](old, app)
    require(t == expected and len(t["Resources"]) == 8,
            "Candidate differs from the four-check-only update.")
    return raw, t, record


def verify_changes(result, stack_id, name):
    require(result["StackId"] == stack_id and result["ChangeSetName"] == name
            and result["Status"] == "CREATE_COMPLETE" and result["ExecutionStatus"] == "AVAILABLE"
            and not result.get("NextToken"), "Change set is not ready or inventory is incomplete.")
    rows = result["Changes"]
    require(len(rows) == len(EXPECTED), "Expected two direct edits and the one schedule dependency.")
    seen = set()
    for row in rows:
        require(row["Type"] == "Resource", "Unexpected change type.")
        c = row["ResourceChange"]
        logical = c["LogicalResourceId"]
        require(logical in EXPECTED and logical not in seen and c["ResourceType"] == EXPECTED[logical]
                and c["Action"] == "Modify" and c.get("Replacement") == "False"
                and set(c.get("Scope", [])) == {"Properties"},
                "Unexpected resource change or possible replacement. Do not execute.")
        details = c.get("Details", [])
        actual = set()
        for detail in details:
            target = detail.get("Target", {})
            require(target.get("Attribute", "Properties") == "Properties"
                    and target.get("RequiresRecreation") == "Never",
                    f"Unexpected recreation risk or target attribute in {logical}.")
            entry = (target.get("Name"), detail.get("ChangeSource"),
                     detail.get("Evaluation"), detail.get("CausingEntity"))
            require(entry not in actual, f"Duplicate property change in {logical}.")
            actual.add(entry)
        require(actual == EXPECTED_DETAILS[logical],
                f"Unexpected property change or dependency in {logical}. Do not execute.")
        seen.add(logical)
    require(seen == set(EXPECTED), "Expected Lambda, role and schedule dependency only.")
    # AWS may report either the resolved value or UsePreviousValue for a
    # parameter. Both are safe when the existing value was verified.
    params = result.get("Parameters", [])
    require(len(params) == len(PARAMS) and {x["ParameterKey"] for x in params} == set(PARAMS)
            and all((x.get("ParameterValue") == PARAMS[x["ParameterKey"]])
                    or (x.get("UsePreviousValue") is True and x.get("ParameterValue") is None)
                    for x in params), "Unexpected change set parameters.")
    return sorted(seen)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old-plan", required=True)
    parser.add_argument("--old-plan-sha256", required=True)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    require(all(re.fullmatch(r"[a-f0-9]{64}", x) for x in
                (args.old_plan_sha256, args.plan_sha256)), "Invalid fingerprint.")
    p = load_preview()
    a = p["load_script"]("activate-posture-alerts.py", p["ALERT_SHA"])
    s = a["load_schedule"]()
    d = s["load_script"]("deploy-posture-monitor.py", s["DEPLOY_SHA"])
    ident = d["aws"]("sts", "get-caller-identity")
    account = ident["Account"]
    require(re.fullmatch(r"[0-9]{12}", account) and
            ident["Arn"] == f"arn:aws:iam::{account}:user/srujana-bedrock-lab",
            "Use the approved project lab identity.")
    old_path = Path(args.old_plan).expanduser()
    _, old, _, topic = d["load_plan"](old_path, args.old_plan_sha256, account)
    path = Path(args.plan).expanduser()
    raw, candidate, record = checked_plan(path, args.plan_sha256, old, args.old_plan_sha256, p)
    d["check_topic"](topic, account)
    _, alarm = a["verify_enabled"](d, s, old, account, record)
    require(alarm["StateValue"] == "OK", "Monitoring alarm is not healthy; review before continuing.")
    info = d["stack_info"]()
    stack_id = info["StackId"]
    require(info["StackStatus"] == "UPDATE_COMPLETE", "Stack is not ready for a preview.")
    print("Old stack and exact approved 16-check template: verified.", flush=True)
    import boto3
    from botocore.config import Config
    c = boto3.client("cloudformation", region_name=REGION,
                     config=Config(connect_timeout=5, read_timeout=60,
                                   retries={"mode":"standard", "total_max_attempts":3}))
    name = "stage6-final-posture-" + args.plan_sha256[:16]
    # This retry is review-only. It must reuse the existing named preview.
    rows = []
    for page in c.get_paginator("list_change_sets").paginate(StackName=stack_id):
        rows.extend(page["Summaries"])
    same = [x for x in rows if x["ChangeSetName"] == name]
    require(len(same) == 1, "Expected exactly one existing approved preview; no new preview will be created.")
    require(not any(x["ChangeSetName"] != name and x.get("ExecutionStatus") in ("AVAILABLE", "UNAVAILABLE")
                    and x["Status"] not in ("FAILED", "DELETE_COMPLETE") for x in rows),
            "Another pending change set exists; review before continuing.")
    change_id = same[0]["ChangeSetId"]
    print("Reusing the existing named preview; no duplicate created.", flush=True)
    require(change_id.startswith(f"arn:aws:cloudformation:{REGION}:{account}:changeSet/{name}/"),
            "Unexpected change set ARN.")
    for _ in range(36):
        result = c.describe_change_set(ChangeSetName=change_id, StackName=stack_id)
        status = result["Status"]
        if status == "CREATE_COMPLETE":
            break
        require(status in ("CREATE_PENDING", "CREATE_IN_PROGRESS"), f"Change set status: {status}; do not execute.")
        time.sleep(5)
    else:
        raise RuntimeError("Change set still pending. Rerun this same preview command later.")
    changed = verify_changes(result, stack_id, name)
    body = c.get_template(StackName=stack_id, ChangeSetName=change_id, TemplateStage="Original")["TemplateBody"]
    if isinstance(body, str):
        body = json.loads(body)
    require(body == candidate, "Change set template does not match approved candidate.")
    _, alarm = a["verify_enabled"](d, s, old, account, record)
    require(alarm["StateValue"] == "OK", "Current alarm is not OK; stop and review.")
    for logical in changed:
        kind = "reference-only dependency; unchanged schedule template" if logical == "MonitorSchedule" else "approved direct properties"
        print(f"{logical}: MODIFY; replacement=FALSE; {kind}", flush=True)
    receipt = {"change_set_id": change_id, "change_set_name": name, "stack_id": stack_id,
               "candidate_sha256": args.plan_sha256, "source_plan_sha256": args.old_plan_sha256,
               "resource_sha256": record["resource_sha256"], "changes": changed}
    receipt_path = path.parent / "change-set-receipt.json"
    encoded = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
    if receipt_path.exists() or receipt_path.is_symlink():
        require(private_read(receipt_path, 8192) == encoded, "Existing change set receipt differs.")
    else:
        with os.fdopen(os.open(receipt_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
            out.write(encoded)
    print("CloudFormation change set: CREATE_COMPLETE / AVAILABLE.", flush=True)
    print("Proposed changes: 3 modifications (2 direct edits + 1 reference-only dependency); 0 additions, 0 deletions, 0 replacements.", flush=True)
    print("Private change set receipt SHA-256:", sha(encoded), flush=True)
    print("Stage 6.4b1 review: PASS. Existing change set verified, NOT executed.", flush=True)
    print("Existing 12-check monitor and active alerts remain unchanged.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print("STOP:", str(exc) if type(exc) is RuntimeError else "AWS or local verification failed; do not execute the change set.",
              file=sys.stderr)
        sys.exit(1)
