#!/usr/bin/env python3
"""Stage 6.4b2: execute only the exact approved change set; verify installation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

REVIEW_PIN = "151d9e5be7cbf99ea7fd20e14f4bc59ddc959aae32dac65abbde5f74de0ade93"
REGION = "us-east-1"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def load_review():
    path = Path.home() / "review-final-posture-changeset.py"
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and 0 < path.stat().st_size <= 60000, "Verified review script missing.")
    raw = path.read_bytes()
    require(sha(raw) == REVIEW_PIN, "Verified review script checksum differs.")
    ns = {"__name__": "verified_review"}
    exec(compile(raw, path.name, "exec"), ns)
    return ns


def save_once(path, value):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fp:
        fp.write(canonical(value))


def verify_receipt(receipt, pin, old_pin, record, account, stack_id):
    name = "stage6-final-posture-" + pin[:16]
    require(receipt["change_set_name"] == name and receipt["stack_id"] == stack_id
            and receipt["candidate_sha256"] == pin and receipt["source_plan_sha256"] == old_pin
            and receipt["resource_sha256"] == record["resource_sha256"]
            and receipt["changes"] == ["MonitorFunction", "MonitorRole", "MonitorSchedule"]
            and receipt["change_set_id"].startswith(f"arn:aws:cloudformation:{REGION}:{account}:changeSet/{name}/"),
            "Approved change set receipt does not match current project.")


def verify_app(client, app):
    iam = client("iam")
    name = app["user_name"]
    user = iam.get_user(UserName=name)["User"]
    require(user["UserName"] == name and user["Arn"] == app["user_arn"]
            and user["UserId"] == app["user_id"] and not user.get("PermissionsBoundary"),
            "App identity differs from the approved baseline.")
    a = iam.list_attached_user_policies(UserName=name)
    inline = iam.list_user_policies(UserName=name)
    groups = iam.list_groups_for_user(UserName=name)
    require(not any(x.get("IsTruncated") for x in (a, inline, groups))
            and a["AttachedPolicies"] == [{"PolicyName": app["policy_name"], "PolicyArn": app["policy_arn"]}]
            and not inline["PolicyNames"] and not groups["Groups"], "App permissions changed.")
    policy = iam.get_policy(PolicyArn=app["policy_arn"])["Policy"]
    require(policy["DefaultVersionId"] == app["policy_version"] and policy["AttachmentCount"] == 1,
            "Active policy version or attachment count differs.")
    version = iam.get_policy_version(PolicyArn=app["policy_arn"], VersionId=app["policy_version"])["PolicyVersion"]
    require(version["IsDefaultVersion"] is True and version["VersionId"] == app["policy_version"]
            and sha(canonical(version["Document"])) == app["policy_sha256"], "Active app policy content differs.")
    profile = client("bedrock").get_inference_profile(inferenceProfileIdentifier=app["profile_arn"])
    require(profile["status"] == "ACTIVE" and profile["inferenceProfileArn"] == app["profile_arn"]
            and sorted(m["modelArn"] for m in profile["models"]) == app["models"], "Model routing differs.")
    print("App identity, exact policy and model routing: verified.", flush=True)


def verify_monitor(client, props, account):
    iam = client("iam")
    for logical in ("MonitorRole", "ScheduleRole"):
        expected = props[logical]
        name = expected["RoleName"]
        role = iam.get_role(RoleName=name)["Role"]
        require(role["AssumeRolePolicyDocument"] == expected["AssumeRolePolicyDocument"]
                and not role.get("PermissionsBoundary"), "Monitor role trust or boundary differs.")
        attached = iam.list_attached_role_policies(RoleName=name)
        inline = iam.list_role_policies(RoleName=name)
        pol = expected["Policies"][0]
        require(not attached.get("IsTruncated") and not inline.get("IsTruncated")
                and not attached["AttachedPolicies"] and inline["PolicyNames"] == [pol["PolicyName"]]
                and iam.get_role_policy(RoleName=name, PolicyName=pol["PolicyName"])["PolicyDocument"] == pol["PolicyDocument"],
                "Monitor role permissions differ from the approved template.")
    f = props["MonitorFunction"]
    actual = client("lambda").get_function_configuration(FunctionName=f["FunctionName"])
    require(actual["State"] == "Active" and actual.get("LastUpdateStatus", "Successful") == "Successful"
            and actual["Runtime"] == f["Runtime"] and actual["Handler"] == f["Handler"]
            and actual["Timeout"] == f["Timeout"] and actual["MemorySize"] == f["MemorySize"]
            and actual["Environment"]["Variables"] == f["Environment"]["Variables"]
            and actual["Role"] == f"arn:aws:iam::{account}:role/{props['MonitorRole']['RoleName']}",
            "Actual Lambda configuration differs from the approved template.")
    print("Actual roles and Lambda configuration: verified.", flush=True)


def wait_for_install(d, stack_id, candidate, old):
    for _ in range(60):
        info = d["stack_info"]()
        require(info["StackId"] == stack_id, "Stack identity changed.")
        status = info["StackStatus"]
        if status == "UPDATE_COMPLETE":
            body = d["aws"]("cloudformation", "get-template", "--stack-name", stack_id,
                            "--template-stage", "Original")["TemplateBody"]
            body = json.loads(body) if isinstance(body, str) else body
            if body == candidate:
                return
            require(body == old, "Completed stack template is neither approved version.")
        else:
            require(status in ("UPDATE_IN_PROGRESS", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS"),
                    f"Stack status: {status}. Stop and review rollback or failure.")
        print("Waiting for approved monitoring update...", flush=True)
        time.sleep(5)
    raise RuntimeError("Update evidence not complete; use --verify-only. Never execute again.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old-plan", required=True)
    parser.add_argument("--old-plan-sha256", required=True)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--receipt-sha256", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--execute-approved", action="store_true")
    mode.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    require(all(re.fullmatch(r"[a-f0-9]{64}", x) for x in
                (args.old_plan_sha256,args.plan_sha256,args.receipt_sha256)), "Invalid fingerprint.")
    review = load_review()
    p = review["load_preview"]()
    a = p["load_script"]("activate-posture-alerts.py",p["ALERT_SHA"])
    s = a["load_schedule"]()
    d = s["load_script"]("deploy-posture-monitor.py",s["DEPLOY_SHA"])
    ident = d["aws"]("sts","get-caller-identity")
    account = ident["Account"]
    require(re.fullmatch(r"[0-9]{12}",account) and ident["Arn"] == f"arn:aws:iam::{account}:user/srujana-bedrock-lab",
            "Use the approved project lab identity.")
    old_path = Path(args.old_plan).expanduser()
    _, old, _, topic = d["load_plan"](old_path,args.old_plan_sha256,account)
    path = Path(args.plan).expanduser()
    _, candidate, record = review["checked_plan"](path,args.plan_sha256,old,args.old_plan_sha256,p)
    receipt_raw = review["private_read"](path.parent / "change-set-receipt.json",8192)
    require(sha(receipt_raw) == args.receipt_sha256,"Approved review receipt fingerprint differs.")
    receipt = json.loads(receipt_raw)
    info = d["stack_info"]()
    stack_id = info["StackId"]
    verify_receipt(receipt,args.plan_sha256,args.old_plan_sha256,record,account,stack_id)
    d["check_topic"](topic,account)
    app = json.loads(candidate["Resources"]["MonitorFunction"]["Properties"]["Environment"]["Variables"]["POSTURE_CONFIG"])["app"]
    import boto3
    from botocore.config import Config
    session = boto3.Session()
    def client(service):
        return session.client(service,region_name=REGION,config=Config(connect_timeout=5,read_timeout=60,
                              retries={"mode":"standard","total_max_attempts":3}))
    marker = path.parent / "execution-attempt.json"
    success = path.parent / "execution-verified.json"
    if args.execute_approved:
        require(not marker.exists() and not marker.is_symlink() and not success.exists() and not success.is_symlink(),
                "Previous execution attempt exists; use --verify-only.")
        props, alarm = a["verify_enabled"](d,s,old,account,record)
        require(alarm["StateValue"] == "OK","Current monitoring alarm is not healthy.")
        verify_monitor(client,props,account)
        verify_app(client,app)
        c = client("cloudformation")
        change_id = receipt["change_set_id"]
        rows = []
        for page in c.get_paginator("list_change_sets").paginate(StackName=stack_id):
            rows.extend(page["Summaries"])
        require(not any(x["ChangeSetId"] != change_id and x.get("ExecutionStatus") in {"AVAILABLE","UNAVAILABLE"}
                        and x["Status"] not in {"FAILED","DELETE_COMPLETE"} for x in rows),
                "Another pending change set exists; stop before execution.")
        preview = c.describe_change_set(ChangeSetName=change_id,StackName=stack_id)
        require(preview["ChangeSetId"] == change_id,"Change set identity changed.")
        require(review["verify_changes"](preview,stack_id,receipt["change_set_name"]) == receipt["changes"],
                "Change set details differ from the approved receipt.")
        body = c.get_template(StackName=stack_id,ChangeSetName=change_id,TemplateStage="Original")["TemplateBody"]
        require((json.loads(body) if isinstance(body,str) else body) == candidate,"Change set template differs.")
        # One write only. Preserve a marker even if the API response is lost.
        state = {"receipt_sha256":args.receipt_sha256,"candidate_sha256":args.plan_sha256,
                 "change_set_id":change_id,"requested_ms":int(time.time()*1000)}
        save_once(marker,state)
        write = session.client("cloudformation",region_name=REGION,config=Config(connect_timeout=5,read_timeout=60,
                               retries={"mode":"standard","total_max_attempts":1}))
        print("Verified approved change set. Executing once with rollback enabled.",flush=True)
        write.execute_change_set(ChangeSetName=change_id,StackName=stack_id,DisableRollback=False,
                                 ClientRequestToken=receipt["change_set_name"])
    else:
        state = json.loads(review["private_read"](marker,8192))
        require(state["receipt_sha256"] == args.receipt_sha256 and state["candidate_sha256"] == args.plan_sha256
                and state["change_set_id"] == receipt["change_set_id"],"Execution marker differs.")
        print("Read-only verification of the previous execution attempt.",flush=True)
    wait_for_install(d,stack_id,candidate,old)
    props, alarm = a["verify_enabled"](d,s,candidate,account,record)
    verify_monitor(client,props,account)
    verify_app(client,app)
    require(alarm["StateValue"] == "OK","Updated alarm is not OK; review before final tests.")
    proof = {"receipt_sha256":args.receipt_sha256,"candidate_sha256":args.plan_sha256,
             "resource_sha256":record["resource_sha256"],"requested_ms":state["requested_ms"],
             "installed":True}
    if success.exists() or success.is_symlink():
        require(json.loads(review["private_read"](success,8192)) == proof,"Existing installation receipt differs.")
    else:
        save_once(success,proof)
    print("Stage 6.4b2 installation: PASS. Same eight physical resources; alarm and schedule enabled.",flush=True)
    print("Application policy unchanged; 16-check monitor installed. Runtime and scheduled tests still pending.",flush=True)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print("STOP:",str(exc) if type(exc) is RuntimeError else "AWS or local verification failed. Check execution state; do not retry execution.",
              file=sys.stderr)
        sys.exit(1)
