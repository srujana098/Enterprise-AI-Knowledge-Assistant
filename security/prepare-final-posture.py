#!/usr/bin/env python3
"""Stage 6.4a: preview final app posture checks without changing AWS resources."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

ALERT_SHA = "2fb2346851d2577e92b135087ff7f85affefcd898875464f9e94e0913e69f116"
RETRY_SHA = "dadb6bdbcb663e3796af225ac997a24ce26c0ff976c19a63ca44a1d2409c022b"
METRICS = ("Invocations", "InvocationsIntervened")
APP_CHECKS = {"APP_IDENTITY", "APP_PERMISSION_ATTACHMENTS", "APP_POLICY_DOCUMENT", "INFERENCE_PROFILE"}

EXTRA_CODE = '''
    iam = c["iam"]
    app = cfg["app"]
    user_name = app["user_name"]

    def app_identity():
        u = iam.get_user(UserName=user_name)["User"]
        return (u["UserName"] == user_name and u["Arn"] == app["user_arn"]
                and u["UserId"] == app["user_id"] and not u.get("PermissionsBoundary"))
    test("APP_IDENTITY", app_identity)

    def app_attachments():
        a = iam.list_attached_user_policies(UserName=user_name)
        inline = iam.list_user_policies(UserName=user_name)
        groups = iam.list_groups_for_user(UserName=user_name)
        return (not any(x.get("IsTruncated") for x in (a, inline, groups))
                and a["AttachedPolicies"] == [{"PolicyName": app["policy_name"], "PolicyArn": app["policy_arn"]}]
                and not inline["PolicyNames"] and not groups["Groups"])
    test("APP_PERMISSION_ATTACHMENTS", app_attachments)

    def app_policy():
        p = iam.get_policy(PolicyArn=app["policy_arn"])["Policy"]
        if p["DefaultVersionId"] != app["policy_version"] or p["AttachmentCount"] != 1:
            return False
        v = iam.get_policy_version(PolicyArn=app["policy_arn"],
                                   VersionId=app["policy_version"])["PolicyVersion"]
        raw = json.dumps(v["Document"], sort_keys=True, separators=(",", ":")).encode()
        return (v["IsDefaultVersion"] is True and v["VersionId"] == app["policy_version"]
                and hashlib.sha256(raw).hexdigest() == app["policy_sha256"])
    test("APP_POLICY_DOCUMENT", app_policy)

    def profile():
        p = br.get_inference_profile(inferenceProfileIdentifier=app["profile_arn"])
        return (p["status"] == "ACTIVE" and p["inferenceProfileArn"] == app["profile_arn"]
                and sorted(m["modelArn"] for m in p["models"]) == app["models"])
    test("INFERENCE_PROFILE", profile)
'''


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def load_script(name, pin):
    path = Path.home() / name
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and 0 < path.stat().st_size <= 60000, f"Missing verified prerequisite script: {name}.")
    code = path.read_bytes()
    require(digest(code) == pin, f"Prerequisite script digest mismatch: {name}.")
    ns = {"__name__": "verified_" + name.replace("-", "_").replace(".", "_")}
    exec(compile(code, name, "exec"), ns)
    return ns


def build_template(old, app):
    t = copy.deepcopy(old)
    r = t["Resources"]
    require(len(r) == 8 and "MonitorRole" in r and "MonitorFunction" in r,
            "Unexpected original stack inventory.")
    function = r["MonitorFunction"]["Properties"]
    variables = function["Environment"]["Variables"]
    cfg = json.loads(variables["POSTURE_CONFIG"])
    require("app" not in cfg and cfg["account"] == app["user_arn"].split(":")[4],
            "Unexpected app monitor account or existing integration.")
    cfg["app"] = app
    variables["POSTURE_CONFIG"] = json.dumps(cfg, separators=(",", ":"))
    require(len(variables["POSTURE_CONFIG"].encode()) < 3500,
            "Private Lambda environment may exceed the safe size.")
    code = function["Code"]["ZipFile"]
    old_clients = '("s3", "bedrock", "bedrock-agent", "kms", "cloudwatch")'
    require(code.count(old_clients) == 1 and code.count("    return checks, failures\n") == 1,
            "Approved Lambda code structure differs.")
    code = code.replace(old_clients, '("s3", "bedrock", "bedrock-agent", "kms", "cloudwatch", "iam")')
    code = code.replace("    return checks, failures\n", EXTRA_CODE + "    return checks, failures\n")
    compile(code, "index.py", "exec")
    function["Code"]["ZipFile"] = code
    function["Timeout"] = 60
    policy = r["MonitorRole"]["Properties"]["Policies"][0]["PolicyDocument"]
    statements = policy["Statement"]
    statements.extend([
        {"Effect": "Allow", "Action": ["iam:GetUser", "iam:ListAttachedUserPolicies",
            "iam:ListUserPolicies", "iam:ListGroupsForUser"], "Resource": app["user_arn"]},
        {"Effect": "Allow", "Action": ["iam:GetPolicy", "iam:GetPolicyVersion"],
         "Resource": app["policy_arn"]},
        {"Effect": "Allow", "Action": "bedrock:GetInferenceProfile", "Resource": app["profile_arn"]},
    ])
    require(len(r) == 8 and set(r) == set(old["Resources"])
            and all(r[k] == old["Resources"][k] for k in r if k not in {"MonitorRole", "MonitorFunction"}),
            "Unexpected resource template modification.")
    require(all(not any(c in x["Resource"] for c in ("*", "?", "${"))
                for x in statements[-3:]), "New monitor permissions are not resource-scoped.")
    return t, policy


def metric_inventory(cw, guardrail_arn, version):
    expected = {"GuardrailArn": guardrail_arn, "GuardrailVersion": version}
    found = {}
    for name in METRICS:
        paginator = cw.get_paginator("list_metrics")
        matches = []
        for page in paginator.paginate(Namespace="AWS/Bedrock/Guardrails", MetricName=name,
                                       Dimensions=[{"Name": k, "Value": v} for k, v in expected.items()]):
            matches.extend(m for m in page["Metrics"]
                           if {d["Name"]: d["Value"] for d in m["Dimensions"]} == expected)
        found[name] = len(matches)
        print(f"Native guardrail {name}: exact version metric series={len(matches)}", flush=True)
    return found


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--old-plan", required=True)
    p.add_argument("--old-plan-sha256", required=True)
    p.add_argument("--app-plan-dir", required=True)
    p.add_argument("--config-sha256", required=True)
    p.add_argument("--policy-sha256", required=True)
    args = p.parse_args()
    os.umask(0o077)
    for value in (args.old_plan_sha256, args.config_sha256, args.policy_sha256):
        require(re.fullmatch(r"[0-9a-f]{64}", value), "Invalid plan fingerprint.")
    a = load_script("activate-posture-alerts.py", ALERT_SHA)
    r = load_script("retry-live-policy.py", RETRY_SHA)
    s = a["load_schedule"]()
    d = s["load_script"]("deploy-posture-monitor.py", s["DEPLOY_SHA"])
    v = r["load_verified"]("test-app-aws.py", r["TEST_SHA"])
    folder = Path(args.app_plan_dir).expanduser()
    require(folder.is_dir() and not folder.is_symlink() and folder.resolve().parent == Path.home().resolve()
            and re.fullmatch(r"enterprise-ai-app-plan-[a-z0-9_]+", folder.name)
            and folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077,
            "Use the original private app plan folder.")
    _, settings, candidate, backup, prep = v["load_candidate"](folder, args.config_sha256, args.policy_sha256)
    account = settings.manifest["account"]
    import boto3
    from botocore.config import Config
    session = boto3.Session()
    def client(service):
        return session.client(service, region_name=settings.region,
                              config=Config(connect_timeout=5, read_timeout=60,
                                            retries={"total_max_attempts": 4, "mode": "standard"}))
    ident = client("sts").get_caller_identity()
    require(ident["Account"] == account and ident["Arn"] == f"arn:aws:iam::{account}:user/{v['LAB']}",
            "Use the approved IAM lab identity.")
    plan = json.loads(v["private_read"](folder / r["RECEIPT"]))
    active = json.loads(v["private_read"](folder / r["ACTIVATION"]))
    require(plan["prepared"] is True and plan["account"] == account
            and plan["policy_arn"] == backup["policy_arn"]
            and plan["policy_sha256"] == args.policy_sha256
            and plan["config_sha256"] == args.config_sha256
            and plan["original_default"] == backup["default_version"]
            and active["activated"] is True and active["policy_sha256"] == args.policy_sha256
            and active["candidate_version"] == plan["candidate_version"]
            and active["original_default"] == backup["default_version"], "Active app policy receipt differs.")
    iam = client("iam")
    current, user_arn = r["verify_state"](iam, backup, candidate, plan, account, prep)
    require(current == plan["candidate_version"], "Final tested policy is not the default.")
    user = iam.get_user(UserName=prep["APP_USER"])["User"]
    require(user["Arn"] == user_arn and user.get("UserId"), "App identity changed.")
    require(digest(canonical(candidate)) == args.policy_sha256, "Policy canonical fingerprint mismatch.")
    models = sorted(f"arn:aws:bedrock:{region}::foundation-model/{prep['MODEL']}" for region in prep["REGIONS"])
    profile = client("bedrock").get_inference_profile(inferenceProfileIdentifier=settings.model_arn)
    require(profile["status"] == "ACTIVE" and profile["inferenceProfileArn"] == settings.model_arn
            and sorted(x["modelArn"] for x in profile["models"]) == models, "Approved profile changed.")
    app = {"user_name": prep["APP_USER"], "user_arn": user_arn, "user_id": user["UserId"],
           "policy_name": prep["APP_POLICY"], "policy_arn": backup["policy_arn"],
           "policy_version": current, "policy_sha256": args.policy_sha256,
           "profile_arn": settings.model_arn, "models": models}
    print("Actual app identity, active policy and inference profile: verified.", flush=True)
    old_path = Path(args.old_plan).expanduser()
    old_raw, old, cfg, topic = d["load_plan"](old_path, args.old_plan_sha256, account)
    d["check_topic"](topic, account)
    record = s["read_receipt"](old_path.parent / "schedule-activation-receipt.json")
    require(record["plan_sha256"] == args.old_plan_sha256
            and re.fullmatch(r"[0-9a-f]{64}", record["resource_sha256"]), "Original monitor receipt differs.")
    props, alarm = a["verify_enabled"](d, s, old, account, record)
    print("Existing alarm state:", alarm["StateValue"], flush=True)
    require(alarm["StateValue"] == "OK", "Current monitoring alarm is not healthy; investigate before updating.")
    # Verify existing monitor role permissions and actual Lambda config before
    # preparing the change; do not silently overwrite existing drift.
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
                "Monitor role permissions differ from the original template.")
    f = props["MonitorFunction"]
    current_fn = client("lambda").get_function_configuration(FunctionName=f["FunctionName"])
    require(current_fn["State"] == "Active" and current_fn.get("LastUpdateStatus", "Successful") == "Successful"
            and current_fn["Runtime"] == f["Runtime"] and current_fn["Handler"] == f["Handler"]
            and current_fn["Timeout"] == f["Timeout"] and current_fn["MemorySize"] == f["MemorySize"]
            and current_fn["Environment"]["Variables"] == f["Environment"]["Variables"]
            and current_fn["Role"] == f"arn:aws:iam::{account}:role/{props['MonitorRole']['RoleName']}",
            "Existing Lambda configuration differs.")
    print("Existing monitor role permissions and Lambda configuration: verified.", flush=True)
    t, monitor_policy = build_template(old, app)
    analyzer = client("accessanalyzer")
    findings = []
    args_for_validation = {"policyType": "IDENTITY_POLICY", "policyDocument": json.dumps(monitor_policy)}
    for _ in range(10):
        page = analyzer.validate_policy(**args_for_validation)
        findings.extend(page["findings"])
        if not page.get("nextToken"):
            break
        args_for_validation["nextToken"] = page["nextToken"]
    else:
        raise RuntimeError("Policy validation pagination exceeded the review limit.")
    print("Updated monitor IAM Access Analyzer findings:", len(findings), flush=True)
    for finding in findings:
        print("Policy finding:", finding["findingType"], finding["issueCode"], flush=True)
    require(not findings, "Review monitor policy findings before proceeding.")
    raw = canonical(t)
    require(len(raw) <= 51200, "CloudFormation inline template exceeds its size limit.")
    client("cloudformation").validate_template(TemplateBody=raw.decode())
    print("CloudFormation candidate template: valid; same eight resources.", flush=True)
    metrics = metric_inventory(client("cloudwatch"),
                               f"arn:aws:bedrock:{settings.region}:{account}:guardrail/{settings.guardrail_id}",
                               settings.guardrail_version)
    directory = Path(tempfile.mkdtemp(prefix="enterprise-ai-final-posture-plan-", dir=Path.home()))
    (directory / "monitoring-template.json").write_bytes(raw)
    (directory / "preview-receipt.json").write_bytes(canonical({
        "source_plan_sha256": args.old_plan_sha256, "candidate_sha256": digest(raw),
        "resource_sha256": record["resource_sha256"], "app_policy_sha256": args.policy_sha256,
        "app_config_sha256": args.config_sha256, "guardrail_metric_series": metrics}))
    print("Private final monitor plan:", "~/" + directory.name, flush=True)
    print("Final monitor template SHA-256:", digest(raw), flush=True)
    print("Planned checks: 16 total (12 existing + 4 app security checks).", flush=True)
    print("Stage 6.4a preview: PASS. No stack, policy, dashboard, source or application changes.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print("STOP:", str(exc) if type(exc) is RuntimeError else "AWS or local check failed; preview incomplete.",
              file=sys.stderr, flush=True)
        sys.exit(1)
