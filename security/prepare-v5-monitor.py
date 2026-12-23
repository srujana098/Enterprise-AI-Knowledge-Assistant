#!/usr/bin/env python3
"""Read-only Phase 2 preview. Never creates a change set or updates AWS."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import types

REGION = "us-east-1"
OLD_MONITOR_PIN = "439e40d5be3fa2387081cf906d60e1f1e1feef69041a6c48cbee1b38ae754c61"
CURRENT_MONITOR_PIN = "c4ec07fdc6114daf5be8e7cda53ccc690a095fa59c4639763c85e38f2128e338"
CURRENT_CHANGE_PIN = "efda32c8322db59ac78fdea9ea933f9e810896acaa7adfc2a199ebd7fd56c77c"
BASELINE_PIN = "9eec6e7e0643bbafb926c46d541469150b46a9b5d557f052114c07682bdaaa44"
FIX_PIN = "9a0e8dfb28ebcff9e3ed9421cc96e1e9b72227f10a51e73bb2e23a6857760ac1"
ROLE_TEST_PIN = "ba772e29bee6f0cdce8e65d8552b681d148dadaed66ee4492eeddce7c69a4667"
INSTALL_PIN = "7079d6206efc0f70a4745d4cfd4c6c8c676d8ffe7f47fdab9e548ab1d49cbf87"
V5_POLICY_PIN = "240e21769a869f9f8d594ae8fb4cc6c1f770f73150aa6b635a22421fe633570f"
OLD_POLICY_PIN = "59476e1dbdc0f4946f2ab9fdc13bccc395199e482e46177eb9819ae1c8f6e1d1"
EXTRA_CHECKS = {"S3_OWNER_ENFORCED", "S3_NO_BUCKET_POLICY", "KB_ROLE_TRUST",
                "KB_ROLE_POLICIES", "APP_ACTIVE_KEY_COUNT"}
CHECKS = {"S3_PUBLIC_ACCESS","S3_ENCRYPTION","S3_VERSIONING","S3_SOURCE_INVENTORY",
          "DOCUMENT_1","DOCUMENT_2","DOCUMENT_3","KNOWLEDGE_BASE","KNOWLEDGE_SOURCE",
          "GUARDRAIL_VERSION","RAW_LOGGING_OFF","SIGNING_KEY_ALIAS","APP_IDENTITY",
          "APP_PERMISSION_ATTACHMENTS","APP_POLICY_DOCUMENT","INFERENCE_PROFILE"} | EXTRA_CHECKS

EXTRA = '''
    kb_role = cfg["kb_role"]
    role_name = kb_role["arn"].rsplit("/", 1)[1]

    def fingerprint(doc):
        return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def owner_enforced():
        return s3.get_bucket_ownership_controls(**common)["OwnershipControls"]["Rules"] == [
            {"ObjectOwnership": "BucketOwnerEnforced"}]
    test("S3_OWNER_ENFORCED", owner_enforced)

    def no_bucket_policy():
        try:
            s3.get_bucket_policy(**common)
        except Exception as exc:
            # Only explicit absence is healthy; access denial or an error is failure.
            return getattr(exc, "response", {}).get("Error", {}).get("Code") == "NoSuchBucketPolicy"
        return False
    test("S3_NO_BUCKET_POLICY", no_bucket_policy)

    def kb_trust():
        info = agent.get_knowledge_base(knowledgeBaseId=cfg["kb"])["knowledgeBase"]
        role = iam.get_role(RoleName=role_name)["Role"]
        return (info["roleArn"] == kb_role["arn"] and role["Arn"] == kb_role["arn"]
                and role["RoleId"] == kb_role["id"] and not role.get("PermissionsBoundary")
                and fingerprint(role["AssumeRolePolicyDocument"]) == kb_role["trust_sha256"])
    test("KB_ROLE_TRUST", kb_trust)

    def kb_policies():
        a = iam.list_attached_role_policies(RoleName=role_name)
        i = iam.list_role_policies(RoleName=role_name)
        if (a.get("IsTruncated") or i.get("IsTruncated")
                or sorted(p["PolicyArn"] for p in a["AttachedPolicies"]) != sorted(kb_role["managed"])
                or sorted(i["PolicyNames"]) != sorted(kb_role["inline"])):
            return False
        for name, pin in kb_role["inline"].items():
            if fingerprint(iam.get_role_policy(RoleName=role_name, PolicyName=name)["PolicyDocument"]) != pin:
                return False
        for arn, pin in kb_role["managed"].items():
            p = iam.get_policy(PolicyArn=arn)["Policy"]
            if p["AttachmentCount"] != 1:
                return False
            version = p["DefaultVersionId"]
            v = iam.get_policy_version(PolicyArn=arn, VersionId=version)["PolicyVersion"]
            if v["VersionId"] != version or v["IsDefaultVersion"] is not True or fingerprint(v["Document"]) != pin:
                return False
        return True
    test("KB_ROLE_POLICIES", kb_policies)

    def app_keys():
        result = iam.list_access_keys(UserName=user_name)
        return (not result.get("IsTruncated") and
                sum(x["Status"] == "Active" for x in result["AccessKeyMetadata"]) == 1)
    test("APP_ACTIVE_KEY_COUNT", app_keys)
'''

def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def load_module(path, pin, name):
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and 0 < path.stat().st_size <= 65536, "Missing or invalid prerequisite script.")
    raw = path.read_bytes()
    require(sha(raw) == pin, "Prerequisite script fingerprint mismatch.")
    m = types.ModuleType(name)
    sys.modules[name] = m
    exec(compile(raw, path.name, "exec"), m.__dict__)
    return m


def normalized(value):
    if isinstance(value, dict):
        return {k: normalized(v) for k, v in value.items()}
    if isinstance(value, list):
        return sorted((normalized(v) for v in value), key=lambda x: json.dumps(x, sort_keys=True))
    return value


def safe_arn(value, prefix):
    require(isinstance(value, str) and value.startswith(prefix)
            and not any(c in value for c in ("*", "?", "$", "\n", "\r"))
            and len(value) > len(prefix), "Unexpected or wildcard resource ARN.")
    return value


def kb_expected(base, kb, role, fix, account):
    """Derive exact post-fix documents from the reviewed *pre-fix* baseline."""
    require(base["account"] == account and kb["status"] == "ACTIVE"
            and kb["roleArn"] == base["role_arn"] == role["Arn"]
            and bool(role.get("RoleId")) and not role.get("PermissionsBoundary"),
            "Knowledge Base role identity changed.")
    arn = safe_arn(role["Arn"], f"arn:aws:iam::{account}:role/")
    kb_arn = kb["knowledgeBaseArn"]
    trust = fix.trust_candidate(base["trust"], account, kb_arn)
    require(role["AssumeRolePolicyDocument"] == trust, "Hardened KB trust differs.")
    managed, inline = {}, {}
    removed = 0
    embedding = kb["knowledgeBaseConfiguration"]["vectorKnowledgeBaseConfiguration"]["embeddingModelArn"]
    for row in base["identity_policies"]:
        doc = row["document"]
        if row["type"] == "inline":
            fix.metric_scope(doc)
            require(row["name"] not in inline and bool(row["name"]), "Unexpected inline policy name.")
            inline[row["name"]] = sha(canonical(doc))
        elif row["type"] == "managed":
            policy = safe_arn(row["arn"], f"arn:aws:iam::{account}:policy/")
            require(policy not in managed, "Duplicate managed policy.")
            if any(set(fix.as_list(s["Action"])) == fix.MARKET for s in doc["Statement"]):
                doc = fix.model_candidate(doc, embedding)
                removed += 1
            managed[policy] = sha(canonical(doc))
        else:
            raise RuntimeError("Unexpected baseline policy type.")
    require(len(managed) == 3 and len(inline) == 1 and removed == 1, "Unexpected prior policy inventory.")
    return {"arn": arn, "id": role["RoleId"], "trust_sha256": sha(canonical(trust)),
            "managed": managed, "inline": inline}


def build_candidate(current, kb_role, policy_pin):
    require(policy_pin == V5_POLICY_PIN, "Wrong approved candidate policy hash.")
    t = copy.deepcopy(current)
    r = t["Resources"]
    require(len(r) == 8, "Unexpected monitor resource inventory.")
    f = r["MonitorFunction"]["Properties"]
    env = f["Environment"]["Variables"]
    cfg = json.loads(env["POSTURE_CONFIG"])
    account = cfg["account"]
    app = cfg["app"]
    require(app["policy_version"] == "v3" and app["policy_sha256"] == OLD_POLICY_PIN
            and "kb_role" not in cfg, "Current monitor baseline differs.")
    # Exact active policy hash remains mandatory. Read the real default ID
    # rather than predicting an IAM version number before creating a version.
    app.pop("policy_version")
    app["policy_sha256"] = policy_pin
    cfg["kb_role"] = kb_role
    env["POSTURE_CONFIG"] = json.dumps(cfg, sort_keys=True, separators=(",", ":"))
    require(sum(len(k.encode()) + len(v.encode()) for k, v in env.items()) < 3500,
            "Monitor environment exceeds private preview safety bound.")
    code = f["Code"]["ZipFile"]
    old = '''        if p["DefaultVersionId"] != app["policy_version"] or p["AttachmentCount"] != 1:
            return False
        v = iam.get_policy_version(PolicyArn=app["policy_arn"],
                                   VersionId=app["policy_version"])["PolicyVersion"]
        raw = json.dumps(v["Document"], sort_keys=True, separators=(",", ":")).encode()
        return (v["IsDefaultVersion"] is True and v["VersionId"] == app["policy_version"]
                and hashlib.sha256(raw).hexdigest() == app["policy_sha256"])'''
    new = '''        default_version = p["DefaultVersionId"]
        if p["AttachmentCount"] != 1:
            return False
        v = iam.get_policy_version(PolicyArn=app["policy_arn"],
                                   VersionId=default_version)["PolicyVersion"]
        raw = json.dumps(v["Document"], sort_keys=True, separators=(",", ":")).encode()
        return (v["IsDefaultVersion"] is True and v["VersionId"] == default_version
                and hashlib.sha256(raw).hexdigest() == app["policy_sha256"])'''
    require(code.count(old) == 1 and code.count("    return checks, failures\n") == 1,
            "Current Lambda check code differs.")
    code = code.replace(old, new).replace("    return checks, failures\n", EXTRA + "    return checks, failures\n")
    compile(code, "index.py", "exec")
    f["Code"]["ZipFile"] = code
    require(f["Timeout"] == 60, "Unexpected old Lambda timeout.")
    f["Timeout"] = 90
    policy = r["MonitorRole"]["Properties"]["Policies"][0]["PolicyDocument"]
    bucket = safe_arn("arn:aws:s3:::" + cfg["bucket"], "arn:aws:s3:::")
    role_arn = safe_arn(kb_role["arn"], f"arn:aws:iam::{account}:role/")
    model_policies = sorted(safe_arn(p, f"arn:aws:iam::{account}:policy/") for p in kb_role["managed"])
    app_arn = safe_arn(app["user_arn"], f"arn:aws:iam::{account}:user/")
    policy["Statement"].extend([
        {"Effect": "Allow", "Action": ["s3:GetBucketOwnershipControls", "s3:GetBucketPolicy"], "Resource": bucket},
        {"Effect": "Allow", "Action": ["iam:GetRole", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies",
                                       "iam:GetRolePolicy"], "Resource": role_arn},
        {"Effect": "Allow", "Action": ["iam:GetPolicy", "iam:GetPolicyVersion"], "Resource": model_policies},
        {"Effect": "Allow", "Action": "iam:ListAccessKeys", "Resource": app_arn},
    ])
    require(set(r) == set(current["Resources"])
            and {k for k in r if r[k] != current["Resources"][k]} == {"MonitorRole", "MonitorFunction"},
            "Unexpected template change.")
    return t, policy


def expected_evaluation(checks, failures):
    require(len(checks) == 21 and set(checks) == CHECKS, "Incomplete monitor check inventory.")
    require(failures == ["APP_POLICY_DOCUMENT"], "Unexpected pre-activation check failures.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--review-dir", type=Path, required=True)
    p.add_argument("--app-plan-dir", type=Path, required=True)
    p.add_argument("--policy-preview-dir", type=Path, required=True)
    p.add_argument("--kb-baseline", type=Path, required=True)
    p.add_argument("--original-monitor", type=Path, required=True)
    p.add_argument("--current-monitor", type=Path, required=True)
    args = p.parse_args()
    os.umask(0o077)
    rt = load_module(args.review_dir / "test-v5-restricted-role.py", ROLE_TEST_PIN, "verified_v5_role_test")
    helper = rt.module(Path.home() / "test-app-aws.py", rt.HELPER_PIN, "verified_role_helper")
    preview = rt.module(args.review_dir / "preview-v5-hardening-fixed.py", rt.PREVIEW_PIN, "verified_policy_preview")
    core = rt.module(args.review_dir / "secure_rag.py", rt.CORE_PIN, "verified_v5_core")
    fix = load_module(args.review_dir / "fix-v5-kb-access.py", FIX_PIN, "verified_kb_fix")
    install = load_module(Path.home() / "execute-final-posture-changeset.py", INSTALL_PIN, "verified_install")
    rt.private_folder(args.app_plan_dir, "enterprise-ai-app-plan-")
    rt.private_folder(args.policy_preview_dir, "enterprise-ai-v5-policy-preview-")
    values = helper.parse_config(rt.read_pinned(helper, args.app_plan_dir / "app-security-secrets.toml", rt.CONFIG_PIN))
    settings = core.verify_settings(values)
    require(core.RESPONSE_SCHEMA_VERSION == 5 and settings.region == REGION, "Unexpected app candidate.")
    account = settings.manifest["account"]
    old_policy = json.loads(rt.read_pinned(helper, args.app_plan_dir / "app-policy-candidate.json", OLD_POLICY_PIN))
    candidate_policy = json.loads(rt.read_pinned(helper, args.policy_preview_dir / "candidate.json", V5_POLICY_PIN))
    require(candidate_policy == preview.guarded_policy(old_policy,
            f"arn:aws:bedrock:{REGION}:{account}:guardrail/{settings.guardrail_id}"), "Candidate policy differs.")
    receipt = json.loads(helper.private_read(args.policy_preview_dir / rt.RECEIPT))
    require(receipt["account"] == account and receipt["policy_sha256"] == V5_POLICY_PIN
            and receipt["tests_passed"] == 11 and receipt["cleaned"] is True
            and re.fullmatch(r"[a-f0-9]{12}", receipt["run_id"])
            and receipt["role_name"] == "enterprise-ai-app-test-" + receipt["run_id"], "Restricted-role receipt differs.")
    base = json.loads(rt.read_pinned(helper, args.kb_baseline, BASELINE_PIN))

    import boto3
    from botocore.config import Config
    session = boto3.Session()
    def client(name):
        return session.client(name, region_name=REGION, config=Config(connect_timeout=5, read_timeout=45,
                              retries={"total_max_attempts": 1}))
    identity = client("sts").get_caller_identity()
    require(identity["Account"] == account and identity["Arn"] ==
            f"arn:aws:iam::{account}:user/{helper.LAB}", "Use the approved project lab identity.")
    iam = client("iam")
    require(helper.get_role(iam, receipt["role_name"]) is None, "Temporary role still exists.")
    rt.verify_live(iam, account, old_policy)
    rt.verify_bedrock(client("bedrock"), settings)
    versions = iam.list_policy_versions(PolicyArn=f"arn:aws:iam::{account}:policy/{rt.POLICY_NAME}")
    require(not versions.get("IsTruncated") and len(versions["Versions"]) < 5, "No empty version slot; review.")
    print("Exact candidate, 11/11 receipt, removed test role and live v3 policy: verified.", flush=True)

    review = install.load_review()
    previous = review["load_preview"]()
    alerts = previous["load_script"]("activate-posture-alerts.py", previous["ALERT_SHA"])
    schedule = alerts["load_schedule"]()
    deploy = schedule["load_script"]("deploy-posture-monitor.py", schedule["DEPLOY_SHA"])
    _, original, _, topic = deploy["load_plan"](args.original_monitor, OLD_MONITOR_PIN, account)
    _, current, record = review["checked_plan"](args.current_monitor, CURRENT_MONITOR_PIN, original,
                                                 OLD_MONITOR_PIN, previous)
    change = review["private_read"](args.current_monitor.parent / "change-set-receipt.json", 8192)
    require(sha(change) == CURRENT_CHANGE_PIN, "Previous monitor change receipt differs.")
    install.verify_receipt(json.loads(change), CURRENT_MONITOR_PIN, OLD_MONITOR_PIN, record,
                           account, deploy["stack_info"]()["StackId"])
    installed = json.loads(review["private_read"](args.current_monitor.parent / "execution-verified.json", 8192))
    require(installed["installed"] is True and installed["candidate_sha256"] == CURRENT_MONITOR_PIN
            and installed["receipt_sha256"] == CURRENT_CHANGE_PIN
            and installed["resource_sha256"] == record["resource_sha256"], "Monitor installation receipt differs.")
    deploy["check_topic"](topic, account)
    props, alarm = alerts["verify_enabled"](deploy, schedule, current, account, record)
    require(alarm["StateValue"] == "OK", "Existing alarm is not healthy.")
    install.verify_monitor(client, props, account)
    original_cfg = json.loads(props["MonitorFunction"]["Environment"]["Variables"]["POSTURE_CONFIG"])
    install.verify_app(client, original_cfg["app"])

    kb = client("bedrock-agent").get_knowledge_base(knowledgeBaseId=settings.kb_id)["knowledgeBase"]
    require(kb["knowledgeBaseArn"] == f"arn:aws:bedrock:{REGION}:{account}:knowledge-base/{settings.kb_id}",
            "Knowledge Base differs.")
    role_arn = safe_arn(base["role_arn"], f"arn:aws:iam::{account}:role/")
    role = iam.get_role(RoleName=role_arn.rsplit("/", 1)[1])["Role"]
    expected_role = kb_expected(base, kb, role, fix, account)
    prepared, monitor_policy = build_candidate(current, expected_role, V5_POLICY_PIN)
    # KMS policy explicitly does not authorize the monitor. Keep its successful
    # grant audit point-in-time; do not expand signing-key access just for monitoring.
    kms = client("kms")
    meta = kms.describe_key(KeyId=base["key_id"])["KeyMetadata"]
    require(meta["KeyState"] == "Enabled" and meta["KeyUsage"] == "SIGN_VERIFY"
            and meta["AWSAccountId"] == account and meta["KeyId"] == base["key_id"]
            and sha(kms.get_public_key(KeyId=base["key_id"])["PublicKey"]) == values["APP_INTEGRITY_PUBLIC_KEY_SHA256"]
            and normalized(json.loads(kms.get_key_policy(KeyId=base["key_id"], PolicyName="default")["Policy"])) == normalized(base["key_policy"]),
            "KMS key or policy differs from the reviewed baseline.")
    print("Signing key state, public key pin and restored key policy: verified (lab identity).", flush=True)
    print("Key grant inventory remains the earlier point-in-time check; no KMS permissions expanded.", flush=True)

    # Evaluate the new checks once under the lab identity without running the
    # monitor handler, publishing metrics, invoking a model or writing anything.
    ns = {"__name__": "verified_candidate_monitor"}
    f = prepared["Resources"]["MonitorFunction"]["Properties"]
    exec(compile(f["Code"]["ZipFile"], "index.py", "exec"), ns)
    cfg = json.loads(f["Environment"]["Variables"]["POSTURE_CONFIG"])
    checks, failures = ns["evaluate"](cfg, {k: client(k) for k in
        ("s3", "bedrock", "bedrock-agent", "kms", "cloudwatch", "iam")})
    print("Read-only pre-activation check results:", len(checks) - len(failures), "/", len(checks), flush=True)
    print("Failed check labels:", ", ".join(x for x in failures if x in CHECKS) or "none", flush=True)
    expected_evaluation(checks, failures)
    print("Expected candidate-policy mismatch only: live v3 remains active.", flush=True)
    findings = preview.policy_findings(client("accessanalyzer"), canonical(monitor_policy).decode())
    print("Monitor IAM policy validation findings:", len(findings), flush=True)
    for finding in findings:
        print("Finding:", finding.get("findingType", "UNKNOWN"), finding.get("issueCode", "UNKNOWN"))
    require(not findings, "Monitor IAM candidate requires review.")
    raw = canonical(prepared)
    require(len(raw) <= 51200, "CloudFormation template exceeds inline size limit.")
    client("cloudformation").validate_template(TemplateBody=raw.decode())
    out = Path(tempfile.mkdtemp(prefix="enterprise-ai-v5-monitor-preview-", dir=Path.home()))
    (out / "monitoring-template.json").write_bytes(raw)
    (out / "preview-receipt.json").write_bytes(canonical({
        "source_plan_sha256": CURRENT_MONITOR_PIN, "candidate_sha256": sha(raw),
        "resource_sha256": record["resource_sha256"], "app_policy_sha256": V5_POLICY_PIN,
        "expected_checks": sorted(CHECKS), "expected_pre_activation_failure": "APP_POLICY_DOCUMENT"}))
    print("Private monitoring preview:", "~/" + out.name, flush=True)
    print("Template SHA-256:", sha(raw), flush=True)
    print("Phase 2 monitoring preview: PASS (21 planned checks; two existing resources modified).", flush=True)
    print("No AWS resources, policies, metrics, model calls or live app changed. Do not execute this template yet.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print("STOP:", str(exc) if type(exc) is RuntimeError else type(exc).__name__, file=sys.stderr)
        sys.exit(1)
