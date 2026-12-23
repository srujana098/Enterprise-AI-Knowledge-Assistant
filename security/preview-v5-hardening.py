#!/usr/bin/env python3
"""Read-only review and IAM candidate preview. No cloud writes or model invocation."""
import argparse
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import types

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

REGION = "us-east-1"
CORE_PIN = "5b01ec3686286bfdf1ba6282d67478cccb89a4e0f0a80dff6297d906b75e617e"
APP_USER = "enterprise-ai-streamlit-deploy"
POLICY_NAME = "EnterpriseAIStreamlitBedrockAccess"
KEY_ALIAS = "alias/enterprise-ai-document-integrity"
CONFIG_PIN = "c59222e96d0e4b6ff0c048508fc09eb19fa2b02bd8d2c5e88af686c1c47098de"
POLICY_PIN = "59476e1dbdc0f4946f2ab9fdc13bccc395199e482e46177eb9819ae1c8f6e1d1"

def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def private_bytes(path, pin):
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and not path.stat().st_mode & 0o077 and path.stat().st_size <= 64000,
            "Expected a protected private plan file.")
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == pin, "Plan fingerprint mismatch.")
    return raw


def guarded_policy(policy, guardrail_arn):
    candidate = copy.deepcopy(policy)
    invoke = [s for s in candidate["Statement"] if s.get("Action") == "bedrock:InvokeModel"]
    require(len(invoke) == 2 and all(s["Effect"] == "Allow" for s in invoke),
            "Unexpected original inference policy.")
    versioned = guardrail_arn + ":2"
    for statement in invoke:
        statement.setdefault("Condition", {}).setdefault("StringEquals", {})[
            "bedrock:GuardrailIdentifier"] = versioned
    candidate["Statement"].append({
        "Sid": "RequireApprovedGuardrailVersion", "Effect": "Deny",
        "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
        "Resource": "*", "Condition": {"StringNotEquals": {"bedrock:GuardrailIdentifier": versioned}}
    })
    return candidate


def parse_settings(data):
    # The exact pinned private file contains simple JSON-quoted TOML strings.
    values = {}
    for line in data.decode("utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key = key.strip()
        require(sep and key and key not in values, "Unexpected private configuration format.")
        values[key] = json.loads(value.strip())
        require(isinstance(values[key], str), "Expected string configuration.")
    return values


def collect_pages(operation, token_key, items_key, params, *, optional_empty=False):
    """Follow documented API tokens without relying on SDK paginator metadata."""
    request = dict(params)
    seen = set()
    items = []
    for _ in range(100):
        page = operation(**request)
        require(isinstance(page, dict), "Invalid paginated API response.")
        batch = page.get(items_key, []) if optional_empty else page.get(items_key)
        require(isinstance(batch, list), "Invalid paginated result list.")
        items.extend(batch)
        token = page.get(token_key)
        if token is None or token == "":
            return items
        require(isinstance(token, str) and token not in seen,
                "Invalid or repeated pagination token; audit incomplete.")
        seen.add(token)
        request[token_key] = token
    raise RuntimeError("Pagination safety bound exceeded; audit incomplete.")


def source_access_points(s3control, account, bucket):
    # ListAccessPoints uses upper-case NextToken.
    return collect_pages(s3control.list_access_points, "NextToken", "AccessPointList",
                         {"AccountId": account, "Bucket": bucket}, optional_empty=True)


def policy_findings(analyzer, doc):
    # ValidatePolicy uses lower-case nextToken.
    return collect_pages(analyzer.validate_policy, "nextToken", "findings",
                         {"policyDocument": doc, "policyType": "IDENTITY_POLICY"})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan-dir", required=True, type=Path)
    parser.add_argument("--core", required=True, type=Path)
    args = parser.parse_args()
    # Import only the locally downloaded, independently verified candidate source.
    raw = args.core.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == CORE_PIN, "Candidate source fingerprint mismatch.")
    core = types.ModuleType("v5core")
    sys.modules[core.__name__] = core
    exec(compile(raw, "secure_rag.py", "exec"), core.__dict__)
    require(core.RESPONSE_SCHEMA_VERSION == 5, "Wrong candidate version.")
    settings = core.verify_settings(parse_settings(private_bytes(
        args.plan_dir / "app-security-secrets.toml", CONFIG_PIN)))
    old = json.loads(private_bytes(args.plan_dir / "app-policy-candidate.json", POLICY_PIN))
    session = boto3.Session(region_name=REGION)
    config = Config(connect_timeout=5, read_timeout=45, retries={"total_max_attempts": 2})
    def client(name):
        return session.client(name, config=config)
    identity = client("sts").get_caller_identity()
    account = settings.manifest["account"]
    require(identity["Arn"] == f"arn:aws:iam::{account}:user/srujana-bedrock-lab",
            "Use your project lab IAM user.")
    iam, s3, bedrock = client("iam"), client("s3"), client("bedrock")
    print("=== Read-only hardening review ===", flush=True)
    print("Signed configuration: PASS")
    require(len(core.read_approved_documents(s3, settings)) == 3, "Source verification failed.")
    print("Approved current documents: 3/3 PASS")
    guardrail = bedrock.get_guardrail(guardrailIdentifier=settings.guardrail_id, guardrailVersion="2")
    require(guardrail["status"] == "READY", "Guardrail is not ready.")
    print("Published Guardrail version 2: READY")
    logging = bedrock.get_model_invocation_logging_configuration().get("loggingConfig") or {}
    require(not any(v for k, v in logging.items() if k.endswith("DataDeliveryEnabled")), "Raw logging is enabled.")
    print("Raw regional invocation logging: OFF")
    common = {"Bucket": settings.manifest["bucket"], "ExpectedBucketOwner": account}
    block = s3.get_public_access_block(**common)["PublicAccessBlockConfiguration"]
    require(all(block.get(k) is True for k in ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")),
            "S3 public access block changed.")
    print("S3 public access block: 4/4 ON")
    try:
        public = s3.get_bucket_policy_status(**common)["PolicyStatus"]["IsPublic"]
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchBucketPolicy":
            raise
        public = False
    print("S3 bucket policy public:", public)
    grants = s3.get_bucket_acl(**common)["Grants"]
    print("S3 bucket ACL grants (inspect unexpected grants):", len(grants))
    print("S3 public-group ACL grants:", sum(g["Grantee"].get("Type") == "Group" for g in grants))
    object_groups = sum(sum(g["Grantee"].get("Type") == "Group" for g in
                      s3.get_object_acl(**common, Key=e["key"])["Grants"])
                        for e in settings.manifest["documents"])
    print("Approved object public-group ACL grants:", object_groups)
    try:
        own = s3.get_bucket_ownership_controls(**common)["OwnershipControls"]["Rules"]
        print("S3 bucket ownership modes:", ",".join(r["ObjectOwnership"] for r in own))
    except ClientError as e:
        if e.response["Error"]["Code"] != "OwnershipControlsNotFoundError":
            raise
        print("S3 bucket ownership controls: not configured; review")
    count = len(source_access_points(client("s3control"), account, common["Bucket"]))
    print("S3 source bucket access points:", count)
    key = client("kms").describe_key(KeyId=KEY_ALIAS)["KeyMetadata"]
    print("Signing key state:", key["KeyState"])
    require(key["KeyState"] == "Enabled" and key["KeyUsage"] == "SIGN_VERIFY", "Signing key needs review.")
    arn = f"arn:aws:iam::{account}:policy/{POLICY_NAME}"
    profile = settings.model_arn
    user = iam.get_user(UserName=APP_USER)["User"]
    require("PermissionsBoundary" not in user, "Unexpected application boundary; review.")
    attachments = iam.list_attached_user_policies(UserName=APP_USER)
    require(not attachments.get("IsTruncated") and [p["PolicyArn"] for p in attachments["AttachedPolicies"]] == [arn],
            "Application managed policies changed.")
    inline = iam.list_user_policies(UserName=APP_USER)
    groups = iam.list_groups_for_user(UserName=APP_USER)
    require(not inline.get("IsTruncated") and not groups.get("IsTruncated") and
            not inline["PolicyNames"] and not groups["Groups"], "Additional app permissions found.")
    info = iam.get_policy(PolicyArn=arn)["Policy"]
    require(info["AttachmentCount"] == 1 and info["DefaultVersionId"] == "v3", "Live policy changed.")
    current = iam.get_policy_version(PolicyArn=arn, VersionId="v3")["PolicyVersion"]["Document"]
    require(current == old, "Live policy differs from the exact approved baseline.")
    print("Live v3 app policy: exact baseline verified")
    keys = iam.list_access_keys(UserName=APP_USER)
    require(not keys.get("IsTruncated"), "Access key inventory incomplete.")
    active = [k for k in keys["AccessKeyMetadata"] if k["Status"] == "Active"]
    print("Active application access keys:", len(active))
    for k in active:
        print("Active key age (days):", (datetime.now(timezone.utc) - k["CreateDate"]).days)
    print("Credential review only; no keys printed, rotated or deleted.")
    gr_arn = f"arn:aws:bedrock:{REGION}:{account}:guardrail/{settings.guardrail_id}"
    candidate = guarded_policy(old, gr_arn)
    doc = json.dumps(candidate, sort_keys=True, separators=(",",":"))
    findings = policy_findings(client("accessanalyzer"), doc)
    print("Candidate policy validation findings:", len(findings))
    for finding in findings:
        print("Finding:", finding.get("findingType", "UNKNOWN"), finding.get("issueCode", "UNKNOWN"))
    require(not findings, "Candidate policy requires review.")
    models = next(x["Resource"] for x in old["Statement"] if x["Sid"] == "InvokeModelsOnlyThroughApprovedProfile")
    test_cases = [(profile, None)] + [(m, profile) for m in models]
    passed = 0
    for resource, route in test_cases:
        for version, expected in ((gr_arn+":2", "allowed"), (None,"explicitDeny"), (gr_arn+":1","explicitDeny")):
            contexts = []
            if route:
                contexts.append({"ContextKeyName":"bedrock:InferenceProfileArn","ContextKeyValues":[route],"ContextKeyType":"string"})
            if version:
                contexts.append({"ContextKeyName":"bedrock:GuardrailIdentifier","ContextKeyValues":[version],"ContextKeyType":"string"})
            result = iam.simulate_custom_policy(PolicyInputList=[doc], ActionNames=["bedrock:InvokeModel"],
                                               ResourceArns=[resource], ContextEntries=contexts)
            records = result["EvaluationResults"]
            require(len(records) == 1 and records[0]["EvalDecision"] == expected, "Candidate simulation failed.")
            passed += 1
    print(f"Guardrail-required policy simulation: {passed}/{len(test_cases)*3} PASS")
    path = Path(tempfile.mkdtemp(prefix="enterprise-ai-v5-policy-preview-", dir=Path.home()))
    (path / "candidate.json").write_text(doc)
    (path / "candidate.json").chmod(0o600)
    print("Private preview directory:", path.name)
    print("Candidate policy SHA-256:", hashlib.sha256(doc.encode()).hexdigest())
    print("No AWS resources changed; no AI model calls. Do not activate yet.")
    print("Private grants and service role policy review still required; public-policy status alone is not an external-access audit.")

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("STOP:", str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__)
        sys.exit(1)
