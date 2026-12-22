#!/usr/bin/env python3
"""Read-only review of project access paths. No inference, policy changes or raw identifiers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import types

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

CORE_PIN = "5b01ec3686286bfdf1ba6282d67478cccb89a4e0f0a80dff6297d906b75e617e"
CONFIG_PIN = "c59222e96d0e4b6ff0c048508fc09eb19fa2b02bd8d2c5e88af686c1c47098de"
REGION = "us-east-1"
KEY_ALIAS = "alias/enterprise-ai-document-integrity"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def strings(value):
    if isinstance(value, str):
        return [value]
    require(isinstance(value, list) and bool(value)
            and all(isinstance(v, str) for v in value), "Unexpected policy field")
    return value


def statements(doc):
    require(isinstance(doc, dict), "Unexpected policy document")
    rows = doc["Statement"]
    if isinstance(rows, dict):
        rows = [rows]
    require(isinstance(rows, list) and all(isinstance(s, dict) for s in rows),
            "Unexpected policy statements")
    return rows


def owner_only(acl):
    owner = acl["Owner"]["ID"]
    grants = acl["Grants"]
    return (isinstance(owner, str) and bool(owner) and len(grants) == 1
            and grants[0]["Grantee"].get("Type") == "CanonicalUser"
            and grants[0]["Grantee"].get("ID") == owner
            and grants[0]["Permission"] == "FULL_CONTROL")


def collect(operation, result_key, truncated_key, token_key, **kwargs):
    """IAM and KMS use different result tokens; both accept Marker."""
    seen, output = set(), []
    for _ in range(100):
        result = operation(**kwargs)
        require(isinstance(result[result_key], list)
                and type(result[truncated_key]) is bool, "Incomplete inventory")
        output.extend(result[result_key])
        if result[truncated_key] is False:
            return output
        token = result.get(token_key)
        require(isinstance(token, str) and token and token not in seen, "Incomplete pagination")
        seen.add(token)
        kwargs["Marker"] = token
    raise RuntimeError("Inventory pagination limit exceeded")


def key_policy(account):
    lab = f"arn:aws:iam::{account}:user/srujana-bedrock-lab"
    root = f"arn:aws:iam::{account}:root"
    admin = ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:PutKeyPolicy",
             "kms:CreateAlias", "kms:DeleteAlias", "kms:ListResourceTags",
             "kms:TagResource", "kms:UntagResource", "kms:EnableKey", "kms:DisableKey",
             "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion"]
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "LabKeyAdministration", "Effect": "Allow", "Principal": {"AWS": lab},
         "Action": admin, "Resource": "*"},
        {"Sid": "LabOnlySigning", "Effect": "Allow", "Principal": {"AWS": lab},
         "Action": "kms:Sign", "Resource": "*",
         "Condition": {"StringEquals": {"kms:SigningAlgorithm": "ECDSA_SHA_256"}}},
        {"Sid": "LabPublicKey", "Effect": "Allow", "Principal": {"AWS": lab},
         "Action": "kms:GetPublicKey", "Resource": "*"},
        {"Sid": "AccountRootRecoveryOnly", "Effect": "Allow", "Principal": {"AWS": root},
         "Action": ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:PutKeyPolicy",
                    "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion"],
         "Resource": "*", "Condition": {"ArnEquals": {"aws:PrincipalArn": root}}}
    ]}


def normalized(value):
    # Policy order is not meaningful; do not loosen or remove any fields.
    if isinstance(value, dict):
        return {k: normalized(v) for k, v in value.items()}
    if isinstance(value, list):
        return sorted((normalized(v) for v in value), key=lambda x: json.dumps(x, sort_keys=True))
    return value


def policy_external_review(doc, allowed):
    """Conservative review only: any unusual allow principal needs inspection."""
    rows = statements(doc)
    reviews = 0
    for row in rows:
        if row.get("Effect") != "Allow":
            require(row.get("Effect") == "Deny", "Unexpected statement effect")
            continue
        principal = row.get("Principal")
        if ("NotPrincipal" in row or not isinstance(principal, dict)
                or set(principal) != {"AWS"}):
            reviews += 1
        elif not set(strings(principal["AWS"])).issubset(allowed):
            reviews += 1
    return len(rows), reviews


def trust_review(doc, account, kb_arn):
    rows = statements(doc)
    expected = {"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": "sts:AssumeRole"}
    # One allow, exact service, exact account and exact KB ARN. A wildcard
    # or another condition operator needs human review, not a PASS.
    if len(rows) != 1:
        return False
    row = rows[0]
    if set(row) - {"Sid", "Effect", "Principal", "Action", "Condition"}:
        return False
    if row.get("Effect") != expected["Effect"] or row.get("Principal") != expected["Principal"]:
        return False
    if strings(row.get("Action")) != ["sts:AssumeRole"]:
        return False
    condition = row.get("Condition", {})
    if set(condition) != {"StringEquals", "ArnLike"} and set(condition) != {"StringEquals", "ArnEquals"}:
        return False
    source = condition.get("ArnLike", condition.get("ArnEquals"))
    eq = {k.lower(): v for k, v in condition["StringEquals"].items()}
    arn = {k.lower(): v for k, v in source.items()}
    return (set(eq) == {"aws:sourceaccount"} and strings(eq["aws:sourceaccount"]) == [account]
            and set(arn) == {"aws:sourcearn"} and strings(arn["aws:sourcearn"]) == [kb_arn])


def summarize_role_policy(doc, scopes):
    issues = 0
    rows = statements(doc)
    for row in rows:
        if row.get("Effect") == "Deny":
            continue
        if row.get("Effect") != "Allow" or "NotAction" in row or "NotResource" in row:
            issues += 1
            continue
        actions = strings(row.get("Action"))
        resources = strings(row.get("Resource"))
        # Never print arbitrary policy strings. Count actions and scope only.
        expected = all(a.lower() in {"s3:getobject", "s3:listbucket", "bedrock:invokemodel",
                      "s3vectors:getindex", "s3vectors:putvectors", "s3vectors:getvectors",
                      "s3vectors:deletevectors", "s3vectors:queryvectors",
                      "s3vectors:listvectors"} for a in actions)
        scoped = set(resources).issubset(scopes)
        print(f"  Allow statement: actions={len(actions)}; project-scoped resources={scoped}; recognized actions={expected}",
              flush=True)
        if not expected or not scoped:
            issues += 1
    return issues


def private_file(path, pin):
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and not path.stat().st_mode & 0o077 and 0 < path.stat().st_size <= 64000,
            "Expected private configuration")
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == pin, "Configuration fingerprint mismatch")
    return data


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--core", required=True, type=Path)
    p.add_argument("--plan-dir", required=True, type=Path)
    args = p.parse_args()
    raw = args.core.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == CORE_PIN, "Core fingerprint mismatch")
    core = types.ModuleType("v5private")
    sys.modules[core.__name__] = core
    exec(compile(raw, "secure_rag.py", "exec"), core.__dict__)
    values = {}
    for line in private_file(args.plan_dir / "app-security-secrets.toml", CONFIG_PIN).decode().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition("=")
        require(sep and key.strip() and key.strip() not in values, "Invalid private settings")
        values[key.strip()] = json.loads(value.strip())
    settings = core.verify_settings(values)
    account = settings.manifest["account"]
    session = boto3.Session(region_name=REGION)
    config = Config(connect_timeout=5, read_timeout=45, retries={"total_max_attempts": 2})
    def client(name):
        return session.client(name, config=config)
    require(client("sts").get_caller_identity()["Arn"] ==
            f"arn:aws:iam::{account}:user/srujana-bedrock-lab", "Use the approved lab login")
    print("=== Read-only private access review ===", flush=True)
    s3, kms, iam = client("s3"), client("kms"), client("iam")
    agent = client("bedrock-agent")
    kb = agent.get_knowledge_base(knowledgeBaseId=settings.kb_id)["knowledgeBase"]
    kb_arn = f"arn:aws:bedrock:{REGION}:{account}:knowledge-base/{settings.kb_id}"
    require(kb["knowledgeBaseArn"] == kb_arn and kb["status"] == "ACTIVE", "Unexpected Knowledge Base")
    role_arn = kb["roleArn"]
    require(role_arn.startswith(f"arn:aws:iam::{account}:role/"), "Unexpected service role account")
    role_name = role_arn.rsplit("/", 1)[1]
    common = {"Bucket": settings.manifest["bucket"], "ExpectedBucketOwner": account}
    bucket_arn = "arn:aws:s3:::" + common["Bucket"]
    allowed = {role_arn, f"arn:aws:iam::{account}:user/srujana-bedrock-lab",
               f"arn:aws:iam::{account}:user/enterprise-ai-streamlit-deploy"}
    unresolved = []
    def run(label, check):
        try:
            result = check()
            print(f"{label}: {'PASS' if result else 'REVIEW'}", flush=True)
            if not result:
                unresolved.append(label)
        except Exception as exc:
            # Never print exception text, which can contain account identifiers.
            print(f"{label}: INCOMPLETE ({type(exc).__name__})", flush=True)
            unresolved.append(label)

    def acls():
        results = [s3.get_bucket_acl(**common)] + [
            s3.get_object_acl(**common, Key=e["key"]) for e in settings.manifest["documents"]]
        print(f"  Owner-only ACLs: {sum(owner_only(r) for r in results)}/4", flush=True)
        return all(owner_only(r) for r in results) and len({r["Owner"]["ID"] for r in results}) == 1
    run("Bucket and current document ACLs", acls)

    def bucket_policy():
        try:
            doc = json.loads(s3.get_bucket_policy(**common)["Policy"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucketPolicy":
                raise
            print("  No source bucket policy configured", flush=True)
            return True
        count, review = policy_external_review(doc, allowed)
        print(f"  Statements={count}; unexpected allow principals={review}", flush=True)
        # Even known principals may have excessive permissions: review any explicit policy.
        return count == 0
    run("Source bucket resource policy", bucket_policy)

    def key():
        meta = kms.describe_key(KeyId=KEY_ALIAS)["KeyMetadata"]
        require(meta["AWSAccountId"] == account and meta["KeyState"] == "Enabled"
                and meta["KeyUsage"] == "SIGN_VERIFY", "Unexpected signing key")
        pub = kms.get_public_key(KeyId=meta["KeyId"])["PublicKey"]
        return hashlib.sha256(pub).hexdigest() == values["APP_INTEGRITY_PUBLIC_KEY_SHA256"]
    run("Current signing key matches pinned public key", key)
    def signing_policy():
        key_id = kms.describe_key(KeyId=KEY_ALIAS)["KeyMetadata"]["KeyId"]
        return (normalized(json.loads(kms.get_key_policy(KeyId=key_id, PolicyName="default")["Policy"]))
                == normalized(key_policy(account)))
    run("Signing key policy matches approved baseline", signing_policy)

    def grants():
        key_id = kms.describe_key(KeyId=KEY_ALIAS)["KeyMetadata"]["KeyId"]
        rows = collect(kms.list_grants, "Grants", "Truncated", "NextMarker", KeyId=key_id)
        print("  KMS grants:", len(rows), flush=True)
        return not rows
    run("Signing key grants", grants)

    def role():
        r = iam.get_role(RoleName=role_name)["Role"]
        require(r["Arn"] == role_arn, "Unexpected service role")
        result = trust_review(r["AssumeRolePolicyDocument"], account, kb_arn)
        print("  Permissions boundary configured:", bool(r.get("PermissionsBoundary")), flush=True)
        return result
    run("Knowledge Base service role trust", role)

    vector = kb["storageConfiguration"]["s3VectorsConfiguration"]
    index = vector["indexArn"]
    vec_bucket = vector.get("vectorBucketArn") or index.rsplit("/index/", 1)[0]
    embed = kb["knowledgeBaseConfiguration"]["vectorKnowledgeBaseConfiguration"]["embeddingModelArn"]
    require(vec_bucket.startswith(f"arn:aws:s3vectors:{REGION}:{account}:bucket/")
            and index.startswith(vec_bucket + "/index/"), "Unexpected vector store")
    scopes = {bucket_arn, bucket_arn+"/*", vec_bucket, index, embed}
    scopes.update(bucket_arn+"/"+e["key"] for e in settings.manifest["documents"])
    def role_policies():
        names = collect(iam.list_role_policies, "PolicyNames", "IsTruncated", "Marker", RoleName=role_name)
        managed = collect(iam.list_attached_role_policies, "AttachedPolicies", "IsTruncated", "Marker",
                          RoleName=role_name)
        print(f"  Attached managed policies={len(managed)}; inline policies={len(names)}", flush=True)
        docs = [iam.get_role_policy(RoleName=role_name, PolicyName=n)["PolicyDocument"] for n in names]
        for p in managed:
            arn = p["PolicyArn"]
            version = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
            docs.append(iam.get_policy_version(PolicyArn=arn, VersionId=version)["PolicyVersion"]["Document"])
        issues = sum(summarize_role_policy(doc, scopes) for doc in docs)
        print("  Allow statements needing scope/action review:", issues, flush=True)
        return bool(docs) and issues == 0
    run("Knowledge Base service role identity policies (scope screen)", role_policies)

    def vector_policy():
        service = client("s3vectors")
        require(service.get_vector_bucket(vectorBucketArn=vec_bucket)["vectorBucket"]["vectorBucketArn"]
                == vec_bucket, "Unexpected vector bucket response")
        try:
            doc = json.loads(service.get_vector_bucket_policy(vectorBucketArn=vec_bucket)["policy"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            print("  No vector bucket policy returned; bucket existence verified; review absence", flush=True)
            return False
        count, review = policy_external_review(doc, {role_arn})
        print(f"  Statements={count}; unexpected allow principals={review}", flush=True)
        return count == 0
    run("Vector bucket resource policy", vector_policy)
    print(f"Access review sections needing follow-up: {len(unresolved)}/8", flush=True)
    print("No AWS configuration changes, model calls or policy activation.")
    print("Scope screen only; not an account-wide external-access or effective-permissions audit.")
    if unresolved:
        sys.exit(2)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("STOP:", type(exc).__name__)
        sys.exit(1)
