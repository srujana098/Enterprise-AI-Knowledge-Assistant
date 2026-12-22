#!/usr/bin/env python3
"""Explain the four follow-up findings; only read APIs, sanitized output."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import types

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

PREVIOUS_PIN = "edf2445177f254985d11abb45024da9e8f83f1d8c7e415414fb1749a883de6b9"
CORE_PIN = "5b01ec3686286bfdf1ba6282d67478cccb89a4e0f0a80dff6297d906b75e617e"
CONFIG_PIN = "c59222e96d0e4b6ff0c048508fc09eb19fa2b02bd8d2c5e88af686c1c47098de"
REGION = "us-east-1"
KEY_ALIAS = "alias/enterprise-ai-document-integrity"


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def load_pinned(path, pin):
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == pin, "Script fingerprint mismatch")
    return raw


def values(value):
    if isinstance(value, str):
        return [value]
    require(isinstance(value, list) and all(isinstance(v, str) for v in value), "Invalid policy field")
    return value


def actions(value):
    # IAM action syntax only; do not print arbitrary string data.
    return [a if re.fullmatch(r"(?:[a-z0-9-]{1,40}:)?[A-Za-z0-9*?]{1,80}", a)
            and (":" in a or a == "*") else "[unrecognized action]" for a in values(value)]


def scope(resource, known):
    if resource in known:
        return known[resource]
    if resource == "*":
        return "ALL resources"
    if resource.startswith(("arn:aws:s3:", "arn:aws:s3vectors:", "arn:aws:bedrock:", "arn:aws:kms:")):
        service = resource.split(":")[2]
        return service + (" other/wildcard resource" if "*" in resource or "?" in resource else " other exact resource")
    return "other resource (identifier hidden)"


def trust_summary(doc, expected_account, kb_arn):
    rows = doc["Statement"]
    rows = rows if isinstance(rows, list) else [rows]
    print("Trust statements:", len(rows), flush=True)
    for row in rows:
        print("  Effect:", "Allow" if row.get("Effect") == "Allow" else "Deny/other")
        principal = row.get("Principal")
        service_only = (isinstance(principal, dict) and set(principal) == {"Service"}
                        and set(values(principal["Service"])) == {"bedrock.amazonaws.com"})
        print("  Only Bedrock service:", service_only)
        print("  AssumeRole only:", set(values(row.get("Action", []))) == {"sts:AssumeRole"})
        for op, conditions in row.get("Condition", {}).items():
            op_label = op if op in {"StringEquals","StringLike","ArnEquals","ArnLike",
                                    "StringEqualsIgnoreCase","ArnNotLike","StringNotEquals","ArnNotEquals"} else "other operator"
            for k, v in conditions.items():
                key = k.lower()
                items = values(v) if isinstance(v, (str,list)) else []
                if key == "aws:sourceaccount":
                    label = "exact project account" if items == [expected_account] else "other/broad/missing"
                elif key == "aws:sourcearn":
                    if items == [kb_arn]:
                        label = "exact project Knowledge Base"
                    elif items == [kb_arn.rsplit("/",1)[0]+"/*"]:
                        label = "ALL Knowledge Bases in project account/region"
                    elif items == ["*"]:
                        label = "ALL source ARNs"
                    else:
                        label = "other scope (identifier hidden)"
                else:
                    key, label = "other condition key", "value hidden"
                print(f"  {op_label} {key}: {label}", flush=True)


def policy_summary(doc, known):
    rows = doc["Statement"]
    rows = rows if isinstance(rows,list) else [rows]
    for row in rows:
        effect = row.get("Effect")
        effect = effect if effect in ("Allow","Deny") else "unknown"
        action_type = "NotAction" if "NotAction" in row else "Action"
        resource_type = "NotResource" if "NotResource" in row else "Resource"
        a = actions(row.get(action_type, []))
        resources = [scope(r, known) for r in values(row.get(resource_type, []))]
        print(f"  {effect} {action_type}: {', '.join(a)}")
        print(f"    {resource_type} scope: {', '.join(resources)}")
        print("    Conditions present:", bool(row.get("Condition")), flush=True)


def error_label(exc):
    code = exc.response.get("Error", {}).get("Code")
    return code if code in {"AccessDenied","AccessDeniedException","NotFoundException",
                           "ForbiddenException","ValidationException","InvalidArnException",
                           "KMSInvalidStateException","ThrottlingException","DependencyTimeoutException"} else "Other AWS API error"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--core", type=Path, required=True)
    p.add_argument("--previous", type=Path, required=True)
    p.add_argument("--plan-dir", type=Path, required=True)
    args = p.parse_args()
    # Verify before executing either local helper.
    prev = {"__name__": "verified_private_review"}
    exec(compile(load_pinned(args.previous, PREVIOUS_PIN), "review-v5-private-access.py", "exec"), prev)
    core = types.ModuleType("v5diagcore")
    sys.modules[core.__name__] = core
    exec(compile(load_pinned(args.core, CORE_PIN),"secure_rag.py","exec"), core.__dict__)
    settings_dict = {}
    for line in prev["private_file"](args.plan_dir/"app-security-secrets.toml", CONFIG_PIN).decode().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition("=")
        require(sep and key.strip() and key.strip() not in settings_dict, "Invalid private settings")
        settings_dict[key.strip()] = json.loads(value.strip())
    settings = core.verify_settings(settings_dict)
    account = settings.manifest["account"]
    session = boto3.Session(region_name=REGION)
    config = Config(connect_timeout=5, read_timeout=45, retries={"total_max_attempts": 2})
    def client(name):
        return session.client(name,config=config)
    lab = f"arn:aws:iam::{account}:user/srujana-bedrock-lab"
    require(client("sts").get_caller_identity()["Arn"] == lab, "Use approved lab login")
    print("=== Detailed read-only access diagnosis ===", flush=True)
    iam, kms = client("iam"), client("kms")
    kb = client("bedrock-agent").get_knowledge_base(knowledgeBaseId=settings.kb_id)["knowledgeBase"]
    kb_arn = f"arn:aws:bedrock:{REGION}:{account}:knowledge-base/{settings.kb_id}"
    require(kb["knowledgeBaseArn"] == kb_arn and kb["status"] == "ACTIVE", "Unexpected Knowledge Base")
    role_arn = kb["roleArn"]
    require(role_arn.startswith(f"arn:aws:iam::{account}:role/"), "Unexpected role account")
    role_name = role_arn.rsplit("/",1)[-1]
    role = iam.get_role(RoleName=role_name)["Role"]
    require(role["Arn"] == role_arn, "Role changed")
    trust = role["AssumeRolePolicyDocument"]
    print("=== Bedrock service role trust ===", flush=True)
    trust_summary(trust, account, kb_arn)
    try:
        exact = prev["trust_review"](trust,account,kb_arn)
    except (KeyError, TypeError, RuntimeError, AttributeError):
        exact = False
    print("Exact trust review:", exact)
    vec = kb["storageConfiguration"]["s3VectorsConfiguration"]
    index = vec["indexArn"]
    vec_bucket = vec.get("vectorBucketArn") or index.rsplit("/index/",1)[0]
    require(vec_bucket.startswith(f"arn:aws:s3vectors:{REGION}:{account}:bucket/")
            and index.startswith(vec_bucket+"/index/"), "Unexpected vector store")
    embed = kb["knowledgeBaseConfiguration"]["vectorKnowledgeBaseConfiguration"]["embeddingModelArn"]
    source = "arn:aws:s3:::"+settings.manifest["bucket"]
    known = {source:"project source bucket", source+"/*":"all objects in project source bucket",
             vec_bucket:"project vector bucket", index:"project vector index",
             vec_bucket+"/index/*":"all indexes in project vector bucket",
             embed:"approved embedding model", kb_arn:"project Knowledge Base"}
    known.update({source+"/"+e["key"]:"one approved source document" for e in settings.manifest["documents"]})
    print("=== Service role identity policies ===", flush=True)
    collect = prev["collect"]
    names = collect(iam.list_role_policies,"PolicyNames","IsTruncated","Marker",RoleName=role_name)
    attached = collect(iam.list_attached_role_policies,"AttachedPolicies","IsTruncated","Marker",RoleName=role_name)
    backups = []
    for i,name in enumerate(names,1):
        doc = iam.get_role_policy(RoleName=role_name,PolicyName=name)["PolicyDocument"]
        backups.append({"type":"inline","name":name,"document":doc})
        print(f"Inline policy {i}", flush=True)
        policy_summary(doc,known)
    for i,item in enumerate(attached,1):
        arn = item["PolicyArn"]
        info = iam.get_policy(PolicyArn=arn)["Policy"]
        version = info["DefaultVersionId"]
        doc = iam.get_policy_version(PolicyArn=arn,VersionId=version)["PolicyVersion"]["Document"]
        backups.append({"type":"managed","arn":arn,"version":version,"document":doc})
        print(f"Managed policy {i}: {'AWS-managed' if arn.startswith('arn:aws:iam::aws:policy/') else 'customer-managed'}; "
              f"attachments={info['AttachmentCount']}", flush=True)
        policy_summary(doc,known)
    print("=== Signing key grants ===",flush=True)
    meta = kms.describe_key(KeyId=KEY_ALIAS)["KeyMetadata"]
    require(meta["AWSAccountId"]==account and meta["KeyState"]=="Enabled"
            and meta["KeyUsage"]=="SIGN_VERIFY", "Wrong KMS key")
    key_id = meta["KeyId"]
    pub = kms.get_public_key(KeyId=key_id)["PublicKey"]
    require(hashlib.sha256(pub).hexdigest()==settings_dict["APP_INTEGRITY_PUBLIC_KEY_SHA256"], "Wrong signing public key")
    key_policy = json.loads(kms.get_key_policy(KeyId=key_id,PolicyName="default")["Policy"])
    print("Key policy matches approved baseline:", prev["normalized"](key_policy)==prev["normalized"](prev["key_policy"](account)))
    grant_status = None
    grant_count = None
    try:
        grants = collect(kms.list_grants,"Grants","Truncated","NextMarker",KeyId=key_id)
        grant_status, grant_count = "listed", len(grants)
        print("Grant count:",grant_count,flush=True)
    except ClientError as exc:
        grant_status = error_label(exc)
        print("Grant inspection:",grant_status,flush=True)
    print("=== Vector bucket resource policy ===",flush=True)
    vectors = client("s3vectors")
    require(vectors.get_vector_bucket(vectorBucketArn=vec_bucket)["vectorBucket"]["vectorBucketArn"]==vec_bucket,
            "Wrong vector bucket")
    vector_policy = None
    vector_status = None
    try:
        vector_policy = json.loads(vectors.get_vector_bucket_policy(vectorBucketArn=vec_bucket)["policy"])
        vector_status = "listed"
        count, review = prev["policy_external_review"](vector_policy,{role_arn})
        print(f"Policy statements={count}; unexpected allow principals={review}",flush=True)
    except ClientError as exc:
        vector_status = error_label(exc)
        print("Policy lookup:",vector_status,flush=True)
    # Keep raw policies private, not in the terminal, for a future reviewed rollback plan.
    directory = Path(tempfile.mkdtemp(prefix="enterprise-ai-v5-access-diagnosis-",dir=Path.home()))
    path = directory/"policy-baseline.json"
    payload = {"account":account,"role_arn":role_arn,"trust":trust,"identity_policies":backups,
               "key_id":key_id,"key_policy":key_policy,"grant_status":grant_status,"grant_count":grant_count,
               "vector_bucket":vec_bucket,"vector_policy":vector_policy,"vector_policy_status":vector_status}
    fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w",encoding="utf-8") as f:
        json.dump(payload,f,sort_keys=True,separators=(",",":"))
    print("Private policy baseline directory:", directory.name,flush=True)
    print("Baseline SHA-256:",hashlib.sha256(path.read_bytes()).hexdigest(),flush=True)
    print("Diagnosis only. No AWS writes or model requests; no raw account, resource or policy identifiers printed.")
    print("Review results before changing any permissions.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("STOP:",type(exc).__name__)
        sys.exit(1)
