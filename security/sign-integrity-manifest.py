#!/usr/bin/env python3
"""Stage 4.2c: sign an explicitly approved document fingerprint record using one KMS key."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
import time

REGION = "us-east-1"
KB_NAME = "enterprise-ai-knowledge-base"
SOURCE_NAME = "knowledge-base-quick-start-nyp91-data-source"
EXPECTED = {
    "01-ec2-troubleshooting.txt": 1862,
    "02-s3-access-denied.txt": 1843,
    "03-cloudwatch-alarms.txt": 1639,
}
ALIAS = "alias/enterprise-ai-document-integrity"


def aws(service, operation, *args):
    env = dict(os.environ)
    if service == "kms" and operation == "create-key":
        # CreateKey has no client token; never retry an ambiguous creation.
        env["AWS_MAX_ATTEMPTS"] = "1"
    result = subprocess.run(
        ["aws", service, operation, *args, "--region", REGION,
         "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True, env=env,
    )
    if result.returncode:
        raise RuntimeError(f"{service} {operation} failed; review before rerunning.")
    return json.loads(result.stdout.strip() or "{}")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def discover():
    identity = aws("sts", "get-caller-identity")
    account = identity["Account"]
    require(bool(re.fullmatch(r"[0-9]{12}", account)), "Invalid account response.")
    require(identity.get("Arn") == f"arn:aws:iam::{account}:user/srujana-bedrock-lab",
            "Use the project lab IAM user, not the application user or root.")
    bases = aws("bedrock-agent", "list-knowledge-bases")["knowledgeBaseSummaries"]
    matches = [k for k in bases if k["name"] == KB_NAME]
    require(len(matches) == 1, "Expected exactly one project Knowledge Base.")
    kb_id = matches[0]["knowledgeBaseId"]
    kb = aws("bedrock-agent", "get-knowledge-base",
             "--knowledge-base-id", kb_id)["knowledgeBase"]
    require(kb["status"] == "ACTIVE" and kb["storageConfiguration"]["type"] == "S3_VECTORS",
            "Knowledge Base differs from the verified baseline.")
    sources = aws("bedrock-agent", "list-data-sources",
                  "--knowledge-base-id", kb_id)["dataSourceSummaries"]
    require(len(sources) == 1 and sources[0]["name"] == SOURCE_NAME,
            "Data source inventory differs from the verified baseline.")
    source_id = sources[0]["dataSourceId"]
    source = aws("bedrock-agent", "get-data-source", "--knowledge-base-id", kb_id,
                 "--data-source-id", source_id)["dataSource"]
    config = source["dataSourceConfiguration"]
    require(source["status"] == "AVAILABLE" and config["type"] == "S3",
            "Unexpected data source status or type.")
    s3 = config["s3Configuration"]
    require(not s3.get("inclusionPrefixes"), "Source scope changed.")
    arn = s3["bucketArn"]
    require(bool(re.fullmatch(r"arn:aws:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", arn)),
            "Invalid source bucket ARN.")
    bucket = arn.split(":::")[-1]
    jobs = aws("bedrock-agent", "list-ingestion-jobs", "--knowledge-base-id", kb_id,
               "--data-source-id", source_id)["ingestionJobSummaries"]
    require(bool(jobs), "No ingestion history.")
    latest = max(jobs, key=lambda job: job["startedAt"])
    require(latest["status"] == "COMPLETE"
            and latest["statistics"]["numberOfDocumentsScanned"] == 3
            and latest["statistics"]["numberOfDocumentsFailed"] == 0,
            "Latest ingestion differs from the verified baseline.")
    return account, kb_id, source_id, bucket


def protection(common):
    public = aws("s3api", "get-public-access-block", *common)["PublicAccessBlockConfiguration"]
    require(all(public.get(k) is True for k in
                ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")),
            "Public access protection changed.")
    rules = aws("s3api", "get-bucket-encryption", *common)["ServerSideEncryptionConfiguration"]["Rules"]
    require([r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules] == ["AES256"],
            "Bucket encryption changed.")
    versioning = aws("s3api", "get-bucket-versioning", *common)
    require(versioning.get("Status") in (None, "Enabled"),
            "Unexpected versioning state; review manually.")
    return versioning


def inventory(common):
    listing = aws("s3api", "list-objects-v2", *common, "--max-items", "100")
    require(not listing.get("NextToken") and not listing.get("IsTruncated"),
            "Incomplete source listing.")
    objects = [o for o in listing.get("Contents", [])
               if not (o["Key"].endswith("/") and o["Size"] == 0)]
    actual = {PurePosixPath(o["Key"]).name: o["Size"] for o in objects}
    require(len(objects) == len(EXPECTED) and actual == EXPECTED,
            "Source names or sizes changed; review before approving.")
    return {o["Key"]: (o["Size"], o["ETag"]) for o in objects}


def metadata(response):
    return (response["ContentLength"], response["ETag"],
            response.get("VersionId") or "null", response.get("ServerSideEncryption"))


SPEC = "ECC_NIST_P256"
ALGORITHM = "ECDSA_SHA_256"
DESCRIPTION = "Enterprise AI Knowledge Assistant document integrity signing"
MARKER = ".enterprise-ai-integrity-key-creation.json"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_private(path, max_bytes):
    require(path.is_file() and not path.is_symlink(), "Expected a regular private review file.")
    require(0 < path.stat().st_size <= max_bytes, "Unexpected review-file size.")
    return path.read_bytes()


def write_new(path, data):
    with path.open("xb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def alias_target():
    aliases = aws("kms", "list-aliases")["Aliases"]
    matches = [a for a in aliases if a["AliasName"] == ALIAS]
    require(len(matches) <= 1, "Unexpected signing-key alias inventory.")
    return matches[0].get("TargetKeyId", "UNKNOWN") if matches else None


def check_source(folder, data, approved):
    require(digest(data) == approved, "Candidate manifest does not match the approved digest.")
    manifest = json.loads(data)
    require(json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode() == data,
            "Candidate manifest is not in the expected canonical format.")
    require(set(manifest) == {"schema", "project", "region", "account",
                             "knowledge_base_id", "data_source_id", "bucket", "documents"},
            "Unexpected candidate manifest schema.")
    require(manifest["schema"] == 1 and manifest["project"] == "EnterpriseAIKnowledgeAssistant"
            and manifest["region"] == REGION, "Candidate manifest is for a different project.")
    account, kb_id, source_id, bucket = discover()
    require((manifest["account"], manifest["knowledge_base_id"], manifest["data_source_id"],
             manifest["bucket"]) == (account, kb_id, source_id, bucket),
            "Candidate manifest does not match the current AWS source.")
    common = ("--bucket", bucket, "--expected-bucket-owner", account)
    require(protection(common).get("Status") == "Enabled", "S3 versioning is not enabled.")
    objects = inventory(common)
    entries = manifest["documents"]
    require(isinstance(entries, list) and len(entries) == len(EXPECTED),
            "Unexpected document count.")
    require(all(isinstance(e, dict) and set(e) == {"key", "size", "version_id", "sha256"} for e in entries),
            "Unexpected document entry schema.")
    require({e["key"] for e in entries} == set(objects) and len({e["key"] for e in entries}) == len(entries),
            "Candidate and source keys do not match exactly.")
    with tempfile.TemporaryDirectory(prefix="integrity-current-") as tmp:
        for entry in entries:
            key = entry["key"]
            name = PurePosixPath(key).name
            size, etag = objects[key]
            expected = (size, etag, entry["version_id"], "AES256")
            require(entry["size"] == size and entry["version_id"] == "null"
                    and bool(re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])),
                    "Unexpected reviewed document metadata.")
            reviewed = read_private(folder / name, size)
            require(len(reviewed) == size and digest(reviewed) == entry["sha256"],
                    "A private review copy changed after approval.")
            require(metadata(aws("s3api", "head-object", *common, "--key", key)) == expected,
                    "Current source metadata changed.")
            dest = Path(tmp) / name
            response = aws("s3api", "get-object", *common, "--key", key,
                           "--if-match", etag, str(dest))
            require(metadata(response) == expected, "Source changed while downloading.")
            current = read_private(dest, size)
            require(len(current) == size and digest(current) == entry["sha256"],
                    "Current S3 document differs from the approved copy.")
            require(metadata(aws("s3api", "head-object", *common, "--key", key)) == expected,
                    "Source changed during hash verification.")
            print(f"{name}: reviewed copy and current S3 bytes MATCH", flush=True)
    require(inventory(common) == objects and protection(common).get("Status") == "Enabled",
            "Source inventory or protection changed during verification.")
    return account


def key_policy(account):
    lab = f"arn:aws:iam::{account}:user/srujana-bedrock-lab"
    root = f"arn:aws:iam::{account}:root"
    admin = ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:PutKeyPolicy",
             "kms:CreateAlias", "kms:DeleteAlias", "kms:ListResourceTags",
             "kms:TagResource", "kms:UntagResource", "kms:EnableKey", "kms:DisableKey",
             "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion"]
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "LabKeyAdministration", "Effect": "Allow",
         "Principal": {"AWS": lab}, "Action": admin, "Resource": "*"},
        {"Sid": "LabOnlySigning", "Effect": "Allow", "Principal": {"AWS": lab},
         "Action": "kms:Sign", "Resource": "*",
         "Condition": {"StringEquals": {"kms:SigningAlgorithm": ALGORITHM}}},
        {"Sid": "LabPublicKey", "Effect": "Allow", "Principal": {"AWS": lab},
         "Action": "kms:GetPublicKey", "Resource": "*"},
        {"Sid": "AccountRootRecoveryOnly", "Effect": "Allow", "Principal": {"AWS": root},
         "Action": ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:PutKeyPolicy",
                    "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion"],
         "Resource": "*", "Condition": {"ArnEquals": {"aws:PrincipalArn": root}}},
    ]}


def openssl(*args):
    result = subprocess.run(["openssl", *args], capture_output=True, text=True)
    require(result.returncode == 0, "Local OpenSSL operation failed.")


def readback(operation):
    # Retry only read-only KMS checks to allow for eventual consistency.
    for i in range(5):
        try:
            return operation()
        except RuntimeError:
            if i == 4:
                raise
            time.sleep(2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review-dir", required=True)
    parser.add_argument("--approved-manifest-sha256", required=True)
    parser.add_argument("--create-and-sign", action="store_true",
                        help="Create the approved single KMS key and sign; requires explicit owner approval.")
    args = parser.parse_args()
    os.umask(0o077)
    approved = args.approved_manifest_sha256.lower()
    require(bool(re.fullmatch(r"[0-9a-f]{64}", approved)), "Expected the approved 64-character digest.")
    folder = Path(args.review_dir).expanduser()
    require(folder.is_dir() and not folder.is_symlink()
            and folder.resolve().parent == Path.home().resolve()
            and re.fullmatch(r"enterprise-ai-integrity-review-[a-z0-9_]+", folder.name),
            "Use the private Stage 4.2a review directory under your home directory.")
    require(folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077,
            "Review folder must be private and owned by the current local user.")
    data = read_private(folder / "candidate-manifest.json", 4096)
    marker = Path.home() / MARKER
    require(not os.path.lexists(marker), "A previous key creation attempt is recorded. Stop and review before retrying.")
    require(alias_target() is None, "Project signing-key alias already exists; stop and review.")
    outputs = ["signing-key-receipt.json", "manifest-signature.der",
               "signing-public-key.der", "signing-public-key.pem", "signed-manifest.json"]
    require(not any(os.path.lexists(folder / name) for name in outputs),
            "Previous signing artifacts exist; stop and review.")
    openssl("version")
    print("Stage 4.2c: recheck exact approved document baseline.", flush=True)
    account = check_source(folder, data, approved)
    print("Candidate digest, three S3 documents, private copies and bucket protections verified.", flush=True)
    if not args.create_and_sign:
        print("Preview passed. No key created and no signing request made.", flush=True)
        return

    # The marker is created BEFORE the non-idempotent CreateKey API call.
    # If the process fails, do not remove it or retry creation blindly.
    require(alias_target() is None, "A signing alias appeared during preview; stop.")
    policy = key_policy(account)
    tags = [
        {"TagKey": "Project", "TagValue": "EnterpriseAIKnowledgeAssistant"},
        {"TagKey": "Purpose", "TagValue": "DocumentIntegritySigning"},
        {"TagKey": "BaselineDigest", "TagValue": approved},
    ]
    write_new(marker, json.dumps({"status": "CREATE_ATTEMPT_RECORDED",
                                  "approved_digest": approved, "alias": ALIAS}).encode())
    print("Creating the one approved asymmetric KMS signing key...", flush=True)
    result = aws("kms", "create-key", "--description", DESCRIPTION,
                 "--key-spec", SPEC, "--key-usage", "SIGN_VERIFY", "--origin", "AWS_KMS",
                 "--policy", json.dumps(policy), "--tags", json.dumps(tags))
    key = result["KeyMetadata"]
    key_id = key["KeyId"]
    key_arn = key["Arn"]
    require(key_arn == f"arn:aws:kms:{REGION}:{account}:key/{key_id}",
            "Unexpected KMS key ARN. Stop and review the new key.")
    write_new(folder / "signing-key-receipt.json",
              json.dumps({"key_id": key_id, "key_arn": key_arn, "algorithm": ALGORITHM,
                          "approved_digest": approved}, sort_keys=True).encode())
    actual = readback(lambda: aws("kms", "describe-key", "--key-id", key_id))["KeyMetadata"]
    require(actual["KeyUsage"] == "SIGN_VERIFY" and actual["KeySpec"] == SPEC
            and actual["KeyState"] == "Enabled" and actual["KeyManager"] == "CUSTOMER"
            and actual["Origin"] == "AWS_KMS" and actual.get("MultiRegion") is False
            and actual["Arn"] == key_arn and ALGORITHM in actual["SigningAlgorithms"],
            "New key configuration does not match the approved design.")
    actual_policy = json.loads(readback(lambda: aws("kms", "get-key-policy",
                                                    "--key-id", key_id, "--policy-name", "default"))["Policy"])
    require(actual_policy == policy, "New key policy differs; no signing request made.")
    actual_tags = readback(lambda: aws("kms", "list-resource-tags", "--key-id", key_id))["Tags"]
    require({t["TagKey"]: t["TagValue"] for t in actual_tags}
            == {t["TagKey"]: t["TagValue"] for t in tags}, "New key tags differ.")
    require(alias_target() is None, "Alias appeared during creation; stop and review.")
    aws("kms", "create-alias", "--alias-name", ALIAS, "--target-key-id", key_id)

    def verified_alias():
        require(alias_target() == key_id, "Alias readback not yet verified.")
        return True
    readback(verified_alias)
    print("KMS key and alias verified; signing permission is limited to the lab identity.", flush=True)

    pub = aws("kms", "get-public-key", "--key-id", key_id)
    require(pub["KeyId"] == key_arn and pub["KeyUsage"] == "SIGN_VERIFY"
            and pub["KeySpec"] == SPEC and ALGORITHM in pub["SigningAlgorithms"],
            "Unexpected signing public-key response.")
    der = base64.b64decode(pub["PublicKey"], validate=True)
    require(0 < len(der) <= 1024, "Unexpected public-key length.")
    # Sign the exact verified bytes held in memory, not an editable candidate file.
    with tempfile.TemporaryDirectory(prefix="integrity-sign-") as tmp:
        tmp = Path(tmp)
        manifest_path = tmp / "manifest.json"
        manifest_path.write_bytes(data)
        public_der = tmp / "public.der"
        public_der.write_bytes(der)
        public_pem = tmp / "public.pem"
        openssl("pkey", "-pubin", "-inform", "DER", "-in", str(public_der),
                "-out", str(public_pem))
        signature = aws("kms", "sign", "--key-id", key_id,
                        "--message", "fileb://" + str(manifest_path),
                        "--message-type", "RAW", "--signing-algorithm", ALGORITHM)
        require(signature["KeyId"] == key_arn and signature["SigningAlgorithm"] == ALGORITHM,
                "Unexpected signature response.")
        sig = base64.b64decode(signature["Signature"], validate=True)
        sig_path = tmp / "signature.der"
        sig_path.write_bytes(sig)
        openssl("dgst", "-sha256", "-verify", str(public_pem),
                "-signature", str(sig_path), str(manifest_path))
        # Save only verified artifacts. Do not put the private manifest into the KB.
        write_new(folder / "signed-manifest.json", data)
        write_new(folder / "manifest-signature.der", sig)
        write_new(folder / "signing-public-key.der", der)
        write_new(folder / "signing-public-key.pem", public_pem.read_bytes())
    print("Offline signature verification: PASS", flush=True)
    print("Signed manifest digest:", digest(data), flush=True)
    print("Public key SHA-256 fingerprint:", digest(der), flush=True)
    print("Verified signing artifacts saved in the private review folder.", flush=True)
    print("No source objects, Knowledge Base sync, application IAM policy or live app changed.", flush=True)
    print("Stage 4.2c signing and local verification passed.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, KeyError, ValueError, OSError, TypeError) as exc:
        print("STOP:", str(exc) if isinstance(exc, RuntimeError)
              else "Unexpected response or local file error.", file=sys.stderr)
        print("If key creation was attempted, do not remove the marker or rerun blindly.", file=sys.stderr)
        sys.exit(1)
