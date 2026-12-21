#!/usr/bin/env python3
"""Stage 4.2a: prepare an unsigned review baseline and enable S3 versioning."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
import unicodedata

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
    result = subprocess.run(
        ["aws", service, operation, *args, "--region", REGION,
         "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True,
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


def read_snapshot(common, objects, folder):
    entries = []
    for key, (size, etag) in sorted(objects.items()):
        name = PurePosixPath(key).name
        head = aws("s3api", "head-object", *common, "--key", key)
        before = metadata(head)
        require(before[:2] == (size, etag) and before[2:] == ("null", "AES256"),
                "Document metadata changed from Stage 4.1.")
        path = folder / name
        response = aws("s3api", "get-object", *common, "--key", key,
                       "--if-match", etag, str(path))
        require(metadata(response) == before, "Document changed during download.")
        raw = path.read_bytes()
        require(len(raw) == size, "Downloaded size doesn't match expected size.")
        decoded = raw.decode("utf-8")
        require(all(unicodedata.category(c) != "Cc" or c in "\t\r\n" for c in decoded),
                "Document contains unexpected control characters.")
        after = metadata(aws("s3api", "head-object", *common, "--key", key))
        require(after == before, "Document changed during review copy.")
        entries.append({"key": key, "size": size,
                        "version_id": before[2], "sha256": hashlib.sha256(raw).hexdigest()})
        print(f"{name}: {size} bytes; private copy and SHA-256 ready", flush=True)
    return entries


def check_alias_absent():
    aliases = aws("kms", "list-aliases")["Aliases"]
    require(not any(a["AliasName"] == ALIAS for a in aliases),
            "Project signing-key alias already exists; review before continuing.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--enable-versioning", action="store_true",
                        help="Apply the approved bucket versioning change.")
    args = parser.parse_args()
    os.umask(0o077)
    print("Stage 4.2a: prepare the review baseline.", flush=True)
    account, kb_id, source_id, bucket = discover()
    common = ("--bucket", bucket, "--expected-bucket-owner", account)
    original = protection(common)
    objects = inventory(common)
    check_alias_absent()
    print("Source, three document sizes and protection settings verified.", flush=True)
    print("Versioning before:", original.get("Status", "Not enabled"), flush=True)
    # Make no changes in preview mode.
    if not args.enable_versioning:
        print("Preview passed. No documents downloaded; no AWS settings changed.", flush=True)
        return
    folder = Path(tempfile.mkdtemp(prefix="enterprise-ai-integrity-review-", dir=Path.home()))
    print("Private review folder: ~/" + folder.name, flush=True)
    entries = read_snapshot(common, objects, folder)
    require(inventory(common) == objects, "Source changed while preparing review.")
    require(protection(common) == original, "Bucket configuration changed during review.")
    check_alias_absent()
    if original.get("Status") != "Enabled":
        print("Applying approved S3 versioning setting only...", flush=True)
        aws("s3api", "put-bucket-versioning", *common,
            "--versioning-configuration", "Status=Enabled")
    current = protection(common)
    require(current.get("Status") == "Enabled"
            and current.get("MFADelete", "Disabled") == original.get("MFADelete", "Disabled"),
            "Versioning readback or other configuration differs; review before continuing.")
    require(inventory(common) == objects, "Source inventory changed after versioning check.")
    for entry in entries:
        size, etag, version, encryption = metadata(
            aws("s3api", "head-object", *common, "--key", entry["key"]))
        require((size, etag) == objects[entry["key"]]
                and version == entry["version_id"] and encryption == "AES256",
                "Source metadata changed after versioning check.")
    print("S3 versioning: Enabled (verified); original objects unchanged.", flush=True)
    manifest = {
        "schema": 1, "project": "EnterpriseAIKnowledgeAssistant", "region": REGION,
        "account": account, "knowledge_base_id": kb_id, "data_source_id": source_id,
        "bucket": bucket, "documents": entries,
    }
    # Deterministic bytes: these exact bytes must be reviewed and signed later.
    data = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    path = folder / "candidate-manifest.json"
    with path.open("xb") as out:
        out.write(data)
    print("Candidate manifest SHA-256:", hashlib.sha256(data).hexdigest(), flush=True)
    print("Candidate manifest is UNSIGNED. Do not upload these files to S3 or GitHub.", flush=True)
    print('Review locally with: cat "$HOME/' + folder.name + '"/*.txt', flush=True)
    print("Compare the notes with your original approved training documents.", flush=True)
    print("Do not paste document contents or the manifest into chat.", flush=True)
    print("No S3 objects written/deleted, no sync started, no KMS key created.", flush=True)
    print("Stage 4.2a AWS setting and unsigned review copy ready.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, KeyError, ValueError, OSError, TypeError) as exc:
        print("STOP:", str(exc) if isinstance(exc, RuntimeError)
              else "Unexpected response or local file error.", file=sys.stderr)
        print("If the versioning update was attempted, check its actual status before rerunning.",
              file=sys.stderr)
        sys.exit(1)
