#!/usr/bin/env python3
"""Stage 4.1: inspect the project's document source without reading document text."""
import json
from pathlib import PurePosixPath
import re
import subprocess
import sys

REGION = "us-east-1"
KB_NAME = "enterprise-ai-knowledge-base"
SOURCE_NAME = "knowledge-base-quick-start-nyp91-data-source"
EXPECTED = {
    "01-ec2-troubleshooting.txt",
    "02-s3-access-denied.txt",
    "03-cloudwatch-alarms.txt",
}
MAX_BYTES = 1024 * 1024
KEY_ALIAS = "alias/enterprise-ai-document-integrity"


def aws(service, operation, *args):
    result = subprocess.run(
        ["aws", service, operation, *args, "--region", REGION,
         "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True,
    )
    if result.returncode:
        raise RuntimeError(f"{service} {operation} failed; check access before continuing.")
    return json.loads(result.stdout.strip() or "{}")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    print("Stage 4.1: read-only document integrity prerequisites.", flush=True)
    account = aws("sts", "get-caller-identity")["Account"]
    require(bool(re.fullmatch(r"[0-9]{12}", account)), "Invalid account response.")
    summaries = aws("bedrock-agent", "list-knowledge-bases")["knowledgeBaseSummaries"]
    matches = [k for k in summaries if k["name"] == KB_NAME]
    require(len(matches) == 1, "Expected exactly one project Knowledge Base.")
    kb_id = matches[0]["knowledgeBaseId"]
    kb = aws("bedrock-agent", "get-knowledge-base",
             "--knowledge-base-id", kb_id)["knowledgeBase"]
    require(kb["status"] == "ACTIVE", "Knowledge Base is not ACTIVE.")
    print("Knowledge Base: ACTIVE", flush=True)
    print("Vector store type:", kb["storageConfiguration"]["type"], flush=True)
    sources = aws("bedrock-agent", "list-data-sources",
                  "--knowledge-base-id", kb_id)["dataSourceSummaries"]
    require(len(sources) == 1 and sources[0]["name"] == SOURCE_NAME,
            "Source inventory changed; review before continuing.")
    source_id = sources[0]["dataSourceId"]
    source = aws("bedrock-agent", "get-data-source", "--knowledge-base-id", kb_id,
                 "--data-source-id", source_id)["dataSource"]
    require(source["status"] == "AVAILABLE", "Data source is not AVAILABLE.")
    config = source["dataSourceConfiguration"]
    require(config["type"] == "S3", "Expected an S3 data source.")
    s3 = config["s3Configuration"]
    arn = s3["bucketArn"]
    require(bool(re.fullmatch(r"arn:aws:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", arn)),
            "Unexpected source bucket ARN.")
    bucket = arn.split(":::")[-1]
    prefixes = s3.get("inclusionPrefixes") or []
    require(isinstance(prefixes, list) and len(prefixes) <= 1
            and all(isinstance(p, str) and p for p in prefixes),
            "Unexpected source prefix configuration.")
    scope = prefixes[0] if prefixes else ""
    print("Data source: AVAILABLE (S3)", flush=True)
    print("Source scope:", "One configured prefix" if scope else "Whole source bucket", flush=True)
    jobs = aws("bedrock-agent", "list-ingestion-jobs", "--knowledge-base-id", kb_id,
               "--data-source-id", source_id)["ingestionJobSummaries"]
    require(bool(jobs), "No ingestion history found.")
    latest = max(jobs, key=lambda j: j["startedAt"])
    scans = latest["statistics"]["numberOfDocumentsScanned"]
    failures = latest["statistics"]["numberOfDocumentsFailed"]
    print(f"Latest ingestion: {latest['status']}; scanned={scans}; failed={failures}", flush=True)
    require(latest["status"] == "COMPLETE" and failures == 0 and scans == len(EXPECTED),
            "Latest ingestion differs from the tested three-document baseline.")

    # Expect the source bucket to belong to the current AWS account.
    common = ("--bucket", bucket, "--expected-bucket-owner", account)
    versioning = aws("s3api", "get-bucket-versioning", *common)
    status = versioning.get("Status", "Not enabled")
    require(status in {"Enabled", "Suspended", "Not enabled"}, "Unknown bucket versioning state.")
    print("S3 versioning:", status, flush=True)
    public = aws("s3api", "get-public-access-block", *common)["PublicAccessBlockConfiguration"]
    require(all(public.get(k) is True for k in
                ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")),
            "One or more public-access block settings are off.")
    print("S3 public-access block: all four settings ON", flush=True)
    encryption = aws("s3api", "get-bucket-encryption", *common)
    algorithms = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
                  for r in encryption["ServerSideEncryptionConfiguration"]["Rules"]]
    require(bool(algorithms) and all(a in {"AES256", "aws:kms", "aws:kms:dsse"} for a in algorithms),
            "Unexpected default encryption setting.")
    print("S3 default encryption:", ", ".join(algorithms), flush=True)
    prefix_args = ("--prefix", scope) if scope else ()
    listing = aws("s3api", "list-objects-v2", *common, *prefix_args, "--max-items", "100")
    require(not listing.get("NextToken") and not listing.get("IsTruncated"),
            "Source listing is incomplete; review the source separately.")
    objects = [o for o in listing.get("Contents", [])
               if not (o["Key"].endswith("/") and o["Size"] == 0)]
    names = [PurePosixPath(o["Key"]).name for o in objects]
    unexpected = sum(n not in EXPECTED for n in names)
    print("Source files:", len(objects), flush=True)
    print("Unexpected source files:", unexpected, flush=True)
    require(len(names) == len(EXPECTED) and set(names) == EXPECTED,
            "Expected exactly the three original sample documents.")
    for item in sorted(objects, key=lambda o: PurePosixPath(o["Key"]).name):
        name = PurePosixPath(item["Key"]).name
        head = aws("s3api", "head-object", *common, "--key", item["Key"])
        size = head["ContentLength"]
        require(size == item["Size"] and 0 < size <= MAX_BYTES,
                "Document size changed or is outside the small sample limit.")
        enc = head.get("ServerSideEncryption")
        require(enc in {"AES256", "aws:kms", "aws:kms:dsse"},
                "Unexpected object encryption setting.")
        has_version = head.get("VersionId") not in (None, "", "null")
        print(f"{name}: {size} bytes; encryption={enc}; numbered version={'yes' if has_version else 'no'}",
              flush=True)
    aliases = aws("kms", "list-aliases")["Aliases"]
    exists = any(a["AliasName"] == KEY_ALIAS for a in aliases)
    print("Project signing-key alias exists:", exists, flush=True)
    print("Stage 4.1 prerequisite checks passed.", flush=True)
    print("No document contents read, no AWS resources created or changed.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, KeyError, ValueError, OSError, TypeError) as exc:
        # Avoid printing raw service responses or account-specific identifiers.
        message = str(exc) if isinstance(exc, RuntimeError) else "Unexpected response; audit incomplete."
        print(f"STOP: {message}", file=sys.stderr)
        sys.exit(1)
