#!/usr/bin/env python3
"""Stage 4.3: verify the signed document record and test rejection of changes."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile

REGION = "us-east-1"
KB_NAME = "enterprise-ai-knowledge-base"
SOURCE_NAME = "knowledge-base-quick-start-nyp91-data-source"
EXPECTED = {
    "01-ec2-troubleshooting.txt": 1862,
    "02-s3-access-denied.txt": 1843,
    "03-cloudwatch-alarms.txt": 1639,
}
ALIAS = "alias/enterprise-ai-document-integrity"


READ_ONLY = {
    ("sts", "get-caller-identity"),
    ("bedrock-agent", "list-knowledge-bases"), ("bedrock-agent", "get-knowledge-base"),
    ("bedrock-agent", "list-data-sources"), ("bedrock-agent", "get-data-source"),
    ("bedrock-agent", "list-ingestion-jobs"),
    ("s3api", "get-public-access-block"), ("s3api", "get-bucket-encryption"),
    ("s3api", "get-bucket-versioning"), ("s3api", "list-objects-v2"),
    ("s3api", "head-object"), ("s3api", "get-object"),
    ("bedrock-agent-runtime", "retrieve"),
}


def aws(service, operation, *args):
    if (service, operation) not in READ_ONLY:
        raise RuntimeError("Unexpected operation outside the read-only allowlist.")
    result = subprocess.run(
        ["aws", service, operation, *args, "--region", REGION,
         "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True,
    )
    if result.returncode:
        raise RuntimeError(f"{service} {operation} failed; audit incomplete.")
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


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_private(path, max_bytes):
    require(path.is_file() and not path.is_symlink(), "Expected a regular private artifact.")
    require(0 < path.stat().st_size <= max_bytes, "Unexpected artifact size.")
    return path.read_bytes()


def openssl(*args):
    result = subprocess.run(["openssl", *args], capture_output=True, text=True)
    return result.returncode == 0


def verify_record(data, signature, public_der, manifest_pin, key_pin):
    # The expected fingerprints must come from trusted deployment configuration,
    # not from the same editable bundle as the document record.
    require(digest(public_der) == key_pin, "Trusted public key fingerprint mismatch.")
    require(digest(data) == manifest_pin, "Approved manifest fingerprint mismatch.")
    with tempfile.TemporaryDirectory(prefix="integrity-verify-") as tmp:
        tmp = Path(tmp)
        (tmp / "manifest").write_bytes(data)
        (tmp / "signature").write_bytes(signature)
        (tmp / "public.der").write_bytes(public_der)
        require(openssl("pkey", "-pubin", "-inform", "DER", "-in", str(tmp / "public.der"),
                        "-out", str(tmp / "public.pem")), "Invalid public key encoding.")
        require(openssl("dgst", "-sha256", "-verify", str(tmp / "public.pem"),
                        "-signature", str(tmp / "signature"), str(tmp / "manifest")),
                "Digital signature did not verify.")
    manifest = json.loads(data)
    require(json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode() == data,
            "Noncanonical manifest.")
    require(set(manifest) == {"schema", "project", "region", "account",
                             "knowledge_base_id", "data_source_id", "bucket", "documents"},
            "Unexpected manifest schema.")
    require(manifest["schema"] == 1 and manifest["project"] == "EnterpriseAIKnowledgeAssistant"
            and manifest["region"] == REGION, "Manifest is for another project.")
    entries = manifest["documents"]
    require(isinstance(entries, list) and len(entries) == len(EXPECTED),
            "Unexpected number of manifest entries.")
    require(all(isinstance(e, dict) and set(e) == {"key", "size", "version_id", "sha256"} for e in entries),
            "Unexpected entry schema.")
    names = {PurePosixPath(e["key"]).name: e["size"] for e in entries}
    require(names == EXPECTED and len({e["key"] for e in entries}) == len(EXPECTED),
            "Unexpected manifest source inventory.")
    require(all(e["version_id"] == "null" and bool(re.fullmatch(r"[0-9a-f]{64}", e["sha256"]))
                for e in entries), "Unexpected document version or hash.")
    return manifest


def verify_document(entry, raw, version):
    require(version == entry["version_id"], "Document version mismatch.")
    require(len(raw) == entry["size"] and digest(raw) == entry["sha256"],
            "Document fingerprint mismatch.")
    return raw.decode("utf-8")


def normalized(text):
    # Deliberately allow whitespace formatting differences only.
    return " ".join(text.split())


def verify_passage(approved_texts, uri, passage):
    require(isinstance(uri, str) and uri in approved_texts, "Unapproved source URI.")
    require(isinstance(passage, str) and bool(normalized(passage)), "Empty or unsupported passage.")
    require(normalized(passage) in normalized(approved_texts[uri]),
            "Retrieved passage does not match the approved source.")
    return True


def check_current_sources(manifest, folder):
    account, kb_id, source_id, bucket = discover()
    require((manifest["account"], manifest["knowledge_base_id"], manifest["data_source_id"],
             manifest["bucket"]) == (account, kb_id, source_id, bucket),
            "Signed manifest belongs to another AWS source.")
    common = ("--bucket", bucket, "--expected-bucket-owner", account)
    require(protection(common).get("Status") == "Enabled", "S3 versioning is not enabled.")
    objects = inventory(common)
    require(set(objects) == {e["key"] for e in manifest["documents"]},
            "Source objects differ from the signed record.")
    raw_docs = {}
    texts = {}
    with tempfile.TemporaryDirectory(prefix="integrity-check-") as tmp:
        for entry in manifest["documents"]:
            key = entry["key"]
            name = PurePosixPath(key).name
            size, etag = objects[key]
            expected = (size, etag, entry["version_id"], "AES256")
            require(metadata(aws("s3api", "head-object", *common, "--key", key)) == expected,
                    "Current object metadata changed.")
            path = Path(tmp) / name
            response = aws("s3api", "get-object", *common, "--key", key,
                           "--if-match", etag, str(path))
            require(metadata(response) == expected, "Source changed during download.")
            raw = read_private(path, entry["size"])
            text = verify_document(entry, raw, metadata(response)[2])
            review = read_private(folder / name, entry["size"])
            verify_document(entry, review, entry["version_id"])
            require(raw == review, "Source and private review bytes differ.")
            require(metadata(aws("s3api", "head-object", *common, "--key", key)) == expected,
                    "Source changed during verification.")
            raw_docs[key] = raw
            texts[f"s3://{bucket}/{key}"] = text
            print(f"{name}: current S3 bytes MATCH signed fingerprint", flush=True)
    require(inventory(common) == objects and protection(common).get("Status") == "Enabled",
            "Source inventory or bucket protection changed during verification.")
    return raw_docs, texts


def expect_reject(label, action, message):
    try:
        action()
    except RuntimeError as exc:
        require(str(exc) == message, f"{label}: wrong rejection reason.")
        print(label + ": PASS (rejected)", flush=True)
        return 1
    raise RuntimeError(f"{label}: unexpected acceptance.")


def synthetic_tests(data, sig, pub, manifest_pin, key_pin, manifest, raw_docs, texts):
    count = 0
    count += expect_reject("Changed manifest", lambda: verify_record(data+b" ", sig, pub, manifest_pin, key_pin),
                           "Approved manifest fingerprint mismatch.")
    # Even replacing the manifest's expected hash does not forge its signature.
    count += expect_reject("Changed manifest with recomputed hash",
                           lambda: verify_record(data+b" ", sig, pub, digest(data+b" "), key_pin),
                           "Digital signature did not verify.")
    damaged = sig[:-1] + bytes([sig[-1] ^ 1])
    count += expect_reject("Damaged signature", lambda: verify_record(data, damaged, pub, manifest_pin, key_pin),
                           "Digital signature did not verify.")
    with tempfile.TemporaryDirectory(prefix="integrity-test-key-") as tmp:
        tmp = Path(tmp)
        # An attacker-controlled replacement key and signature must fail the trusted pin.
        require(openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-out", str(tmp / "fake-private.pem")), "Local test-key generation failed.")
        require(openssl("pkey", "-in", str(tmp / "fake-private.pem"), "-pubout", "-outform", "DER",
                        "-out", str(tmp / "fake-public.der")), "Local test-key export failed.")
        (tmp / "manifest").write_bytes(data)
        require(openssl("dgst", "-sha256", "-sign", str(tmp / "fake-private.pem"),
                        "-out", str(tmp / "fake-signature.der"), str(tmp / "manifest")),
                "Local test-signature generation failed.")
        alternate_pub = (tmp / "fake-public.der").read_bytes()
        alternate_sig = (tmp / "fake-signature.der").read_bytes()
        count += expect_reject("Replacement key and signature",
                               lambda: verify_record(data, alternate_sig, alternate_pub, manifest_pin, key_pin),
                               "Trusted public key fingerprint mismatch.")
    for entry in manifest["documents"]:
        key = entry["key"]
        name = PurePosixPath(key).name
        raw = raw_docs[key]
        uri = f"s3://{manifest['bucket']}/{key}"
        passage = texts[uri].splitlines()[0]
        require(bool(passage) and verify_passage(texts, uri, passage), "Normal passage check failed.")
        print(f"{name}: approved passage PASS (accepted)", flush=True)
        count += 1
        modified = bytes([raw[0] ^ 1]) + raw[1:]
        count += expect_reject(name + " same-size modified bytes",
                               lambda: verify_document(entry, modified, entry["version_id"]),
                               "Document fingerprint mismatch.")
        count += expect_reject(name + " changed object version",
                               lambda: verify_document(entry, raw, "test-other-version"),
                               "Document version mismatch.")
        count += expect_reject(name + " altered retrieved passage",
                               lambda: verify_passage(texts, uri, passage+" TEST-ONLY-INTEGRITY-MISMATCH-84721"),
                               "Retrieved passage does not match the approved source.")
    first, second = list(texts)[:2]
    count += expect_reject("Wrong source citation",
                           lambda: verify_passage(texts, second, texts[first].splitlines()[0]),
                           "Retrieved passage does not match the approved source.")
    count += expect_reject("Unknown source citation",
                           lambda: verify_passage(texts, "s3://unapproved-test-bucket/unknown.txt", "test"),
                           "Unapproved source URI.")
    count += expect_reject("Empty passage", lambda: verify_passage(texts, first, " \n"),
                           "Empty or unsupported passage.")
    return count


def test_retrieval(manifest, texts):
    questions = [
        ("01-ec2-troubleshooting.txt", "My EC2 application is unreachable. What should I check first?"),
        ("02-s3-access-denied.txt", "Why does an IAM user receive AccessDenied when downloading an S3 object?"),
        ("03-cloudwatch-alarms.txt", "Why is my CloudWatch alarm stuck in INSUFFICIENT_DATA?"),
    ]
    for name, question in questions:
        result = aws("bedrock-agent-runtime", "retrieve",
                     "--knowledge-base-id", manifest["knowledge_base_id"],
                     "--retrieval-query", json.dumps({"text": question}),
                     "--retrieval-configuration", json.dumps(
                         {"vectorSearchConfiguration": {"numberOfResults": 3}}),
                     "--no-paginate")
        chunks = result["retrievalResults"]
        require(0 < len(chunks) <= 3, "Unexpected retrieval result count.")
        matched = False
        for chunk in chunks:
            location = chunk["location"]
            require(location["type"] == "S3", "Unsupported retrieval source type.")
            uri = location["s3Location"]["uri"]
            content = chunk["content"]
            require(content.get("type", "TEXT") == "TEXT", "Unsupported retrieval content type.")
            verify_passage(texts, uri, content.get("text"))
            matched |= any(uri == f"s3://{manifest['bucket']}/{e['key']}"
                           and PurePosixPath(e["key"]).name == name for e in manifest["documents"])
        require(matched, "Expected supporting document was not returned.")
        print(f"{name}: real retrieval PASS ({len(chunks)} approved passage(s); expected source found)", flush=True)
    return len(questions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review-dir", required=True)
    parser.add_argument("--approved-manifest-sha256", required=True)
    parser.add_argument("--trusted-public-key-sha256", required=True)
    parser.add_argument("--check-retrieval", action="store_true",
                        help="Also submit three small real Bedrock Retrieve requests (charges can apply).")
    args = parser.parse_args()
    os.umask(0o077)
    manifest_pin = args.approved_manifest_sha256.lower()
    key_pin = args.trusted_public_key_sha256.lower()
    require(all(re.fullmatch(r"[0-9a-f]{64}", x) for x in (manifest_pin, key_pin)),
            "Expected two trusted SHA-256 fingerprints.")
    folder = Path(args.review_dir).expanduser()
    require(folder.is_dir() and not folder.is_symlink()
            and folder.resolve().parent == Path.home().resolve()
            and re.fullmatch(r"enterprise-ai-integrity-review-[a-z0-9_]+", folder.name),
            "Use the private Stage 4.2a review folder.")
    require(folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077,
            "Review folder must be private.")
    data = read_private(folder / "signed-manifest.json", 4096)
    sig = read_private(folder / "manifest-signature.der", 1024)
    pub = read_private(folder / "signing-public-key.der", 1024)
    print("Stage 4.3: validate signed baseline and test tampering detection.", flush=True)
    manifest = verify_record(data, sig, pub, manifest_pin, key_pin)
    print("Pinned public key, manifest and offline signature: PASS", flush=True)
    raw_docs, texts = check_current_sources(manifest, folder)
    count = synthetic_tests(data, sig, pub, manifest_pin, key_pin, manifest, raw_docs, texts)
    print(f"Standalone verification tests: {count}/{count} passed.", flush=True)
    if args.check_retrieval:
        print("Running three real Bedrock retrieval checks (no generation model call).", flush=True)
        live = test_retrieval(manifest, texts)
        print(f"Real retrieval checks: {live}/{live} passed.", flush=True)
    else:
        print("Real retrieval checks not requested.", flush=True)
    print("No S3 objects, KMS resources, IAM policies, Knowledge Base sync or live app changed.", flush=True)
    print("No KMS signing or verification API requests made; tampering tests used local temporary data.", flush=True)
    print("Stage 4.3 checks requested in this run passed.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, KeyError, ValueError, OSError, TypeError) as exc:
        print("STOP:", str(exc) if isinstance(exc, RuntimeError)
              else "Unexpected response or artifact format; verification incomplete.", file=sys.stderr)
        sys.exit(1)
