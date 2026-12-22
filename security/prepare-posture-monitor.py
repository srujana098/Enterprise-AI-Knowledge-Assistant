#!/usr/bin/env python3
"""Stage 5.2: build a private, validated CloudFormation monitoring plan (no deployment)."""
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
    ("bedrock", "list-guardrails"), ("bedrock", "get-guardrail"),
    ("bedrock", "get-model-invocation-logging-configuration"),
    ("cloudwatch", "describe-alarms"), ("sns", "list-topics"),
    ("sns", "list-subscriptions-by-topic"), ("sns", "get-topic-attributes"),
    ("kms", "describe-key"), ("cloudformation", "list-stacks"),
    ("cloudformation", "validate-template"), ("accessanalyzer", "validate-policy"),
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


FUNCTION = "enterprise-ai-security-posture-check"
STACK = "enterprise-ai-security-posture"
SCHEDULE_GROUP = "enterprise-ai-security-posture"
SCHEDULE = "enterprise-ai-security-posture-hourly"
ALARM = "enterprise-ai-security-posture-health"
NAMESPACE = "EnterpriseAI/SecurityPosture"
METRIC = "PostureHealthy"
PROJECT = "EnterpriseAIKnowledgeAssistant"
GUARDRAIL_NAME = "enterprise-ai-security-guardrail"
KMS_ALIAS = "alias/enterprise-ai-document-integrity"
TOPIC_PATTERN = re.compile(r"enterprise[-_ ]?ai|bedrock", re.I)
LAMBDA_CODE = "\"\"\"Project-only posture monitor. No model calls, document logging or auto-remediation.\"\"\"\nimport hashlib\nimport json\nimport os\n\nimport boto3\nfrom botocore.config import Config\n\nREGION = \"us-east-1\"\nNAMESPACE = \"EnterpriseAI/SecurityPosture\"\nMETRIC = \"PostureHealthy\"\nPROJECT = \"EnterpriseAIKnowledgeAssistant\"\nCLIENT_CONFIG = Config(connect_timeout=2, read_timeout=4, retries={\"max_attempts\": 1, \"mode\": \"standard\"})\n\n\ndef clients():\n    return {k: boto3.client(k, region_name=REGION, config=CLIENT_CONFIG)\n            for k in (\"s3\", \"bedrock\", \"bedrock-agent\", \"kms\", \"cloudwatch\")}\n\n\ndef evaluate(cfg, c):\n    failures = []\n    checks = []\n\n    def test(label, fn):\n        checks.append(label)\n        try:\n            if not fn():\n                failures.append(label)\n        except Exception:\n            # Do not log service exceptions, ARNs, bucket names or document text.\n            failures.append(label)\n\n    s3 = c[\"s3\"]\n    common = {\"Bucket\": cfg[\"bucket\"], \"ExpectedBucketOwner\": cfg[\"account\"]}\n    def public_block():\n        config = s3.get_public_access_block(**common)[\"PublicAccessBlockConfiguration\"]\n        return all(config.get(k) is True for k in\n                   (\"BlockPublicAcls\", \"IgnorePublicAcls\", \"BlockPublicPolicy\", \"RestrictPublicBuckets\"))\n    test(\"S3_PUBLIC_ACCESS\", public_block)\n    test(\"S3_ENCRYPTION\", lambda: [\n        x[\"ApplyServerSideEncryptionByDefault\"][\"SSEAlgorithm\"]\n        for x in s3.get_bucket_encryption(**common)[\"ServerSideEncryptionConfiguration\"][\"Rules\"]\n    ] == [\"AES256\"])\n    test(\"S3_VERSIONING\", lambda: s3.get_bucket_versioning(**common).get(\"Status\") == \"Enabled\")\n\n    def inventory():\n        result = s3.list_objects_v2(**common, MaxKeys=100)\n        actual = {o[\"Key\"]: o[\"Size\"] for o in result.get(\"Contents\", [])\n                  if not (o[\"Key\"].endswith(\"/\") and o[\"Size\"] == 0)}\n        return not result.get(\"IsTruncated\") and actual == {\n            e[\"key\"]: e[\"size\"] for e in cfg[\"documents\"]}\n    test(\"S3_SOURCE_INVENTORY\", inventory)\n\n    def document(entry):\n        response = s3.get_object(**common, Key=entry[\"key\"])\n        body = response[\"Body\"]\n        try:\n            if (response[\"ContentLength\"] != entry[\"size\"]\n                    or (response.get(\"VersionId\") or \"null\") != entry[\"version_id\"]\n                    or response.get(\"ServerSideEncryption\") != \"AES256\"):\n                return False\n            raw = body.read(entry[\"size\"] + 1)\n            return len(raw) == entry[\"size\"] and hashlib.sha256(raw).hexdigest() == entry[\"sha256\"]\n        finally:\n            body.close()\n    for i, entry in enumerate(cfg[\"documents\"], 1):\n        test(\"DOCUMENT_\" + str(i), lambda entry=entry: document(entry))\n\n    agent = c[\"bedrock-agent\"]\n    def kb():\n        result = agent.get_knowledge_base(knowledgeBaseId=cfg[\"kb\"])[\"knowledgeBase\"]\n        return result[\"status\"] == \"ACTIVE\" and result[\"storageConfiguration\"][\"type\"] == \"S3_VECTORS\"\n    test(\"KNOWLEDGE_BASE\", kb)\n\n    def source():\n        listed = agent.list_data_sources(knowledgeBaseId=cfg[\"kb\"], maxResults=100)\n        if listed.get(\"nextToken\") or {s[\"dataSourceId\"] for s in listed[\"dataSourceSummaries\"]} != {cfg[\"source\"]}:\n            return False\n        ds = agent.get_data_source(knowledgeBaseId=cfg[\"kb\"], dataSourceId=cfg[\"source\"])[\"dataSource\"]\n        conf = ds[\"dataSourceConfiguration\"]\n        return (ds[\"status\"] == \"AVAILABLE\" and conf[\"type\"] == \"S3\"\n                and conf[\"s3Configuration\"][\"bucketArn\"] == \"arn:aws:s3:::\" + cfg[\"bucket\"]\n                and not conf[\"s3Configuration\"].get(\"inclusionPrefixes\"))\n    test(\"KNOWLEDGE_SOURCE\", source)\n\n    br = c[\"bedrock\"]\n    def guardrail():\n        g = br.get_guardrail(guardrailIdentifier=cfg[\"guardrail\"], guardrailVersion=\"2\")\n        return g[\"status\"] == \"READY\" and g[\"version\"] == \"2\" and g[\"guardrailId\"] == cfg[\"guardrail\"]\n    test(\"GUARDRAIL_VERSION\", guardrail)\n\n    def logging_off():\n        conf = br.get_model_invocation_logging_configuration()[\"loggingConfig\"]\n        return conf.get(\"textDataDeliveryEnabled\") is False and not any(\n            v is True for k, v in conf.items() if k.endswith(\"DataDeliveryEnabled\"))\n    test(\"RAW_LOGGING_OFF\", logging_off)\n\n    def alias():\n        paginator = c[\"kms\"].get_paginator(\"list_aliases\")\n        for i, page in enumerate(paginator.paginate(), 1):\n            if i > 10:\n                return False\n            for a in page.get(\"Aliases\", []):\n                if a[\"AliasName\"] == \"alias/enterprise-ai-document-integrity\":\n                    return a.get(\"TargetKeyId\") == cfg[\"key_id\"]\n        return False\n    test(\"SIGNING_KEY_ALIAS\", alias)\n    return checks, failures\n\n\ndef handler(event, context):\n    # Test mode simulates a bad result without changing an AWS security setting\n    # and intentionally does not publish a misleading production health metric.\n    mode = event.get(\"mode\", \"scheduled\") if isinstance(event, dict) else \"scheduled\"\n    if mode not in (\"scheduled\", \"manual\", \"test-failure\"):\n        raise RuntimeError(\"Unsupported posture monitor mode.\")\n    cfg = json.loads(os.environ[\"POSTURE_CONFIG\"])\n    c = clients()\n    checks, failures = evaluate(cfg, c)\n    if mode == \"test-failure\":\n        failures.append(\"SIMULATED_FAILURE\")\n    result = {\"project\": PROJECT, \"status\": \"FAIL\" if failures else \"PASS\",\n              \"checks\": len(checks), \"failed_checks\": failures, \"mode\": mode}\n    if mode != \"test-failure\":\n        c[\"cloudwatch\"].put_metric_data(Namespace=NAMESPACE, MetricData=[{\n            \"MetricName\": METRIC, \"Dimensions\": [{\"Name\": \"Project\", \"Value\": PROJECT}],\n            \"Value\": 0 if failures else 1, \"Unit\": \"Count\"}])\n    print(json.dumps(result, separators=(\",\", \":\")), flush=True)\n    return result\n"


def select_topic(account):
    alarms = aws("cloudwatch", "describe-alarms", "--alarm-types", "MetricAlarm", "CompositeAlarm")
    entries = alarms.get("MetricAlarms", []) + alarms.get("CompositeAlarms", [])
    owned_prefix = f"arn:aws:sns:{REGION}:{account}:"
    linked = {a for al in entries if TOPIC_PATTERN.search(al["AlarmName"])
              for a in al.get("AlarmActions", []) if a.startswith(owned_prefix)}
    candidates = [t["TopicArn"] for t in aws("sns", "list-topics")["Topics"]
                  if t["TopicArn"].startswith(owned_prefix)
                  and (TOPIC_PATTERN.search(t["TopicArn"].rsplit(":", 1)[-1]) or t["TopicArn"] in linked)]
    require(len(candidates) == 1 and candidates[0] in linked,
            "Existing approved SNS candidate is missing or ambiguous.")
    arn = candidates[0]
    subs = aws("sns", "list-subscriptions-by-topic", "--topic-arn", arn)["Subscriptions"]
    require(len(subs) == 1 and subs[0]["Protocol"] in ("email", "email-json")
            and subs[0]["SubscriptionArn"].startswith("arn:aws:sns:"),
            "Existing SNS subscription changed; review before using it.")
    attrs = aws("sns", "get-topic-attributes", "--topic-arn", arn)["Attributes"]
    require(attrs["TopicArn"] == arn and attrs.get("Owner") == account
            and attrs.get("FifoTopic", "false").lower() == "false",
            "Unexpected SNS topic configuration.")
    require(not attrs.get("KmsMasterKeyId"),
            "SNS topic encryption requires a separate CloudWatch publishing policy review.")
    print("Existing linked SNS topic and one confirmed email: verified.", flush=True)
    return arn


def monitor_config(manifest, folder):
    account = manifest["account"]
    key_receipt = json.loads(read_private(folder / "signing-key-receipt.json", 2048))
    key = aws("kms", "describe-key", "--key-id", KMS_ALIAS)["KeyMetadata"]
    require(key["Arn"] == key_receipt["key_arn"] and key["KeyId"] == key_receipt["key_id"]
            and key["KeyUsage"] == "SIGN_VERIFY" and key["KeyState"] == "Enabled"
            and key["KeySpec"] == "ECC_NIST_P256", "Signing key is not the approved key.")
    guardrails = aws("bedrock", "list-guardrails")["guardrails"]
    matches = {g["id"] for g in guardrails if g["name"] == GUARDRAIL_NAME}
    require(len(matches) == 1, "Project guardrail is missing or ambiguous.")
    guardrail_id = next(iter(matches))
    g = aws("bedrock", "get-guardrail", "--guardrail-identifier", guardrail_id,
            "--guardrail-version", "2")
    require(g["name"] == GUARDRAIL_NAME and g["guardrailId"] == guardrail_id
            and g["version"] == "2" and g["status"] == "READY", "Guardrail is not the tested version.")
    require(g["guardrailArn"] == f"arn:aws:bedrock:{REGION}:{account}:guardrail/{guardrail_id}",
            "Unexpected guardrail ARN.")
    conf = aws("bedrock", "get-model-invocation-logging-configuration")["loggingConfig"]
    require(conf.get("textDataDeliveryEnabled") is False
            and not any(v is True for k, v in conf.items() if k.endswith("DataDeliveryEnabled")),
            "Raw model delivery differs from the approved setting.")
    return {"account": account, "bucket": manifest["bucket"],
            "kb": manifest["knowledge_base_id"], "source": manifest["data_source_id"],
            "documents": manifest["documents"], "guardrail": guardrail_id, "key_id": key["KeyId"]}


def statement(actions, resource, condition=None):
    result = {"Effect": "Allow", "Action": actions, "Resource": resource}
    if condition:
        result["Condition"] = condition
    return result


def template(cfg, topic):
    account = cfg["account"]
    require(all(not any(c in e["key"] for c in ("*", "?", "${")) for e in cfg["documents"]),
            "Unexpected wildcard or policy-variable characters in a document key.")
    bucket = "arn:aws:s3:::" + cfg["bucket"]
    kb = f"arn:aws:bedrock:{REGION}:{account}:knowledge-base/{cfg['kb']}"
    guardrail = f"arn:aws:bedrock:{REGION}:{account}:guardrail/{cfg['guardrail']}"
    lambda_arn = f"arn:aws:lambda:{REGION}:{account}:function:{FUNCTION}"
    logs_arn = f"arn:aws:logs:{REGION}:{account}:log-group:/aws/lambda/{FUNCTION}:*"
    group_arn = f"arn:aws:scheduler:{REGION}:{account}:schedule-group/{SCHEDULE_GROUP}"
    region_condition = {"StringEquals": {"aws:RequestedRegion": REGION}}
    monitor_policy = {"Version": "2012-10-17", "Statement": [
        statement(["s3:GetBucketPublicAccessBlock", "s3:GetEncryptionConfiguration",
                   "s3:GetBucketVersioning", "s3:ListBucket"], bucket),
        statement("s3:GetObject", [bucket + "/" + e["key"] for e in cfg["documents"]]),
        statement(["bedrock:GetKnowledgeBase", "bedrock:GetDataSource", "bedrock:ListDataSources"], kb),
        statement("bedrock:GetGuardrail", guardrail),
        statement("bedrock:GetModelInvocationLoggingConfiguration", "*", region_condition),
        statement("kms:ListAliases", "*", region_condition),
        statement(["logs:CreateLogStream", "logs:PutLogEvents"], logs_arn),
        statement("cloudwatch:PutMetricData", "*",
                  {"StringEquals": {"cloudwatch:namespace": NAMESPACE, "aws:RequestedRegion": REGION}}),
    ]}
    scheduler_policy = {"Version": "2012-10-17",
                        "Statement": [statement("lambda:InvokeFunction", lambda_arn)]}
    def trust(service, condition=None):
        s = {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        if condition:
            s["Condition"] = condition
        return {"Version": "2012-10-17", "Statement": [s]}
    tags = [{"Key": "Project", "Value": PROJECT}, {"Key": "Stage", "Value": "5"}]
    parameters = {
        "EnableSchedule": {"Type": "String", "Default": "false", "AllowedValues": ["false", "true"]},
        "EnableAlarmActions": {"Type": "String", "Default": "false", "AllowedValues": ["false", "true"]},
    }
    t = {"AWSTemplateFormatVersion": "2010-09-09",
         "Description": "Enterprise AI project-only hourly security posture monitor.",
         "Parameters": parameters,
         "Conditions": {
             "ScheduleOn": {"Fn::Equals": [{"Ref": "EnableSchedule"}, "true"]},
             "AlarmOn": {"Fn::Equals": [{"Ref": "EnableAlarmActions"}, "true"]},
         },
         "Resources": {
             "MonitorLogGroup": {"Type": "AWS::Logs::LogGroup", "Properties": {
                 "LogGroupName": "/aws/lambda/" + FUNCTION, "RetentionInDays": 7, "Tags": tags}},
             "MonitorRole": {"Type": "AWS::IAM::Role", "Properties": {
                 "RoleName": STACK+"-lambda-role", "AssumeRolePolicyDocument": trust("lambda.amazonaws.com"),
                 "Policies": [{"PolicyName": "ProjectPostureOnly", "PolicyDocument": monitor_policy}],
                 "Tags": tags}},
             "MonitorFunction": {"Type": "AWS::Lambda::Function", "DependsOn": "MonitorLogGroup", "Properties": {
                 "FunctionName": FUNCTION, "Runtime": "python3.12", "Handler": "index.handler",
                 "Role": {"Fn::GetAtt": ["MonitorRole", "Arn"]},
                 "Code": {"ZipFile": LAMBDA_CODE}, "MemorySize": 256, "Timeout": 30,
                 "Environment": {"Variables": {"POSTURE_CONFIG": json.dumps(cfg, separators=(",", ":"))}},
                 "Tags": tags}},
             "MonitorInvokeConfig": {"Type": "AWS::Lambda::EventInvokeConfig", "Properties": {
                 "FunctionName": {"Ref": "MonitorFunction"}, "Qualifier": "$LATEST",
                 "MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60}},
             "ScheduleGroup": {"Type": "AWS::Scheduler::ScheduleGroup", "Properties": {
                 "Name": SCHEDULE_GROUP, "Tags": tags}},
             "ScheduleRole": {"Type": "AWS::IAM::Role", "Properties": {
                 "RoleName": STACK+"-scheduler-role", "AssumeRolePolicyDocument": trust(
                     "scheduler.amazonaws.com", {"StringEquals": {"aws:SourceAccount": account},
                                                  "ArnEquals": {"aws:SourceArn": group_arn}}),
                 "Policies": [{"PolicyName": "InvokeProjectMonitorOnly", "PolicyDocument": scheduler_policy}],
                 "Tags": tags}},
             "MonitorSchedule": {"Type": "AWS::Scheduler::Schedule", "DependsOn": "MonitorInvokeConfig",
                 "Properties": {
                 "Name": SCHEDULE, "GroupName": {"Ref": "ScheduleGroup"},
                 "ScheduleExpression": "cron(15 * * * ? *)", "ScheduleExpressionTimezone": "UTC",
                 "FlexibleTimeWindow": {"Mode": "OFF"},
                 "State": {"Fn::If": ["ScheduleOn", "ENABLED", "DISABLED"]},
                 "Target": {"Arn": {"Fn::GetAtt": ["MonitorFunction", "Arn"]},
                            "RoleArn": {"Fn::GetAtt": ["ScheduleRole", "Arn"]},
                            "Input": json.dumps({"mode": "scheduled"}),
                            "RetryPolicy": {"MaximumEventAgeInSeconds": 60, "MaximumRetryAttempts": 0}}}},
             "MonitorAlarm": {"Type": "AWS::CloudWatch::Alarm", "Properties": {
                 "AlarmName": ALARM,
                 "AlarmDescription": "Project posture check failed or has missing health data; inspect safe monitor logs.",
                 "Namespace": NAMESPACE, "MetricName": METRIC,
                 "Dimensions": [{"Name": "Project", "Value": PROJECT}],
                 "Statistic": "Minimum", "Period": 3600, "EvaluationPeriods": 1,
                 "DatapointsToAlarm": 1, "Threshold": 1, "ComparisonOperator": "LessThanThreshold",
                 "TreatMissingData": "breaching",
                 "AlarmActions": [topic], "OKActions": [topic],
                 "ActionsEnabled": {"Fn::If": ["AlarmOn", True, False]}, "Tags": tags}},
         }}
    return t, monitor_policy, scheduler_policy


def validate_permissions(policy, label):
    result = aws("accessanalyzer", "validate-policy", "--policy-type", "IDENTITY_POLICY",
                 "--policy-document", json.dumps(policy))
    findings = result["findings"]
    errors = [f for f in findings if f["findingType"] == "ERROR"]
    warnings = [f for f in findings if f["findingType"] in ("SECURITY_WARNING", "WARNING")]
    print(f"{label}: errors={len(errors)}, warnings={len(warnings)}, total findings={len(findings)}", flush=True)
    for f in warnings:
        print("Policy review finding:", f["findingType"], f["issueCode"], flush=True)
    require(not errors, "IAM Access Analyzer returned an error.")
    return len(warnings)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review-dir", required=True)
    parser.add_argument("--approved-manifest-sha256", required=True)
    parser.add_argument("--trusted-public-key-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    folder = Path(args.review_dir).expanduser()
    require(folder.is_dir() and not folder.is_symlink()
            and folder.resolve().parent == Path.home().resolve()
            and re.fullmatch(r"enterprise-ai-integrity-review-[a-z0-9_]+", folder.name)
            and folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077,
            "Use the existing private review folder.")
    pins = (args.approved_manifest_sha256.lower(), args.trusted_public_key_sha256.lower())
    require(all(re.fullmatch(r"[0-9a-f]{64}", x) for x in pins), "Invalid trusted fingerprint.")
    print("Stage 5.2: prepare private CloudFormation plan (read-only).", flush=True)
    data = read_private(folder / "signed-manifest.json", 4096)
    manifest = verify_record(data, read_private(folder / "manifest-signature.der", 1024),
                             read_private(folder / "signing-public-key.der", 1024), *pins)
    check_current_sources(manifest, folder)
    print("Signed baseline and current source bytes: verified.", flush=True)
    receipt = json.loads(read_private(folder / "signing-key-receipt.json", 2048))
    require(receipt.get("approved_digest") == pins[0], "Signing receipt does not match the approved record.")
    cfg = monitor_config(manifest, folder)
    topic = select_topic(cfg["account"])
    stacks = aws("cloudformation", "list-stacks")["StackSummaries"]
    require(not any(s["StackName"] == STACK and s["StackStatus"] != "DELETE_COMPLETE" for s in stacks),
            "Proposed monitoring stack already exists; stop before creating a duplicate.")
    t, monitor, scheduler = template(cfg, topic)
    warnings = validate_permissions(monitor, "Monitor execution policy")
    warnings += validate_permissions(scheduler, "Scheduler invocation policy")
    data = json.dumps(t, sort_keys=True, separators=(",", ":")).encode()
    require(len(data) < 51200, "Template exceeds API size limit.")
    target = Path(tempfile.mkdtemp(prefix="enterprise-ai-posture-plan-", dir=Path.home()))
    plan = target / "monitoring-template.json"
    with plan.open("xb") as out:
        out.write(data)
    result = aws("cloudformation", "validate-template", "--template-body", "file://" + str(plan))
    require(bool({"CAPABILITY_NAMED_IAM", "CAPABILITY_IAM"} & set(result.get("Capabilities", []))),
            "Unexpected CloudFormation validation capability response.")
    print("CloudFormation template validation: PASS", flush=True)
    print("Planned resources:", len(t["Resources"]), flush=True)
    print("Deployment needs CAPABILITY_NAMED_IAM for the two named roles.", flush=True)
    print("Schedule: hourly at minute 15 UTC; initially DISABLED.", flush=True)
    print("Alarm actions: initially DISABLED; existing SNS destination configured.", flush=True)
    print("New safe log group retention: 7 days.", flush=True)
    print("Private plan path: ~/" + target.name + "/monitoring-template.json", flush=True)
    print("Plan SHA-256:", digest(data), flush=True)
    print("Policy warnings requiring review:", warnings, flush=True)
    print("No AWS resources created, no cloud settings changed, no alerts sent.", flush=True)
    print("Stage 5.2 preview complete; review before deploying.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, KeyError, ValueError, OSError, TypeError) as exc:
        print("STOP:", str(exc) if isinstance(exc, RuntimeError)
              else "Unexpected response or plan artifact; preview incomplete.", file=sys.stderr)
        sys.exit(1)
