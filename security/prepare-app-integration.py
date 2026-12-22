#!/usr/bin/env python3
"""Stage 6.1: prepare private app configuration and a scoped policy; no deployment."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

REGION = "us-east-1"
PREVIEW_SHA = "22cd8711e523df999d8bc21eefaf729870561231b73f2ff43c5068c0aab2054b"
PROFILE = "us.amazon.nova-micro-v1:0"
MODEL = "amazon.nova-micro-v1:0"
REGIONS = {"us-east-1", "us-east-2", "us-west-2"}
APP_USER = "enterprise-ai-streamlit-deploy"
APP_POLICY = "EnterpriseAIStreamlitBedrockAccess"
READ_ONLY = {
    ("bedrock", "get-inference-profile"), ("iam", "get-user"),
    ("iam", "list-attached-user-policies"), ("iam", "list-user-policies"),
    ("iam", "list-groups-for-user"), ("iam", "get-policy"), ("iam", "get-policy-version"),
    ("iam", "list-policy-versions"), ("iam", "simulate-custom-policy"),
    ("accessanalyzer", "validate-policy"),
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def aws(service, operation, *args):
    require((service, operation) in READ_ONLY, "Operation outside read-only allowlist.")
    result = subprocess.run(["aws", service, operation, *args, "--region", REGION,
                             "--output", "json", "--no-cli-pager"],
                            capture_output=True, text=True)
    require(result.returncode == 0, f"{service} {operation} failed; audit incomplete.")
    return json.loads(result.stdout.strip() or "{}")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def local_read(path, maximum):
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and 0 < path.stat().st_size <= maximum, "Unexpected local file.")
    return path.read_bytes()


def load_preview():
    path = Path.home() / "prepare-posture-monitor.py"
    code = local_read(path, 60000)
    require(digest(code) == PREVIEW_SHA, "Previously verified preview script digest mismatch.")
    ns = {"__name__": "verified_preview"}
    exec(compile(code, "verified-preview.py", "exec"), ns)
    return ns


def allow(sid, action, resource, condition=None):
    result = {"Sid": sid, "Effect": "Allow", "Action": action, "Resource": resource}
    if condition:
        result["Condition"] = condition
    return result


def build_policy(cfg, profile, models):
    account = cfg["account"]
    kb = f"arn:aws:bedrock:{REGION}:{account}:knowledge-base/{cfg['kb']}"
    gr = f"arn:aws:bedrock:{REGION}:{account}:guardrail/{cfg['guardrail']}"
    require(len(cfg["documents"]) == 3 and len({e["key"] for e in cfg["documents"]}) == 3
            and all(not any(c in e["key"] for c in ("*", "?", "${")) for e in cfg["documents"]),
            "Unexpected or wildcard document key.")
    objects = ["arn:aws:s3:::" + cfg["bucket"] + "/" + e["key"] for e in cfg["documents"]]
    return {"Version": "2012-10-17", "Statement": [
        allow("RetrieveOnlyApprovedKnowledgeBase", "bedrock:Retrieve", kb),
        allow("ApplyOnlyApprovedGuardrail", "bedrock:ApplyGuardrail", gr),
        allow("InvokeOnlyApprovedInferenceProfile", "bedrock:InvokeModel", profile),
        allow("InvokeModelsOnlyThroughApprovedProfile", "bedrock:InvokeModel", models,
              {"ArnEquals": {"bedrock:InferenceProfileArn": profile}}),
        allow("ReadOnlyThreeApprovedCurrentDocuments", "s3:GetObject", objects),
    ]}, kb, gr, objects


def simulate(policy, action, resource, profile=None):
    request = {"PolicyInputList": [json.dumps(policy)], "ActionNames": [action],
               "ResourceArns": [resource]}
    if profile:
        request["ContextEntries"] = [{"ContextKeyName": "bedrock:InferenceProfileArn",
                                      "ContextKeyValues": [profile], "ContextKeyType": "string"}]
    result = aws("iam", "simulate-custom-policy", "--cli-input-json", json.dumps(request))
    evaluations = result["EvaluationResults"]
    require(len(evaluations) == 1, "Unexpected IAM simulation result.")
    return evaluations[0]["EvalDecision"]


def case_list(kb, gr, profile, models, objects):
    other_profile = profile.rsplit("/", 1)[0] + "/us.example-other-model-v1:0"
    cases = [
        ("Approved KB retrieval", "bedrock:Retrieve", kb, None, True),
        ("Approved guardrail", "bedrock:ApplyGuardrail", gr, None, True),
        ("Approved inference profile invocation", "bedrock:InvokeModel", profile, None, True),
        ("Other KB", "bedrock:Retrieve", kb.rsplit("/", 1)[0]+"/0000000000", None, False),
        ("Other guardrail", "bedrock:ApplyGuardrail", gr.rsplit("/", 1)[0]+"/0000000000", None, False),
        ("Other profile", "bedrock:InvokeModel", other_profile, None, False),
        ("Old broad retrieval-generation", "bedrock:RetrieveAndGenerate", "*", None, False),
        ("Profile configuration read (not needed)", "bedrock:GetInferenceProfile", profile, None, False),
        ("IAM user creation", "iam:CreateUser", "*", None, False),
        ("Signing key use", "kms:Sign", "*", None, False),
        ("Other bucket object", "s3:GetObject", "arn:aws:s3:::example-not-approved/private.txt", None, False),
        ("Unapproved source object", "s3:GetObject", objects[0]+".unapproved", None, False),
        ("Bucket listing", "s3:ListBucket", objects[0].split("/",1)[0], None, False),
        ("Historical object version read", "s3:GetObjectVersion", objects[0], None, False),
        ("Approved document overwrite", "s3:PutObject", objects[0], None, False),
        ("Approved document deletion", "s3:DeleteObject", objects[0], None, False),
    ]
    for index, arn in enumerate(objects, 1):
        cases.append((f"Read approved current document {index}", "s3:GetObject", arn, None, True))
    for model in models:
        region = model.split(":")[3]
        cases += [(f"Model via approved profile ({region})", "bedrock:InvokeModel", model, profile, True),
                  (f"Direct model call ({region})", "bedrock:InvokeModel", model, None, False)]
    cases.append(("Model via a different profile", "bedrock:InvokeModel", models[0], other_profile, False))
    return cases


def live_policy_backup():
    user = aws("iam", "get-user", "--user-name", APP_USER)["User"]
    require(user["UserName"] == APP_USER and not user.get("PermissionsBoundary"),
            "Application identity differs or has a permissions boundary; review first.")
    attached = aws("iam", "list-attached-user-policies", "--user-name", APP_USER)["AttachedPolicies"]
    require(len(attached) == 1 and attached[0]["PolicyName"] == APP_POLICY
            and not aws("iam", "list-user-policies", "--user-name", APP_USER)["PolicyNames"]
            and not aws("iam", "list-groups-for-user", "--user-name", APP_USER)["Groups"],
            "Application identity permissions changed; review first.")
    arn = attached[0]["PolicyArn"]
    policy = aws("iam", "get-policy", "--policy-arn", arn)["Policy"]
    require(policy["AttachmentCount"] == 1, "Application policy is shared; do not replace it.")
    version = policy["DefaultVersionId"]
    document = aws("iam", "get-policy-version", "--policy-arn", arn, "--version-id", version)["PolicyVersion"]["Document"]
    original = json.loads(local_read(Path.home() / "enterprise-ai-policy-backup.json", 16000))
    require(document == original, "Live application policy differs from the original saved policy.")
    versions = aws("iam", "list-policy-versions", "--policy-arn", arn)["Versions"]
    require(len(versions) < 5, "IAM policy version limit reached; review before any deployment.")
    print("Live app IAM identity and unchanged original policy: verified.", flush=True)
    print("IAM policy version slots available:", 5-len(versions), flush=True)
    return {"policy_arn": arn, "default_version": version, "policy_document": document}


def configuration(cfg, profile, manifest, signature, public_key):
    # No AWS credentials or document contents are embedded. This is a private file
    # for the future application deployment; keep the pins in protected configuration.
    enc = lambda data: base64.b64encode(data).decode("ascii")
    settings = {
        "AWS_REGION": REGION, "KNOWLEDGE_BASE_ID": cfg["kb"],
        "BEDROCK_GUARDRAIL_ID": cfg["guardrail"], "BEDROCK_GUARDRAIL_VERSION": "2",
        "BEDROCK_MODEL_ARN": profile,
        "APP_INTEGRITY_MANIFEST_B64": enc(manifest),
        "APP_INTEGRITY_SIGNATURE_B64": enc(signature),
        "APP_INTEGRITY_PUBLIC_KEY_B64": enc(public_key),
        "APP_INTEGRITY_MANIFEST_SHA256": digest(manifest),
        "APP_INTEGRITY_PUBLIC_KEY_SHA256": digest(public_key),
        "KB_MIN_RELEVANCE_SCORE": "0.50",
    }
    return ("# Private app settings only. Preserve existing AWS credentials separately.\n"
            + "".join(f"{k} = {json.dumps(v)}\n" for k, v in settings.items())).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review-dir", required=True)
    parser.add_argument("--approved-manifest-sha256", required=True)
    parser.add_argument("--trusted-public-key-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    ns = load_preview()
    folder = Path(args.review_dir).expanduser()
    require(folder.is_dir() and not folder.is_symlink() and folder.resolve().parent == Path.home().resolve()
            and re.fullmatch(r"enterprise-ai-integrity-review-[a-z0-9_]+", folder.name)
            and folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077,
            "Use the existing private integrity review directory.")
    pins = (args.approved_manifest_sha256.lower(), args.trusted_public_key_sha256.lower())
    require(all(re.fullmatch(r"[0-9a-f]{64}", x) for x in pins), "Invalid trusted fingerprint.")
    print("Stage 6.1: read-only application integration preview.", flush=True)
    manifest = local_read(folder / "signed-manifest.json", 4096)
    signature = local_read(folder / "manifest-signature.der", 1024)
    public_key = local_read(folder / "signing-public-key.der", 1024)
    data = ns["verify_record"](manifest, signature, public_key, *pins)
    ns["check_current_sources"](data, folder)
    cfg = ns["monitor_config"](data, folder)
    print("Signed source baseline, Guardrail version 2 and raw logging setting: verified.", flush=True)
    profile = aws("bedrock", "get-inference-profile", "--inference-profile-identifier", PROFILE)
    require(profile["status"] == "ACTIVE", "Approved inference profile is not active.")
    arn = profile["inferenceProfileArn"]
    require(arn == f"arn:aws:bedrock:{REGION}:{cfg['account']}:inference-profile/{PROFILE}",
            "Inference profile ARN differs from the approved design.")
    models = sorted({m["modelArn"] for m in profile["models"]})
    require(set(models) == {f"arn:aws:bedrock:{region}::foundation-model/{MODEL}" for region in REGIONS},
            "Cross-region inference destinations changed.")
    print("Approved inference profile and its three model destinations: verified.", flush=True)
    rollback = live_policy_backup()
    policy, kb, gr, objects = build_policy(cfg, arn, models)
    directory = Path(tempfile.mkdtemp(prefix="enterprise-ai-app-plan-", dir=Path.home()))
    candidate = directory / "app-policy-candidate.json"
    candidate.write_bytes(json.dumps(policy, sort_keys=True, separators=(",", ":")).encode())
    findings = aws("accessanalyzer", "validate-policy", "--policy-type", "IDENTITY_POLICY",
                   "--policy-document", "file://" + str(candidate))["findings"]
    print("IAM Access Analyzer findings:", len(findings), flush=True)
    for item in findings:
        print("Finding:", item["findingType"], item["issueCode"], flush=True)
    require(not findings, "Review policy findings before integration.")
    tests = case_list(kb, gr, arn, models, objects)
    passed = 0
    for label, action, resource, context, should_allow in tests:
        decision = simulate(policy, action, resource, context)
        ok = decision == "allowed" if should_allow else decision in ("implicitDeny", "explicitDeny")
        passed += int(ok)
        print(f"{label}: {'PASS' if ok else 'FAIL'} ({decision})", flush=True)
    print(f"Final candidate policy simulation: {passed}/{len(tests)} passed.", flush=True)
    require(passed == len(tests), "Candidate IAM simulation failed.")
    config = configuration(cfg, arn, manifest, signature, public_key)
    (directory / "app-security-secrets.toml").write_bytes(config)
    (directory / "original-app-policy-backup.json").write_text(json.dumps(rollback, sort_keys=True), encoding="utf-8")
    print("Private app integration plan:", "~/" + directory.name, flush=True)
    print("Candidate IAM policy SHA-256:", digest(candidate.read_bytes()), flush=True)
    print("Private app configuration SHA-256:", digest(config), flush=True)
    print("No AWS credentials copied; no document text included in configuration.", flush=True)
    print("No existing policies, application or AWS resources changed.", flush=True)
    print("Stage 6.1 preview complete; review before installing the candidate application.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, KeyError, ValueError, OSError, TypeError) as exc:
        print("STOP:", str(exc) if isinstance(exc, RuntimeError)
              else "Unexpected response; app preview incomplete.", file=sys.stderr)
        sys.exit(1)
