#!/usr/bin/env python3
"""Prepare and test a restricted Bedrock policy. No AWS resources are changed."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

REGION = "us-east-1"
KB_NAME = "enterprise-ai-knowledge-base"
GUARDRAIL_NAME = "enterprise-ai-security-guardrail"
PROFILE_ID = "us.amazon.nova-micro-v1:0"
MODEL_ID = "amazon.nova-micro-v1:0"
EXPECTED_REGIONS = {"us-east-1", "us-east-2", "us-west-2"}


def aws(service, operation, *args):
    result = subprocess.run(
        ["aws", service, operation, *args, "--region", REGION,
         "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True,
    )
    if result.returncode:
        # Do not print account identifiers or policy contents.
        error = re.sub(r"\b\d{12}\b", "REDACTED", result.stderr)
        raise RuntimeError(f"{service} {operation} failed: {error.strip()}")
    return json.loads(result.stdout)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def only_id(items, name, id_key):
    ids = {item[id_key] for item in items if item["name"] == name}
    require(len(ids) == 1, f"Expected one resource named {name}.")
    return ids.pop()


def allow(sid, action, resource, condition=None):
    statement = {"Sid": sid, "Effect": "Allow", "Action": action,
                 "Resource": resource}
    if condition:
        statement["Condition"] = condition
    return statement


def alternate_resource(arn, replacement):
    return arn.rsplit("/", 1)[0] + "/" + replacement


def simulate(policy, action, resource, profile=None):
    request = {
        "PolicyInputList": [json.dumps(policy)],
        "ActionNames": [action],
        "ResourceArns": [resource],
    }
    if profile:
        request["ContextEntries"] = [{
            "ContextKeyName": "bedrock:InferenceProfileArn",
            "ContextKeyValues": [profile],
            "ContextKeyType": "string",
        }]
    result = aws("iam", "simulate-custom-policy", "--cli-input-json",
                 json.dumps(request))
    evaluations = result["EvaluationResults"]
    require(len(evaluations) == 1, "Unexpected simulation result.")
    return evaluations[0]["EvalDecision"]


def main():
    print("Preparing candidate policy (no live IAM changes).", flush=True)
    kb_id = only_id(aws("bedrock-agent", "list-knowledge-bases")[
        "knowledgeBaseSummaries"], KB_NAME, "knowledgeBaseId")
    kb = aws("bedrock-agent", "get-knowledge-base", "--knowledge-base-id",
             kb_id)["knowledgeBase"]
    require(kb["status"] == "ACTIVE", "Knowledge Base is not ACTIVE.")
    kb_arn = kb["knowledgeBaseArn"]

    gr_id = only_id(aws("bedrock", "list-guardrails")["guardrails"],
                    GUARDRAIL_NAME, "id")
    guardrail = aws("bedrock", "get-guardrail", "--guardrail-identifier",
                    gr_id, "--guardrail-version", "1")
    require(guardrail["status"] == "READY", "Guardrail version 1 is not READY.")
    gr_arn = guardrail["guardrailArn"]

    profile = aws("bedrock", "get-inference-profile",
                  "--inference-profile-identifier", PROFILE_ID)
    require(profile["status"] == "ACTIVE", "Inference profile is not ACTIVE.")
    profile_arn = profile["inferenceProfileArn"]
    models = sorted({item["modelArn"] for item in profile["models"]})
    expected = {f"arn:aws:bedrock:{region}::foundation-model/{MODEL_ID}"
                for region in EXPECTED_REGIONS}
    require(set(models) == expected,
            "Inference profile destinations changed. Review before continuing.")
    print("Approved resources found: 1 Knowledge Base, 1 guardrail, "
          "1 inference profile and 3 model destinations.", flush=True)

    policy = {"Version": "2012-10-17", "Statement": [
        allow("RetrieveOnlyApprovedKnowledgeBase", "bedrock:Retrieve", kb_arn),
        allow("ReadOnlyApprovedProfile", "bedrock:GetInferenceProfile", profile_arn),
        allow("ApplyOnlyApprovedGuardrail", "bedrock:ApplyGuardrail", gr_arn),
        allow("InvokeOnlyApprovedProfile", "bedrock:InvokeModel", profile_arn),
        allow("InvokeModelsOnlyThroughApprovedProfile", "bedrock:InvokeModel",
              models, {"ArnEquals": {"bedrock:InferenceProfileArn": profile_arn}}),
    ]}
    path = Path.home() / "enterprise-ai-policy-candidate.json"
    # Exclusive temporary file, then private atomic replacement.
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent,
                                     delete=False, encoding="utf-8") as f:
        temp_path = Path(f.name)
        json.dump(policy, f, indent=2)
        f.write("\n")
    os.replace(temp_path, path)
    print("Candidate saved privately in CloudShell.", flush=True)

    findings = aws("accessanalyzer", "validate-policy", "--policy-type",
                   "IDENTITY_POLICY", "--policy-document", "file://" + str(path))[
                       "findings"]
    print(f"Access Analyzer findings: {len(findings)}", flush=True)
    for finding in findings:
        print(f"  {finding['findingType']}: {finding['issueCode']}", flush=True)
    require(not findings, "Review findings before applying this policy.")

    tests = [
        ("Read approved Knowledge Base", "bedrock:Retrieve", kb_arn, None, True),
        ("Read approved inference profile", "bedrock:GetInferenceProfile",
         profile_arn, None, True),
        ("Apply approved guardrail", "bedrock:ApplyGuardrail", gr_arn, None, True),
        ("Invoke approved inference profile", "bedrock:InvokeModel",
         profile_arn, None, True),
        ("Reject another Knowledge Base", "bedrock:Retrieve",
         alternate_resource(kb_arn, "0000000000"), None, False),
        ("Reject another guardrail", "bedrock:ApplyGuardrail",
         alternate_resource(gr_arn, "0000000000"), None, False),
        ("Reject another inference profile", "bedrock:InvokeModel",
         alternate_resource(profile_arn, "us.example.other-model-v1:0"), None, False),
        ("Reject old broad RetrieveAndGenerate action", "bedrock:RetrieveAndGenerate",
         "*", None, False),
        ("Reject IAM user creation", "iam:CreateUser", "*", None, False),
        ("Reject S3 object deletion", "s3:DeleteObject",
         "arn:aws:s3:::example-not-approved/example.txt", None, False),
    ]
    for model in models:
        region = model.split(":")[3]
        tests.extend([
            (f"Allow model through approved profile ({region})", "bedrock:InvokeModel",
             model, profile_arn, True),
            (f"Reject direct model call ({region})", "bedrock:InvokeModel",
             model, None, False),
        ])
    tests.append(("Reject model through another profile", "bedrock:InvokeModel",
                  models[0], alternate_resource(profile_arn, "us.example.other-model-v1:0"),
                  False))
    passed = 0
    for label, action, resource, context, expected_allow in tests:
        decision = simulate(policy, action, resource, context)
        ok = (decision == "allowed" if expected_allow
              else decision in {"implicitDeny", "explicitDeny"})
        passed += int(ok)
        print(f"{label}: {'PASS' if ok else 'FAIL'} ({decision})", flush=True)
    print(f"Policy simulation: {passed}/{len(tests)} passed.", flush=True)
    print("Live IAM policy unchanged. Real app tests are still required.", flush=True)
    return 0 if passed == len(tests) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, KeyError, ValueError, OSError) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        sys.exit(1)
