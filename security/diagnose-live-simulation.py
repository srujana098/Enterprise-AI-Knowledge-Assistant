#!/usr/bin/env python3
"""Read-only diagnosis of the stopped application IAM principal simulation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

ACT_SHA = "79d5e7e11e914e7bf263cf15e2cb4557cec08430fdf885e70609152308e35872"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--plan-dir", required=True)
    p.add_argument("--config-sha256", required=True)
    p.add_argument("--policy-sha256", required=True)
    args = p.parse_args()
    folder = Path(args.plan_dir).expanduser()
    require(folder.is_dir() and not folder.is_symlink()
            and folder.resolve().parent == Path.home().resolve()
            and re.fullmatch(r"enterprise-ai-app-plan-[a-z0-9_]+", folder.name)
            and folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077,
            "Use the original private app plan directory.")
    require(all(re.fullmatch(r"[0-9a-f]{64}", x) for x in (args.config_sha256, args.policy_sha256)),
            "Invalid fingerprints.")
    path = Path.home() / "activate-live-policy.py"
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and path.stat().st_size <= 60000, "Verified activation script missing.")
    code = path.read_bytes()
    require(hashlib.sha256(code).hexdigest() == ACT_SHA, "Activation script digest mismatch.")
    ns = {"__name__": "verified_activation"}
    exec(compile(code, "verified-activation.py", "exec"), ns)
    prev = ns["load_verified"]("test-app-aws.py", ns["TEST_SHA"])
    _, settings, policy, backup, prep = prev["load_candidate"](folder, args.config_sha256, args.policy_sha256)
    plan = json.loads(prev["private_read"](folder / ns["RECEIPT"]))
    state = json.loads(prev["private_read"](folder / ns["ACTIVATION"]))
    account = settings.manifest["account"]
    require(plan["prepared"] is True and plan["account"] == account
            and plan["policy_arn"] == backup["policy_arn"]
            and plan["policy_sha256"] == args.policy_sha256
            and plan["config_sha256"] == args.config_sha256
            and plan["original_default"] == backup["default_version"]
            and state["policy_sha256"] == args.policy_sha256
            and state["original_default"] == backup["default_version"]
            and state["candidate_version"] == plan["candidate_version"]
            and state["activated"] is False and state["rolled_back"] is True,
            "Original rollback receipt changed.")
    import boto3
    import botocore
    from botocore.config import Config
    session = boto3.Session()
    sdk = Config(connect_timeout=5, read_timeout=60, retries={"total_max_attempts": 1, "mode": "standard"})
    client = lambda service: session.client(service, region_name=settings.region, config=sdk)
    iam = client("iam")
    who = client("sts").get_caller_identity()
    require(who["Account"] == account and who["Arn"] == f"arn:aws:iam::{account}:user/{prev['LAB']}",
            "Use the approved IAM lab identity.")
    current, user = ns["verify_state"](iam, backup, policy, plan, account, prep)
    require(current == backup["default_version"], "Original policy is no longer active.")
    print("Rollback verified: original default active; candidate inactive.", flush=True)
    print("SDK:", boto3.__version__, "Botocore:", botocore.__version__, flush=True)
    membership = iam.meta.service_model.operation_model("SimulatePrincipalPolicy").input_shape.members
    print("Principal simulator SDK input fields:", ", ".join(sorted(membership)), flush=True)
    m = settings.manifest
    cfg = {"account": account, "kb": settings.kb_id, "guardrail": settings.guardrail_id,
           "bucket": m["bucket"], "documents": m["documents"]}
    models = sorted(f"arn:aws:bedrock:{r}::foundation-model/{prep['MODEL']}" for r in prep["REGIONS"])
    rebuilt, kb, gr, objects = prep["build_policy"](cfg, settings.model_arn, models)
    require(rebuilt == policy, "Candidate policy differs.")
    cases = prep["case_list"](kb, gr, settings.model_arn, models, objects)
    require(len(cases) == 26, "Unexpected case inventory.")
    # Start with the first test not reported by the aborted activation.
    ordered = cases[9:] + cases[:9]
    errors = 0
    response_count = 0
    for label, action, resource, context, candidate_expected in ordered:
        request = {"PolicySourceArn": user, "ActionNames": [action], "ResourceArns": [resource]}
        if context:
            request["ContextEntries"] = [{"ContextKeyName": "bedrock:InferenceProfileArn",
                                          "ContextKeyValues": [context], "ContextKeyType": "string"}]
        try:
            result = iam.simulate_principal_policy(**request)
            items = result["EvaluationResults"]
            if len(items) != 1 or result.get("IsTruncated"):
                print(label + ": unexpected result count/truncation", flush=True)
                errors += 1
            else:
                item = items[0]
                details = item.get("ResourceSpecificResults") or []
                decision = item.get("EvalDecision")
                valid_decisions = {"allowed", "implicitDeny", "explicitDeny"}
                safe_decision = decision if decision in valid_decisions else "unexpected"
                exact = item.get("EvalResourceName") == resource
                specific = sum(x.get("EvalResourceName") == resource for x in details)
                print(f"{label}: response={safe_decision}; top-level resource match={exact}; "
                      f"resource-specific results={len(details)}; exact matches={specific}; "
                      f"action match={item.get('EvalActionName') == action}", flush=True)
                response_count += 1
        except Exception as exc:
            error = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
            safe = error if re.fullmatch(r"[A-Za-z0-9]{1,60}", error) else type(exc).__name__
            print(label + ": API/SDK error=" + safe, flush=True)
            errors += 1
        time.sleep(1)
    require(ns["verify_state"](iam, backup, policy, plan, account, prep)[0] == backup["default_version"],
            "Original default changed during read-only diagnosis.")
    print(f"Read-only simulator diagnosis: {response_count}/26 responses; {errors} API/shape errors.", flush=True)
    print("Decisions above are for the original active policy, not the proposed candidate.", flush=True)
    print("Original IAM policy still active. No writes, model calls or app deployment.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print("STOP:", str(exc) if type(exc) is RuntimeError else
              "Read-only diagnosis failed; no IAM changes made.", file=sys.stderr, flush=True)
        sys.exit(1)
