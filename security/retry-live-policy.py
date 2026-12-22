#!/usr/bin/env python3
"""Retry a controlled IAM cutover after read-only candidate principal preflight."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

TEST_SHA = "f31aae38a623337317a725fa93ec7f44325ac60160e67ca29c797ad40f08fc26"
PREP_SHA = "4cbd89f12f8b6498d15875bf3a717e48137be2b73a97b38b280d67ccab43a591"
RECEIPT = "app-cutover-receipt.json"
PRIOR_ACTIVATION = "app-policy-activation-receipt.json"
ACTIVATION = "app-policy-activation-retry-receipt.json"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def load_verified(name, sha):
    path = Path.home() / name
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and path.stat().st_size <= 60000, "Previously verified script is missing.")
    code = path.read_bytes()
    require(hashlib.sha256(code).hexdigest() == sha, "Previously verified script fingerprint mismatch.")
    ns = {"__name__": "verified_" + name.replace("-", "_").replace(".", "_")}
    exec(compile(code, name, "exec"), ns)
    return ns


def verify_state(iam, backup, candidate, plan, account, prep):
    arn, old, new = backup["policy_arn"], backup["default_version"], plan["candidate_version"]
    name = prep["APP_USER"]
    user = iam.get_user(UserName=name)["User"]
    require(user["UserName"] == name and user["Arn"] == f"arn:aws:iam::{account}:user/{name}"
            and not user.get("PermissionsBoundary"), "App identity or boundary changed.")
    attached = iam.list_attached_user_policies(UserName=name)
    inline = iam.list_user_policies(UserName=name)
    groups = iam.list_groups_for_user(UserName=name)
    require(not any(x.get("IsTruncated") for x in (attached, inline, groups))
            and attached["AttachedPolicies"] == [{"PolicyName": prep["APP_POLICY"], "PolicyArn": arn}]
            and not inline["PolicyNames"] and not groups["Groups"],
            "App identity attachments changed.")
    info = iam.get_policy(PolicyArn=arn)["Policy"]
    require(info["AttachmentCount"] == 1 and info["DefaultVersionId"] in (old, new),
            "Policy attachment or default version changed.")
    inventory = iam.list_policy_versions(PolicyArn=arn)
    versions = inventory["Versions"]
    require(not inventory.get("IsTruncated")
            and {v["VersionId"] for v in versions} == set(plan["original_version_ids"]) | {new}
            and len(versions) == len({v["VersionId"] for v in versions})
            and [v["VersionId"] for v in versions if v["IsDefaultVersion"]] == [info["DefaultVersionId"]],
            "Policy version inventory changed.")
    for v, doc in ((old, backup["policy_document"]), (new, candidate)):
        record = iam.get_policy_version(PolicyArn=arn, VersionId=v)["PolicyVersion"]
        require(record["VersionId"] == v and record["Document"] == doc
                and record["IsDefaultVersion"] == (v == info["DefaultVersionId"]),
                "Original or candidate policy readback did not match.")
    return info["DefaultVersionId"], user["Arn"]


def wait_verified_state(iam, backup, policy, plan, account, prep, expected=None):
    for attempt in range(10):
        try:
            state = verify_state(iam, backup, policy, plan, account, prep)
            if expected is None or state[0] == expected:
                return state
        except Exception:
            if attempt == 9:
                raise
        if attempt < 9:
            time.sleep(3)
    raise RuntimeError("Policy default and version readback did not converge.")


def wait_default(iam, arn, version):
    for _ in range(12):
        if iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"] == version:
            return
        time.sleep(3)
    raise RuntimeError("Requested default policy version not verified.")


def safe_error(exc):
    code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
    return code if isinstance(code, str) and re.fullmatch(r"[A-Za-z0-9]{1,60}", code) else type(exc).__name__


def simulate_case(iam, user_arn, case, hypothetical=None):
    label, action, resource, context, allowed = case
    args = {"PolicySourceArn": user_arn, "ActionNames": [action], "ResourceArns": [resource]}
    if context:
        args["ContextEntries"] = [{"ContextKeyName": "bedrock:InferenceProfileArn",
                                   "ContextKeyValues": [context], "ContextKeyType": "string"}]
    if hypothetical is not None:
        # Exclude only the single attached original managed policy from this
        # simulation and include exactly the already approved candidate JSON.
        # No attached policy or its default version is changed by this API.
        arn, candidate = hypothetical
        args["PolicyExclusionList"] = [{"PolicyArn": arn}]
        args["PolicyInputList"] = [json.dumps(candidate, separators=(",", ":"))]
    time.sleep(1)
    try:
        result = iam.simulate_principal_policy(**args)
    except Exception as exc:
        print(label + ": simulator API/SDK error " + safe_error(exc), flush=True)
        raise
    items = result["EvaluationResults"]
    require(not result.get("IsTruncated") and len(items) == 1
            and items[0]["EvalActionName"] == action,
            label + ": unexpected principal simulation response.")
    item = items[0]
    decision = item.get("EvalDecision")
    specific = item.get("ResourceSpecificResults") or []
    if specific:
        require(len(specific) == 1 and specific[0].get("EvalResourceName") == resource
                and specific[0].get("EvalResourceDecision") == decision,
                label + ": resource-specific simulation differs from aggregate.")
    elif resource != "*":
        require(item.get("EvalResourceName") == resource,
                label + ": requested resource is not matched.")
    require(decision in ("allowed", "implicitDeny", "explicitDeny"),
            label + ": unknown simulation decision.")
    attempts = result.get("ResponseMetadata", {}).get("RetryAttempts", 0)
    if attempts:
        print(label + ": SDK read retry succeeded (" + str(attempts) + " retries).", flush=True)
    return decision == "allowed" if allowed else decision in ("implicitDeny", "explicitDeny")


def verify_simulation(iam, user_arn, cases, hypothetical=None):
    require(len(cases) == 26, "Unexpected permission test inventory.")
    if hypothetical is None:
        # Allow bounded IAM propagation before running all 26 actual cases.
        probe = [case for case in cases if case[1] in ("bedrock:ApplyGuardrail", "bedrock:RetrieveAndGenerate")
                 and case[0] in ("Approved guardrail", "Old broad retrieval-generation")]
        require(len(probe) == 2, "Missing permission transition probes.")
        ready = False
        for _ in range(10):
            if all(simulate_case(iam, user_arn, case) for case in probe):
                ready = True
                break
            time.sleep(4)
        require(ready, "New live policy permissions did not propagate as expected.")
    passed = 0
    for case in cases:
        ok = simulate_case(iam, user_arn, case, hypothetical)
        print(case[0] + ": " + ("PASS" if ok else "FAIL"), flush=True)
        passed += int(ok)
    label = "Hypothetical candidate on actual principal" if hypothetical else "Actual app principal policy simulation"
    require(passed == 26, f"{label} failed: {passed}/26.")
    print(label + ": 26/26 PASS.", flush=True)


def activate(iam, sim_iam, backup, policy, plan, account, prep, cases, path, save):
    old, new, arn = backup["default_version"], plan["candidate_version"], backup["policy_arn"]
    current, user = verify_state(iam, backup, policy, plan, account, prep)
    require(current == old, "Original policy must still be active before cutover.")
    require(not path.exists() and not path.is_symlink(), "Activation receipt exists; review before retrying.")
    state = {"original_default": old, "candidate_version": new, "policy_sha256": plan["policy_sha256"],
             "activated": False}
    save(path, state, initial=True)
    try:
        iam.set_default_policy_version(PolicyArn=arn, VersionId=new)
        wait_default(iam, arn, new)
        current, user = wait_verified_state(iam, backup, policy, plan, account, prep, expected=new)
        require(current == new, "Candidate was not activated.")
        print("Candidate default version verified:", new, flush=True)
        verify_simulation(sim_iam, user, cases)
        require(verify_state(iam, backup, policy, plan, account, prep)[0] == new,
                "Policy changed during final simulation.")
        state["activated"] = True
        save(path, state)
    except (Exception, KeyboardInterrupt):
        # If the transition or simulation fails, restore exactly the original
        # version, but never overwrite an unrelated or newly changed policy.
        try:
            current, _ = wait_verified_state(iam, backup, policy, plan, account, prep)
            # Restore the known original even if the failed switch's response
            # was lost and the original still appears active at readback.
            iam.set_default_policy_version(PolicyArn=arn, VersionId=old)
            wait_default(iam, arn, old)
            require(wait_verified_state(iam, backup, policy, plan, account, prep, expected=old)[0] == old,
                    "Original policy rollback not verified.")
            state["rolled_back"] = True
            save(path, state)
            print("Activation failed; original default restored and verified.", flush=True)
        except Exception:
            print("STOP: rollback not verified. Inspect the existing policy; do not merge code.",
                  file=sys.stderr, flush=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan-dir", required=True)
    parser.add_argument("--config-sha256", required=True)
    parser.add_argument("--policy-sha256", required=True)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--activate", action="store_true")
    modes.add_argument("--preflight-only", action="store_true")
    modes.add_argument("--verify-final", action="store_true")
    modes.add_argument("--rollback", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    folder = Path(args.plan_dir).expanduser()
    require(folder.is_dir() and not folder.is_symlink() and folder.resolve().parent == Path.home().resolve()
            and re.fullmatch(r"enterprise-ai-app-plan-[a-z0-9_]+", folder.name)
            and folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077,
            "Use the original private app plan folder.")
    require(all(re.fullmatch(r"[0-9a-f]{64}", x) for x in (args.config_sha256, args.policy_sha256)),
            "Invalid approved fingerprints.")
    ns = load_verified("test-app-aws.py", TEST_SHA)
    load_verified("prepare-live-cutover.py", PREP_SHA)
    rag, settings, policy, backup, prep = ns["load_candidate"](folder, args.config_sha256, args.policy_sha256)
    account = settings.manifest["account"]
    plan = json.loads(ns["private_read"](folder / RECEIPT))
    require(plan["prepared"] is True and plan["account"] == account
            and plan["policy_sha256"] == args.policy_sha256 and plan["config_sha256"] == args.config_sha256
            and plan["policy_arn"] == backup["policy_arn"] and plan["original_default"] == backup["default_version"]
            and re.fullmatch(r"v[0-9]+", plan["candidate_version"])
            and plan["candidate_version"] not in plan["original_version_ids"]
            and plan["original_default"] in plan["original_version_ids"],
            "Inactive candidate receipt differs.")
    import boto3
    from botocore.config import Config
    config = Config(connect_timeout=5, read_timeout=60, retries={"total_max_attempts": 1, "mode": "standard"})
    session = boto3.Session()
    client = lambda service: session.client(service, region_name=settings.region, config=config)
    iam = client("iam")
    # Only the read-only simulation client may retry throttling/transient
    # service errors. The client performing the default switch has no retries.
    sim_iam = session.client("iam", region_name=settings.region,
                            config=Config(connect_timeout=5, read_timeout=60,
                                          retries={"total_max_attempts": 4, "mode": "standard"}))
    ident = client("sts").get_caller_identity()
    require(ident["Account"] == account and ident["Arn"] == f"arn:aws:iam::{account}:user/{ns['LAB']}",
            "Use the approved IAM lab identity, not root or app identity.")
    current, user = verify_state(iam, backup, policy, plan, account, prep)
    old, new, arn = backup["default_version"], plan["candidate_version"], backup["policy_arn"]
    if args.rollback:
        if current == new:
            iam.set_default_policy_version(PolicyArn=arn, VersionId=old)
            wait_default(iam, arn, old)
        require(wait_verified_state(iam, backup, policy, plan, account, prep, expected=old)[0] == old,
                "Original default restoration failed.")
        print("Original IAM policy default verified:", old, flush=True)
        print("No policy versions deleted. Restore original code separately if already released.", flush=True)
        return
    m = settings.manifest
    cfg = {"account": account, "kb": settings.kb_id, "guardrail": settings.guardrail_id,
           "bucket": m["bucket"], "documents": m["documents"]}
    models = sorted(f"arn:aws:bedrock:{r}::foundation-model/{prep['MODEL']}" for r in prep["REGIONS"])
    rebuilt, kb, gr, objects = prep["build_policy"](cfg, settings.model_arn, models)
    require(rebuilt == policy, "Candidate rebuilt policy differs.")
    cases = prep["case_list"](kb, gr, settings.model_arn, models, objects)
    if args.verify_final:
        require(current == new, "Candidate policy is not active.")
        verify_simulation(sim_iam, user, cases)
        require(verify_state(iam, backup, policy, plan, account, prep)[0] == new,
                "Candidate policy changed during verification.")
        print("Final live IAM policy verified; no changes made.", flush=True)
        return
    # The prior failed activation must be recorded and safely rolled back.
    prior = json.loads(ns["private_read"](folder / PRIOR_ACTIVATION))
    require(prior["activated"] is False and prior["rolled_back"] is True
            and prior["original_default"] == old and prior["candidate_version"] == new
            and prior["policy_sha256"] == args.policy_sha256 and current == old,
            "Original rollback receipt or current default differs.")
    shape = sim_iam.meta.service_model.operation_model("SimulatePrincipalPolicy").input_shape.members
    require("PolicyExclusionList" in shape and "PolicyInputList" in shape,
            "Installed IAM SDK lacks the read-only exclusion feature.")
    print("Preflight starts with v2 still active; simulate v3 without changing IAM.", flush=True)
    verify_simulation(sim_iam, user, cases, hypothetical=(arn, policy))
    require(verify_state(iam, backup, policy, plan, account, prep)[0] == old,
            "Original default changed during hypothetical simulation.")
    print("Original default remained active throughout preflight.", flush=True)
    if args.preflight_only:
        print("Read-only candidate principal preflight: PASS. No IAM writes.", flush=True)
        return
    # Fresh cloud prerequisites before the one live write. The tested role
    # must still be gone and the approved source and Bedrock settings intact.
    test_receipt = json.loads(ns["private_read"](folder / ns["RECEIPT"]))
    require(test_receipt["account"] == account and test_receipt["policy_sha256"] == args.policy_sha256
            and test_receipt["tests_passed"] == 9 and test_receipt["cleaned"] is True
            and re.fullmatch(r"[0-9a-f]{12}", test_receipt["run_id"])
            and test_receipt["role_name"] == "enterprise-ai-app-test-" + test_receipt["run_id"]
            and ns["get_role"](iam, test_receipt["role_name"]) is None, "Real candidate test receipt differs.")
    bedrock = client("bedrock")
    guard = bedrock.get_guardrail(guardrailIdentifier=settings.guardrail_id, guardrailVersion=settings.guardrail_version)
    require(guard["status"] == "READY" and guard["version"] == "2"
            and guard["name"] == "enterprise-ai-security-guardrail", "Approved guardrail changed.")
    profile = bedrock.get_inference_profile(inferenceProfileIdentifier=prep["PROFILE"])
    require(profile["status"] == "ACTIVE" and profile["inferenceProfileArn"] == settings.model_arn
            and {x["modelArn"] for x in profile["models"]} == set(models), "Approved model routing changed.")
    require(not (bedrock.get_model_invocation_logging_configuration().get("loggingConfig") or {}).get("textDataDeliveryEnabled"),
            "Raw model text logging was re-enabled.")
    require(len(rag.read_approved_documents(client("s3"), settings)) == 3, "Signed source check failed.")
    print("Private plan, rollback version, actual candidate test and current cloud settings: verified.", flush=True)
    activate(iam, sim_iam, backup, policy, plan, account, prep, cases, folder / ACTIVATION, ns["save_receipt"])
    print("Stage 6.3b.3a IAM cutover: PASS.", flush=True)
    print("Active version:", new, "; original rollback version retained:", old, flush=True)
    print("No policy creation or deletion, source writes, model calls or new resource creation.", flush=True)
    print("Secure code deployment must follow; the old app may be temporarily unavailable.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print("STOP:", str(exc) if type(exc) is RuntimeError else
              "AWS/local verification failed (" + safe_error(exc) + "). Review receipts before retrying.", file=sys.stderr, flush=True)
        sys.exit(1)
