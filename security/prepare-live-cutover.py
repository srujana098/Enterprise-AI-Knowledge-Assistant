#!/usr/bin/env python3
"""Stage 6.3b.2: prepare one inactive IAM policy version; never activate or delete."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

TEST_SHA = "f31aae38a623337317a725fa93ec7f44325ac60160e67ca29c797ad40f08fc26"
RECEIPT = "app-cutover-receipt.json"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def policy_versions(iam, arn):
    result = iam.list_policy_versions(PolicyArn=arn)
    require(not result.get("IsTruncated"), "Policy version inventory incomplete.")
    items = result["Versions"]
    require(len(items) <= 5 and len({v["VersionId"] for v in items}) == len(items)
            and sum(v["IsDefaultVersion"] is True for v in items) == 1
            and all(re.fullmatch(r"v[0-9]+", v["VersionId"]) for v in items),
            "Unexpected policy version inventory.")
    return items


def read_version(iam, arn, version):
    record = iam.get_policy_version(PolicyArn=arn, VersionId=version)["PolicyVersion"]
    require(record["VersionId"] == version, "Unexpected IAM version readback.")
    return record


def verify_current(iam, backup, policy, prepare):
    arn, old = backup["policy_arn"], backup["default_version"]
    data = iam.get_policy(PolicyArn=arn)["Policy"]
    require(data["DefaultVersionId"] == old and data["AttachmentCount"] == 1,
            "Original policy is not the single attached default.")
    versions = policy_versions(iam, arn)
    require(next(v["VersionId"] for v in versions if v["IsDefaultVersion"]) == old,
            "Default version inventory differs.")
    original = read_version(iam, arn, old)
    require(original["IsDefaultVersion"] and original["Document"] == backup["policy_document"],
            "Original rollback policy differs from its private backup.")
    require(policy != original["Document"], "Candidate and original policies are identical.")
    if prepare:
        require(len(versions) < 5, "No unused IAM policy version slot.")
        for version in versions:
            if version["VersionId"] != old:
                require(read_version(iam, arn, version["VersionId"])["Document"] != policy,
                        "An exact inactive candidate already exists; review before creating another.")
    return versions


def prepare_inactive(iam, backup, policy, versions, receipt, path, save_receipt):
    arn, old = backup["policy_arn"], backup["default_version"]
    require(not path.exists() and not path.is_symlink(),
            "Existing cutover receipt found. Do not blindly repeat preparation.")
    # Save a receipt before writing; if an API response is lost, never retry
    # automatically or change the default. No deletion is performed.
    save_receipt(path, receipt, initial=True)
    result = iam.create_policy_version(PolicyArn=arn,
                                       PolicyDocument=json.dumps(policy, separators=(",", ":")),
                                       SetAsDefault=False)["PolicyVersion"]
    new = result["VersionId"]
    require(re.fullmatch(r"v[0-9]+", new) and new != old
            and new not in {v["VersionId"] for v in versions},
            "Unexpected new policy version ID.")
    receipt["candidate_version"] = new
    save_receipt(path, receipt)
    require(result["IsDefaultVersion"] is False, "Candidate unexpectedly active; stop and review.")
    candidate = None
    for _ in range(8):
        try:
            candidate = read_version(iam, arn, new)
            break
        except Exception as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code")
            if code != "NoSuchEntity":
                raise
            time.sleep(3)
    require(candidate is not None and candidate["Document"] == policy
            and candidate["IsDefaultVersion"] is False,
            "Inactive candidate readback did not match.")
    after = verify_current(iam, backup, policy, prepare=False)
    require({v["VersionId"] for v in after}
            == {v["VersionId"] for v in versions} | {new},
            "Policy version inventory changed unexpectedly.")
    receipt["prepared"] = True
    save_receipt(path, receipt)
    return new


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan-dir", required=True)
    parser.add_argument("--config-sha256", required=True)
    parser.add_argument("--policy-sha256", required=True)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--preview", action="store_true")
    modes.add_argument("--prepare-inactive", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    folder = Path(args.plan_dir).expanduser()
    require(folder.is_dir() and not folder.is_symlink() and folder.resolve().parent == Path.home().resolve()
            and re.fullmatch(r"enterprise-ai-app-plan-[a-z0-9_]+", folder.name)
            and folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077,
            "Use the original private app plan folder.")
    require(all(re.fullmatch(r"[0-9a-f]{64}", x) for x in (args.config_sha256, args.policy_sha256)),
            "Invalid approved fingerprints.")
    test_path = Path.home() / "test-app-aws.py"
    require(test_path.is_file() and not test_path.is_symlink()
            and test_path.stat().st_uid == os.getuid() and test_path.stat().st_size <= 60000,
            "Previously verified test script is missing.")
    code = test_path.read_bytes()
    require(hashlib.sha256(code).hexdigest() == TEST_SHA, "Test script fingerprint mismatch.")
    ns = {"__name__": "verified_app_test"}
    exec(compile(code, "verified-app-test.py", "exec"), ns)
    rag, settings, policy, backup, prep = ns["load_candidate"](folder, args.config_sha256, args.policy_sha256)
    import boto3
    from botocore.config import Config
    config = Config(connect_timeout=5, read_timeout=60, retries={"total_max_attempts": 1, "mode": "standard"})
    session = boto3.Session()
    client = lambda name: session.client(name, region_name=settings.region, config=config)
    iam = client("iam")
    account = settings.manifest["account"]
    ident = client("sts").get_caller_identity()
    require(ident["Account"] == account and ident["Arn"] == f"arn:aws:iam::{account}:user/{ns['LAB']}",
            "Use the approved IAM lab identity, not root.")
    receipt = json.loads(ns["private_read"](folder / ns["RECEIPT"]))
    require(receipt["account"] == account and receipt["policy_sha256"] == args.policy_sha256
            and receipt["cleaned"] is True and receipt["tests_passed"] == 9
            and re.fullmatch(r"[0-9a-f]{12}", receipt["run_id"])
            and receipt["role_name"] == "enterprise-ai-app-test-" + receipt["run_id"]
            and ns["get_role"](iam, receipt["role_name"]) is None,
            "Successful real test and temporary role deletion receipt not verified.")
    print("Real test receipt: 9/9 passed; temporary role absent.", flush=True)
    require(prep["live_policy_backup"]() == backup, "Live identity or original policy changed.")
    versions = verify_current(iam, backup, policy, prepare=True)
    print("Original policy version retained for rollback:", backup["default_version"], flush=True)
    profile = client("bedrock").get_inference_profile(inferenceProfileIdentifier=prep["PROFILE"])
    require(profile["status"] == "ACTIVE" and profile["inferenceProfileArn"] == settings.model_arn
            and {x["modelArn"] for x in profile["models"]} ==
            {f"arn:aws:bedrock:{r}::foundation-model/{prep['MODEL']}" for r in prep["REGIONS"]},
            "Model routing changed.")
    bedrock = client("bedrock")
    guard = bedrock.get_guardrail(guardrailIdentifier=settings.guardrail_id,
                                  guardrailVersion=settings.guardrail_version)
    require(guard["status"] == "READY" and guard["version"] == "2"
            and guard["name"] == "enterprise-ai-security-guardrail", "Guardrail changed.")
    require(not (bedrock.get_model_invocation_logging_configuration().get("loggingConfig") or {}).get("textDataDeliveryEnabled"),
            "Raw model text logging is enabled.")
    require(len(rag.read_approved_documents(client("s3"), settings)) == 3,
            "Signed source check failed.")
    print("Signed source, guardrail, raw logging and model routing: verified.", flush=True)
    print("Candidate policy and original rollback policy: verified.", flush=True)
    if args.preview:
        print("Read-only cutover preview: PASS. No IAM changes made.", flush=True)
        return
    plan = {"account": account, "policy_arn": backup["policy_arn"],
            "original_default": backup["default_version"], "policy_sha256": args.policy_sha256,
            "config_sha256": args.config_sha256,
            "original_version_ids": sorted(v["VersionId"] for v in versions), "prepared": False}
    version = prepare_inactive(iam, backup, policy, versions, plan, folder / RECEIPT, ns["save_receipt"])
    require(prep["live_policy_backup"]() == backup, "Original live policy changed; stop before deployment.")
    print("Candidate IAM version:", version, "(INACTIVE; exact tested policy)", flush=True)
    print("Original live IAM policy remains the default:", backup["default_version"], flush=True)
    print("Stage 6.3b.2 policy preparation: PASS.", flush=True)
    print("No policy activation, policy deletion, model calls or live application changes.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print("STOP:", str(exc) if type(exc) is RuntimeError else
              "AWS or local verification failed. Review the private receipt before retrying.",
              file=sys.stderr, flush=True)
        sys.exit(1)
