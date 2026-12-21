#!/usr/bin/env python3
"""Create one tested data-protection guardrail version, then test it."""
import hashlib
from pathlib import Path
import runpy
import subprocess
import sys
import time

HELPER_SHA256 = "3d38f14e034b60de1ea66f0478f073af2c72988c3d442e2b520bddb7c41b9a42"
HELPER = Path(__file__).resolve().with_name("setup-dlp-draft.py")


def main():
    if not HELPER.is_file() or hashlib.sha256(HELPER.read_bytes()).hexdigest() != HELPER_SHA256:
        raise RuntimeError("Download the original setup-dlp-draft.py from the Stage 3.1 commit.")
    helper = runpy.run_path(str(HELPER))
    aws = helper["aws"]
    require = helper["require"]
    get = helper["get_guardrail"]
    check_stage1 = helper["check_stage1"]
    expected_dlp = helper["expected_dlp"]

    ids = {g["id"] for g in aws("bedrock", "list-guardrails")["guardrails"]
           if g["name"] == helper["NAME"]}
    require(len(ids) == 1, "Expected exactly one project guardrail.")
    identifier = ids.pop()
    v1 = get(identifier, "1")
    require(v1["status"] == "READY" and not v1.get("sensitiveInformationPolicy"),
            "Version 1 does not match the baseline.")
    versions = {g["version"] for g in aws(
        "bedrock", "list-guardrails", "--guardrail-identifier", v1["guardrailArn"]
    )["guardrails"] if g["version"] != "DRAFT"}
    require("1" in versions and versions <= {"1", "2"},
            "Unexpected numbered versions. Review before publishing.")

    if "2" in versions:
        print("Version 2 already exists. No new version created.", flush=True)
    else:
        draft = get(identifier, "DRAFT")
        require(draft["status"] == "READY", "Draft is not READY.")
        check_stage1(draft, v1)
        require(expected_dlp(draft.get("sensitiveInformationPolicy") or {}),
                "Draft has unexpected data protection settings.")
        result = aws("bedrock", "create-guardrail-version",
                     "--guardrail-identifier", identifier,
                     "--description", "Prompt attack and sensitive data protection",
                     "--client-request-token", "enterprise-ai-guardrail-stage3-version2")
        require(result["version"] == "2",
                "Unexpected version number. Review in AWS before continuing.")
        print("Version 2 created. Waiting for READY.", flush=True)

    for _ in range(36):
        v2 = get(identifier, "2")
        if v2["status"] == "READY":
            break
        require(v2["status"] != "FAILED", "Version 2 failed.")
        time.sleep(5)
    else:
        raise RuntimeError("Version 2 not READY yet. Rerun later.")
    check_stage1(v2, v1)
    require(expected_dlp(v2.get("sensitiveInformationPolicy") or {}),
            "Version 2 does not match tested settings.")
    print("Version 2 is READY. Running eight tests against the numbered version.", flush=True)
    result = subprocess.run([sys.executable, str(HELPER), "2"])
    if result.returncode:
        raise RuntimeError("Version 2 tests did not all pass. Do not deploy.")
    print("Version 2 component tests passed. Live application unchanged.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, KeyError, ValueError, OSError) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        sys.exit(1)
