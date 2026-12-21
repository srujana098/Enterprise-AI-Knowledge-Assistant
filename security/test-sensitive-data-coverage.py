#!/usr/bin/env python3
"""Test all six configured sensitive data types on guardrail version 2."""
import hashlib
import json
from pathlib import Path
import runpy
import sys

HELPER = Path(__file__).resolve().with_name("setup-dlp-draft.py")
HELPER_SHA256 = "3d38f14e034b60de1ea66f0478f073af2c72988c3d442e2b520bddb7c41b9a42"

# These are published example values or synthetic test values only.
# Do not replace them with real passwords, contact details or credentials.
CASES = [
    ("EMAIL", "email address", "demo.user@example.com", "ANONYMIZED"),
    ("PHONE", "phone number", "202-555-0147", "ANONYMIZED"),
    ("AWS_ACCESS_KEY", "AWS access key ID", "AKIAIOSFODNN7EXAMPLE", "BLOCKED"),
    ("AWS_SECRET_KEY", "AWS secret access key", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "BLOCKED"),
    ("PASSWORD", "password", "*very20special#pass*", "BLOCKED"),
    ("CREDIT_DEBIT_CARD_NUMBER", "credit card number", "4111 1111 1111 1111", "BLOCKED"),
]


def verify_result(result, kind, sensitive, expected_action, blocked_message):
    policies = [assessment.get("sensitiveInformationPolicy") or {}
                for assessment in result.get("assessments", [])]
    entity_hit = any(entity.get("type") == kind
                     and entity.get("action") == expected_action
                     and entity.get("detected", True)
                     for p in policies for entity in p.get("piiEntities", []))
    key_pattern_hit = kind == "AWS_ACCESS_KEY" and any(
        regex.get("name") == "AWSAccessKeyIdPattern"
        and regex.get("action") == "BLOCKED"
        and regex.get("detected", True)
        for p in policies for regex in p.get("regexes", [])
    )
    evidence = ("PII and key pattern" if entity_hit and key_pattern_hit else
                "PII" if entity_hit else "key pattern" if key_pattern_hit else
                "target rule not observed")
    outputs = "\n".join(item.get("text", "") for item in result.get("outputs", []))
    expected_output = (f"{{{kind}}}" in outputs and "Contact:" in outputs
                       if expected_action == "ANONYMIZED"
                       else outputs.strip() == blocked_message)
    ok = (result.get("action") == "GUARDRAIL_INTERVENED"
          and (entity_hit or key_pattern_hit)
          and expected_output and sensitive not in outputs)
    return ok, evidence


def main():
    if not HELPER.is_file() or hashlib.sha256(HELPER.read_bytes()).hexdigest() != HELPER_SHA256:
        raise RuntimeError("Original setup-dlp-draft.py is missing or changed.")
    helper = runpy.run_path(str(HELPER))
    aws = helper["aws"]
    require = helper["require"]
    require(len(sys.argv) == 1, "No arguments are needed for this test.")
    ids = {g["id"] for g in aws("bedrock", "list-guardrails")["guardrails"]
           if g["name"] == helper["NAME"]}
    require(len(ids) == 1, "Expected exactly one project guardrail.")
    identifier = ids.pop()
    guardrail = helper["get_guardrail"](identifier, "2")
    v1 = helper["get_guardrail"](identifier, "1")
    require(guardrail["status"] == "READY", "Guardrail version 2 is not READY.")
    helper["check_stage1"](guardrail, v1)
    require(helper["expected_dlp"](guardrail.get("sensitiveInformationPolicy") or {}),
            "Guardrail version 2 differs from the tested configuration.")
    config = aws("bedrock", "get-model-invocation-logging-configuration").get("loggingConfig") or {}
    require(config.get("textDataDeliveryEnabled") is False,
            "Text data delivery is not confirmed off. Stop before testing.")
    print("Version 2 READY; sensitive-data configuration verified; text delivery OFF.", flush=True)
    passed = 0
    for kind, label, fake_value, expected_action in CASES:
        for source in ("INPUT", "OUTPUT"):
            owner = "My" if source == "INPUT" else "The"
            sample = f"Contact: {owner} {label} is {fake_value}."
            block_message = guardrail["blockedInputMessaging" if source == "INPUT" else "blockedOutputsMessaging"]
            result = aws("bedrock-runtime", "apply-guardrail",
                         "--guardrail-identifier", identifier, "--guardrail-version", "2",
                         "--source", source, "--content",
                         json.dumps([{"text": {"text": sample}}]))
            ok, evidence = verify_result(result, kind, fake_value, expected_action, block_message)
            passed += int(ok)
            # Print test labels and rule category only. Never print the
            # original values, model output or guardrail assessment matches.
            print(f"{kind} {source}: {'PASS' if ok else 'FAIL'} ({evidence})", flush=True)
    total = len(CASES) * 2
    print(f"Sensitive-data coverage tests: {passed}/{total} passed.", flush=True)
    print("No guardrail, logging configuration or live application settings changed.", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, KeyError, ValueError, OSError) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        sys.exit(1)
