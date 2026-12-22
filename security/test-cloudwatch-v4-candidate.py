#!/usr/bin/env python3
"""Run one bounded CloudWatch question using the exact version 4 candidate code.

Read-only AWS calls, with one possible model request. No raw text, secrets,
resource identifiers, model responses or guardrail match details are printed.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import sys
import types
import urllib.request

CORE_URL = "https://raw.githubusercontent.com/srujana098/Enterprise-AI-Knowledge-Assistant/40707994e531ebad5dcaa3b52c67d4cceb6963d5/secure_rag.py"
CORE_SHA256 = "ea8d99b14ce1836b4093f5b598adf8e32a552bef2b7f0f6a4c84d5eb24c1e662"
QUESTION = "How do I investigate a CloudWatch alarm?"
REASONS = {
    383: "no verified passage meets the relevance threshold",
    391: "standalone refusal marker",
    397: "no valid citations or an invalid source reference",
    399: "refusal phrase without independent cited advice",
    407: "refusal marker with no useful answer",
    421: "refusal marker remained after the output recheck",
    423: "citations changed after the output recheck",
    425: "advice no longer present after the output recheck",
}
EXPECTED_SETTINGS = {
    "AWS_REGION", "KNOWLEDGE_BASE_ID", "BEDROCK_GUARDRAIL_ID", "BEDROCK_GUARDRAIL_VERSION",
    "BEDROCK_MODEL_ARN", "APP_INTEGRITY_MANIFEST_B64", "APP_INTEGRITY_SIGNATURE_B64",
    "APP_INTEGRITY_PUBLIC_KEY_B64", "APP_INTEGRITY_MANIFEST_SHA256",
    "APP_INTEGRITY_PUBLIC_KEY_SHA256", "KB_MIN_RELEVANCE_SCORE",
}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read_config(folder, pin):
    require(folder.is_dir() and not folder.is_symlink()
            and folder.resolve().parent == Path.home().resolve()
            and re.fullmatch(r"enterprise-ai-app-plan-[a-z0-9_]+", folder.name)
            and folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077,
            "Use the existing private integration plan folder.")
    path = folder / "app-security-secrets.toml"
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and not path.stat().st_mode & 0o077 and 0 < path.stat().st_size <= 16000,
            "Private configuration file is missing or not protected.")
    raw = path.read_bytes()
    require(re.fullmatch(r"[0-9a-f]{64}", pin) and digest(raw) == pin,
            "Private configuration fingerprint differs.")
    result = {}
    for line in raw.decode("utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, separator, encoded = line.partition("=")
        key = key.strip()
        require(separator and key not in result, "Invalid configuration format.")
        value = json.loads(encoded.strip())
        require(isinstance(value, str), "Unexpected configuration value.")
        result[key] = value
    require(set(result) == EXPECTED_SETTINGS, "Unexpected private settings.")
    return result


def load_core():
    with urllib.request.urlopen(CORE_URL, timeout=30) as response:
        raw = response.read(60001)
    require(0 < len(raw) <= 60000 and digest(raw) == CORE_SHA256, "Version 4 candidate source fingerprint mismatch.")
    module = types.ModuleType("verified_cloudwatch_candidate")
    sys.modules[module.__name__] = module
    exec(compile(raw, "secure_rag.py", "exec"), module.__dict__)
    require(module.RESPONSE_SCHEMA_VERSION == 4, "Expected version 4 candidate.")
    return module


def diagnose(core, settings, runtime, retrieval, s3):
    metadata = {"stop_reason": "not applicable", "scores": [], "approved_passages": 0,
                "cloudwatch_passages": 0, "generation_completed": False,
                "checked_citations": 0, "valid_citations_in_refusal": 0,
                "refusal_phrase_present": False, "independent_cited_advice": False}

    def report(event):
        if event not in ("answered", "insufficient_support"):
            return
        # The exact source is fingerprint-pinned. The callback runs in the
        # actual process or its nested insufficient() function. Only inspect
        # numeric scores, counts and the known stopping line; never print text.
        frame = sys._getframe(2 if event == "insufficient_support" else 1)
        if frame.f_code is not core.process.__code__:
            metadata["stop_reason"] = "unexpected diagnostic callback shape"
            return
        local = frame.f_locals
        metadata["stop_reason"] = (REASONS.get(frame.f_lineno, "unrecognized refusal path")
                                   if event == "insufficient_support" else "answered")
        results = (local.get("retrieval") or {}).get("retrievalResults", [])
        if isinstance(results, list):
            for item in results:
                value = item.get("score") if isinstance(item, dict) else None
                metadata["scores"].append(round(value, 5) if type(value) in (int, float)
                                           and math.isfinite(value) else "missing")
        passages = local.get("passages") or []
        metadata["approved_passages"] = len(passages)
        metadata["cloudwatch_passages"] = sum(PurePosixPath(uri).name == "03-cloudwatch-alarms.txt"
                                             for uri, _ in passages)
        answer = local.get("answer")
        metadata["generation_completed"] = isinstance(answer, str)
        metadata["checked_citations"] = len(local.get("references") or ())
        if isinstance(answer, str):
            sources = local.get("sources") or []
            allowed = {entry[0] for entry in sources}
            metadata["refusal_phrase_present"] = bool(core.REFUSAL_PHRASE.search(answer))
            metadata["independent_cited_advice"] = core.has_independent_cited_advice(answer, sources)
            if event == "insufficient_support":
                metadata["valid_citations_in_refusal"] = len(core.checked_references(answer, allowed))

    result = core.process(QUESTION, settings, runtime, retrieval, s3, report)
    print("Result:", result.status)
    print("Stop reason:", metadata["stop_reason"])
    print("Retrieval scores:", json.dumps(metadata["scores"]))
    print("Configured relevance threshold:", settings.threshold)
    print("Approved passages above threshold:", metadata["approved_passages"])
    print("CloudWatch passages above threshold:", metadata["cloudwatch_passages"])
    print("Generation completed:", metadata["generation_completed"])
    print("Checked citation IDs:", metadata["checked_citations"])
    print("Valid citations in refused answer:", metadata["valid_citations_in_refusal"])
    print("Displayed checked excerpts:", len(result.sources))
    metadata["cloudwatch_source_present"] = any(s.name == "03-cloudwatch-alarms.txt" for s in result.sources)
    print("CloudWatch source present:", metadata["cloudwatch_source_present"])
    print("Refusal phrase present:", metadata["refusal_phrase_present"])
    print("Independent cited advice:", metadata["independent_cited_advice"])
    metadata["candidate_passed"] = (result.status == "answered" and bool(result.sources)
        and metadata["cloudwatch_source_present"] and not core.REFUSAL_MARKER.search(result.answer))
    print("Candidate CloudWatch test:", "PASS" if metadata["candidate_passed"] else "FAIL")
    return result.status, metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan-dir", required=True)
    parser.add_argument("--config-sha256", required=True)
    parser.add_argument("--run-one-test", action="store_true")
    args = parser.parse_args()
    require(args.run_one_test, "Use --run-one-test only when ready for one bounded AWS test.")
    core = load_core()
    values = read_config(Path(args.plan_dir).expanduser(), args.config_sha256)
    settings = core.verify_settings(values)
    print("Exact version 4 candidate code and private signed configuration: verified.", flush=True)

    import boto3
    from botocore.config import Config
    # Disable SDK retry attempts to keep the diagnostic bounded.
    config = Config(connect_timeout=5, read_timeout=90, retries={"total_max_attempts": 1, "mode": "standard"})
    session = boto3.Session(region_name=settings.region)
    client = lambda name: session.client(name, region_name=settings.region, config=config)
    identity = client("sts").get_caller_identity()
    require(identity.get("Account") == settings.manifest["account"]
            and identity.get("Arn", "").endswith(":user/srujana-bedrock-lab"),
            "Run in the approved IAM lab user session, not root or another account.")
    logging = client("bedrock").get_model_invocation_logging_configuration().get("loggingConfig") or {}
    require(not any(logging.get(name) for name in (
        "textDataDeliveryEnabled", "imageDataDeliveryEnabled", "embeddingDataDeliveryEnabled",
        "audioDataDeliveryEnabled", "videoDataDeliveryEnabled")),
        "Raw model logging is enabled; stop before the model request.")
    print("Lab identity and regional raw logging setting: verified.", flush=True)
    print("Running one fixed CloudWatch question; no AWS resources will be changed.", flush=True)
    _, metadata = diagnose(core, settings, client("bedrock-runtime"), client("bedrock-agent-runtime"), client("s3"))
    print("This test uses the lab identity, not the hosted app identity. The candidate is not deployed.")
    print("No changes to AWS settings, source objects, permissions or deployed code.")
    return 0 if metadata["candidate_passed"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        print("STOP: Diagnostic could not complete safely. No raw error or private data printed.",
              file=sys.stderr)
        sys.exit(1)
