#!/usr/bin/env python3
"""Stage 5.3b: test the deployed monitor without enabling its schedule or alerts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

REGION = "us-east-1"
PROJECT = "EnterpriseAIKnowledgeAssistant"
NAMESPACE = "EnterpriseAI/SecurityPosture"
METRIC = "PostureHealthy"
DEPLOY_SHA = "5bc552abdc66b43f0a9752387c1a7f8cf7d4a762117275152b1ce9306c826f1e"
CHECKS = {"S3_PUBLIC_ACCESS", "S3_ENCRYPTION", "S3_VERSIONING", "S3_SOURCE_INVENTORY",
          "DOCUMENT_1", "DOCUMENT_2", "DOCUMENT_3", "KNOWLEDGE_BASE",
          "KNOWLEDGE_SOURCE", "GUARDRAIL_VERSION", "RAW_LOGGING_OFF", "SIGNING_KEY_ALIAS"}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def aws(service, operation, *args):
    require((service, operation) in {
        ("lambda", "invoke"), ("cloudwatch", "get-metric-statistics"),
        ("logs", "filter-log-events")}, "Unexpected test operation.")
    result = subprocess.run(
        ["aws", service, operation, *args, "--region", REGION,
         "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True,
    )
    require(result.returncode == 0, f"{service} {operation} failed; stop and review.")
    return json.loads(result.stdout.strip() or "{}")


def expected(mode):
    return {"project": PROJECT, "status": "PASS" if mode == "manual" else "FAIL",
            "checks": 12, "failed_checks": [] if mode == "manual" else ["SIMULATED_FAILURE"],
            "mode": mode}


def invoke(function, mode):
    with tempfile.TemporaryDirectory(prefix="posture-test-") as tmp:
        path = Path(tmp) / "response.json"
        meta = aws("lambda", "invoke", "--function-name", function,
                   "--invocation-type", "RequestResponse", "--cli-binary-format", "raw-in-base64-out",
                   "--payload", json.dumps({"mode": mode}), "--cli-read-timeout", "90", str(path))
        require(meta.get("StatusCode") == 200 and not meta.get("FunctionError")
                and meta.get("ExecutedVersion") == "$LATEST", "Lambda invocation returned an error.")
        require(path.is_file() and 0 < path.stat().st_size <= 4096, "Unexpected invocation response.")
        result = json.loads(path.read_bytes())
    if result != expected(mode):
        # Print only known, non-sensitive failed check labels for diagnosis.
        failed = result.get("failed_checks", []) if isinstance(result, dict) else []
        if isinstance(failed, list):
            print("Reported failed checks:", ", ".join(x for x in failed if isinstance(x, str) and x in CHECKS)
                  or "Unexpected result", flush=True)
        raise RuntimeError("Lambda did not return the expected test result.")
    print(("Normal invocation: 12/12 checks healthy; PASS."
           if mode == "manual" else "Simulated unsafe result: FAIL as expected; no failure metric requested."),
          flush=True)
    return result


def iso(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def metric_readback(start_ms, end_ms):
    # Query the minute buckets covering both manual invocations.
    start = (start_ms // 60000) * 60
    end = ((end_ms // 60000) + 1) * 60
    data = aws("cloudwatch", "get-metric-statistics", "--namespace", NAMESPACE,
               "--metric-name", METRIC, "--dimensions", f"Name=Project,Value={PROJECT}",
               "--start-time", iso(start), "--end-time", iso(end), "--period", "60",
               "--statistics", "Minimum", "Maximum", "SampleCount", "--unit", "Count")
    points = data.get("Datapoints", [])
    if not points:
        return False
    require(all(p["Minimum"] == 1 and p["Maximum"] == 1 for p in points),
            "Unexpected unhealthy metric appeared during the test.")
    require(sum(p["SampleCount"] for p in points) == 1,
            "Unexpected metric sample count; review before enabling.")
    return True


def logs_readback(name, start_ms, end_ms):
    data = aws("logs", "filter-log-events", "--log-group-name", name,
               "--start-time", str(max(0, start_ms - 2000)),
               "--end-time", str(end_ms + 15000),
               "--filter-pattern", '{ $.project = "EnterpriseAIKnowledgeAssistant" }',
               "--max-items", "100")
    require(not data.get("NextToken") and not data.get("nextToken"), "Log readback incomplete.")
    found = []
    for event in data.get("events", []):
        try:
            result = json.loads(event["message"])
        except (TypeError, ValueError):
            raise RuntimeError("Unexpected structured log message.")
        require(result in (expected("manual"), expected("test-failure")),
                "Unexpected checker event in the test window.")
        found.append(result)
    require(len(found) <= 2, "Unexpected number of checker log events.")
    return expected("manual") in found and expected("test-failure") in found


def readback(name, receipt):
    metric_ok = logs_ok = False
    for attempt in range(17):
        # Recheck both each time until they are visible; no new invocation.
        metric_ok = metric_readback(receipt["started_ms"], receipt["finished_ms"])
        logs_ok = logs_readback(name, receipt["started_ms"], receipt["finished_ms"])
        if metric_ok and logs_ok:
            print("CloudWatch metric readback: one healthy sample (1); PASS.", flush=True)
            print("CloudWatch log readback: both exact safe status events; PASS.", flush=True)
            return True
        if attempt < 16:
            print(f"Waiting for CloudWatch data: metric={'ready' if metric_ok else 'pending'}, "
                  f"logs={'ready' if logs_ok else 'pending'}.", flush=True)
            time.sleep(15)
    print("CloudWatch delivery is still pending. Use --readback-only; do not repeat the invocations.", flush=True)
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run-tests", action="store_true")
    mode.add_argument("--readback-only", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    # Use the exact previously verified deployment script for preflight checks.
    path = Path.home() / "deploy-posture-monitor.py"
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and 0 < path.stat().st_size <= 30000, "Missing verified deployment script.")
    source = path.read_bytes()
    require(hashlib.sha256(source).hexdigest() == DEPLOY_SHA, "Deployment script digest mismatch.")
    ns = {"__name__": "verified_deployment"}
    exec(compile(source, "verified-deployment.py", "exec"), ns)
    identity = ns["aws"]("sts", "get-caller-identity")
    account = identity["Account"]
    require(re.fullmatch(r"[0-9]{12}", account)
            and identity["Arn"] == f"arn:aws:iam::{account}:user/srujana-bedrock-lab",
            "Use the project lab IAM user.")
    plan = Path(args.plan).expanduser()
    pin = args.plan_sha256.lower()
    _, t, _, topic = ns["load_plan"](plan, pin, account)
    ns["check_topic"](topic, account)
    ns["verify"](t, topic, account)
    print("Pre-test state: schedule and notifications remain OFF.", flush=True)
    receipt_path = plan.parent / "monitor-test-receipt.json"
    props = t["Resources"]
    function = props["MonitorFunction"]["Properties"]["FunctionName"]
    log_name = props["MonitorLogGroup"]["Properties"]["LogGroupName"]
    if args.run_tests:
        require(not os.path.lexists(receipt_path), "Test receipt already exists; use --readback-only.")
        start_ms = int(time.time() * 1000)
        invoke(function, "manual")
        invoke(function, "test-failure")
        end_ms = int(time.time() * 1000)
        receipt = {"plan_sha256": pin, "started_ms": start_ms, "finished_ms": end_ms,
                   "normal": expected("manual"), "simulation": expected("test-failure")}
        with receipt_path.open("xb") as out:
            out.write(json.dumps(receipt, sort_keys=True).encode())
        print("Both invocation results saved privately for readback.", flush=True)
    else:
        require(receipt_path.is_file() and not receipt_path.is_symlink()
                and receipt_path.stat().st_uid == os.getuid()
                and not receipt_path.stat().st_mode & 0o077
                and 0 < receipt_path.stat().st_size <= 4096, "Missing private test receipt.")
        receipt = json.loads(receipt_path.read_bytes())
        require(receipt.get("plan_sha256") == pin and receipt.get("normal") == expected("manual")
                and receipt.get("simulation") == expected("test-failure")
                and 0 < receipt["started_ms"] <= receipt["finished_ms"] <= int(time.time()*1000)
                and int(time.time()*1000) - receipt["started_ms"] < 86400000,
                "Test receipt differs from the approved test or is too old.")
    if not readback(log_name, receipt):
        return 2
    # Prove testing did not enable either automation component.
    ns["verify"](t, topic, account)
    print("Stage 5.3b: actual Lambda and CloudWatch tests passed.", flush=True)
    print("No S3 files, policies, security settings or app were changed; no SNS messages sent.", flush=True)
    print("Schedule and alarm actions remain disabled. Next: activate and verify automation.", flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, KeyError, ValueError, OSError, TypeError) as exc:
        print("STOP:", str(exc) if isinstance(exc, RuntimeError)
              else "Unexpected response; test incomplete.", file=sys.stderr)
        print("Do not rerun tests blindly; review the safe output first.", file=sys.stderr)
        sys.exit(1)
