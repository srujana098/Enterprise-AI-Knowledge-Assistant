#!/usr/bin/env python3
"""Stage 6.2: verify the private deployment configuration with the candidate code."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import sys
import json
import types
import unittest
import urllib.request

CORE_URL = "https://raw.githubusercontent.com/srujana098/Enterprise-AI-Knowledge-Assistant/700d94a9c9105bb758171efb902c4c5431072d77/secure_rag.py"
CORE_SHA = "bcf9af27615dac0831b86ea09f42f9bbdd74d061e7bbcb38d13695224591f0c6"
TEST_URL = "https://raw.githubusercontent.com/srujana098/Enterprise-AI-Knowledge-Assistant/e0ccc93092a730e99566d2f5b471d72dd1132f89/tests/test_secure_rag.py"
TEST_SHA = "1a61b4523bfaadf24d8d1d895b22dcf0636ace197e970b4a982851d5434863c2"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_private(path, limit, pin):
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and not path.stat().st_mode & 0o077 and 0 < path.stat().st_size <= limit,
            "Unexpected private artifact.")
    raw = path.read_bytes()
    require(re.fullmatch(r"[0-9a-f]{64}", pin) and digest(raw) == pin, "Private artifact digest mismatch.")
    return raw


def checked_module(name, url, pin):
    with urllib.request.urlopen(url, timeout=30) as response:
        raw = response.read(50001)
    require(0 < len(raw) <= 50000 and digest(raw) == pin, "Candidate source digest mismatch.")
    module = types.ModuleType(name)
    sys.modules[name] = module
    exec(compile(raw, name + ".py", "exec"), module.__dict__)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan-dir", required=True)
    parser.add_argument("--config-sha256", required=True)
    parser.add_argument("--policy-sha256", required=True)
    args = parser.parse_args()
    folder = Path(args.plan_dir).expanduser()
    require(folder.is_dir() and not folder.is_symlink()
            and folder.resolve().parent == Path.home().resolve()
            and re.fullmatch(r"enterprise-ai-app-plan-[a-z0-9_]+", folder.name)
            and folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077,
            "Use the existing private app integration folder.")
    config = read_private(folder / "app-security-secrets.toml", 16000, args.config_sha256.lower())
    read_private(folder / "app-policy-candidate.json", 16000, args.policy_sha256.lower())
    settings = {}
    for line in config.decode("utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, separator, encoded = line.partition("=")
        key = key.strip()
        require(separator and re.fullmatch(r"[A-Z0-9_]+", key) and key not in settings,
                "Unexpected generated configuration format.")
        value = json.loads(encoded.strip())
        require(isinstance(value, str), "Unexpected generated configuration value.")
        settings[key] = value
    require(not {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"} & set(settings),
            "Unexpected credentials in generated config.")
    print("Private configuration and candidate IAM policy fingerprints: MATCH.", flush=True)
    require(importlib.util.find_spec("cryptography") is not None,
            "Python cryptography is not installed. Do not modify system Python; review isolated setup.")
    import cryptography
    print("Cryptography library:", cryptography.__version__, flush=True)
    core = checked_module("secure_rag", CORE_URL, CORE_SHA)
    try:
        core.verify_settings(settings)
    except core.SecurityStop as exc:
        raise RuntimeError("Actual signed configuration did not pass: " + exc.event) from None
    print("Actual approved signature, separate fingerprint pins and app settings: verified.", flush=True)
    tests = checked_module("candidate_security_tests", TEST_URL, TEST_SHA)
    result = unittest.TextTestRunner(verbosity=1, stream=sys.stdout).run(
        unittest.defaultTestLoader.loadTestsFromModule(tests))
    require(result.wasSuccessful() and result.testsRun == 36,
            "Candidate security tests failed or test inventory changed.")
    print("Candidate AWS SDK availability:", "available" if importlib.util.find_spec("boto3") else "not installed", flush=True)
    print("Stage 6.2 candidate configuration and 36 local tests: PASS.", flush=True)
    print("No live IAM policies, S3 objects, model calls or live app settings changed.", flush=True)
    print("Next: test real AWS requests under the exact restricted candidate policy.", flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, KeyError, ValueError, OSError, TypeError) as exc:
        print("STOP:", str(exc) if isinstance(exc, RuntimeError)
              else "Unexpected response; candidate verification incomplete.", file=sys.stderr)
        sys.exit(1)
