#!/usr/bin/env python3
"""Candidate-only source provenance, regression and fail-closed dependency audit.

No AWS credentials, APIs, or document contents are used. Audits the actual
application environment, not the separate scanner installation.
"""
import argparse
import importlib.metadata as metadata
import json
from pathlib import Path
import re
import subprocess
import sys
import sysconfig
import urllib.request

from packaging.version import Version

PIN = "745939afe952f2a7478f269653fea5fdf534346e"
URL = "https://github.com/python-pillow/Pillow.git"
VERSION = "13.1.0.dev0"
CVE = "CVE-2026-137940"
GHSA = "GHSA-rr9w-vmjp-9cg9"
OSV_URL = "https://api.osv.dev/v1/query"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def name(value):
    return re.sub(r"[-_.]+", "-", value).lower()


def verify_provenance(dist):
    record = json.loads(dist.read_text("direct_url.json") or "{}")
    vcs = record.get("vcs_info", {})
    require(Version(dist.version) == Version(VERSION), "Unexpected Pillow version")
    require(record.get("url") == URL and vcs.get("vcs") == "git"
            and vcs.get("commit_id") == PIN and vcs.get("requested_revision") == PIN,
            "Pillow installed source does not match the exact approved upstream commit")


def regression():
    # Run in a child process so a native crash is recorded as a failed test.
    checks = """
from PIL import Image, ImageMath
left = Image.new("I", (1, 1), -(2**31))
right = Image.new("I", (1, 1), -1)
division = ImageMath.lambda_eval(lambda env: env["left"] / env["right"], left=left, right=right)
remainder = ImageMath.lambda_eval(lambda env: env["left"] % env["right"], left=left, right=right)
if division.getpixel((0, 0)) != -(2**31) or remainder.getpixel((0, 0)) != 0:
    raise SystemExit(1)
"""
    p = subprocess.run([sys.executable, "-c", checks], timeout=30, check=False)
    require(p.returncode == 0, "Upstream edge-case regression did not pass")
    print("Pillow integer division and remainder regressions: PASS", flush=True)


def verify_inventory(output):
    site = Path(sysconfig.get_path("purelib")).resolve()
    packages = {}
    for dist in metadata.distributions(path=[str(site)]):
        package = name(dist.metadata["Name"])
        require(package not in packages, "Duplicate installed distribution: " + package)
        packages[package] = str(Version(dist.version))
    verify_provenance(metadata.distribution("pillow"))
    expected = {}
    for line in Path("requirements.txt").read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("pillow @ "):
            require(line.lower() == f"pillow @ git+{URL.lower()}@{PIN}", "Pillow requirement pin changed")
            key, version = "pillow", VERSION
        else:
            require(line.count("==") == 1, "Unpinned application dependency")
            key, version = line.split("==")
        key = name(key.strip())
        require(key not in expected, "Duplicate locked dependency: " + key)
        expected[key] = str(Version(version.strip()))
    require(expected.get("pillow") == VERSION, "Snapshot missing from requirements")
    require(all(packages.get(key) == val for key, val in expected.items()),
            "Installed environment differs from the application lock")
    # pip is included in the audit too, even though it is a build/bootstrap tool.
    print(f"Pillow provenance: {PIN}; version {VERSION}", flush=True)
    print(f"Installed inventory: {len(packages)} distributions, {len(expected)} locked; all locked versions match", flush=True)
    regression()
    Path(output).write_text(json.dumps({"site": str(site), "packages": packages}, sort_keys=True) + "\n")


def check_report(report, expected):
    require(isinstance(report, dict) and isinstance(report.get("dependencies"), list), "Invalid audit output")
    observed = {}
    findings = []
    for item in report["dependencies"]:
        key = name(item["name"])
        require(key not in observed, "Duplicate audit entry: " + key)
        require("skip_reason" not in item, "Skipped audit entry: " + key)
        observed[key] = str(Version(item["version"]))
        require(isinstance(item.get("vulns"), list), "Missing finding inventory: " + key)
        for vuln in item["vulns"]:
            findings.append(f"{key}: {vuln['id']}")
    require(observed == expected, "Audit coverage or installed versions do not match the inventory")
    return findings


def query_osv(payload):
    request = urllib.request.Request(
        OSV_URL, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "enterprise-ai-dependency-review"},
        method="POST")
    with urllib.request.urlopen(request, timeout=30) as response:
        require(response.status == 200, "Unsuccessful OSV response")
        result = json.load(response)
    require(isinstance(result, dict) and not result.get("next_page_token"), "Incomplete OSV response")
    require(set(result) <= {"vulns", "next_page_token"}, "Unexpected OSV response")
    vulns = result.get("vulns", [])
    require(isinstance(vulns, list), "Unexpected OSV vulnerability inventory")
    return vulns


def check_positive_control():
    vulns = query_osv({"package": {"name": "pillow", "ecosystem": "PyPI"}, "version": "13.0.0"})
    ids = {v["id"] for v in vulns}
    ids.update(a for v in vulns for a in v.get("aliases", []))
    require(CVE in ids or GHSA in ids, "Known-vulnerable baseline was not detected by OSV")
    print("OSV positive control (vulnerable 13.0.0): advisory detected", flush=True)


def audit_command(label, args, expected):
    print(label, flush=True)
    result = subprocess.run(
        [sys.executable, "-m", "pip_audit", "--strict", "--format", "json", *args],
        text=True, capture_output=True, timeout=420, check=False,
    )
    if result.stderr.strip():
        print(result.stderr.strip()[-2500:], flush=True)
    findings = check_report(json.loads(result.stdout), expected)
    for finding in findings:
        print(finding, flush=True)
    print(f"Audit coverage: {len(expected)}/{len(expected)}; skipped=0; findings={len(findings)}", flush=True)
    require(result.returncode == 0 and not findings, "Dependency audit failed; do not activate")
    return True


def audit_inventory(path):
    data = json.loads(Path(path).read_text())
    packages = data["packages"]
    require(packages.get("pillow") == VERSION, "Unexpected candidate in audit inventory")
    # Query the database for the known vulnerable package as a positive control.
    check_positive_control()
    # Commit-level index coverage is supplementary, not by itself proof of safety.
    commit_vulns = query_osv({"commit": PIN})
    print(f"OSV exact-source commit findings: {len(commit_vulns)}", flush=True)
    for vuln in commit_vulns:
        print(vuln["id"], flush=True)
    # Still perform both scans when a commit finding exists. Never ignore that finding.
    errors = bool(commit_vulns)
    try:
        audit_command("OSV audit of every installed app distribution",
                      ["--vulnerability-service", "osv", "--path", data["site"]], packages)
    except (RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print("OSV audit FAILED:", str(exc), flush=True)
        errors = True
    # PyPI's version endpoint cannot look up an unpublished source build.
    # All released distributions remain covered independently by PyPI's audit,
    # while Pillow is explicitly covered by provenance, tests and OSV above.
    stable = {key: val for key, val in packages.items() if key != "pillow"}
    locked = Path(path).with_name("released-dependencies.txt")
    locked.write_text("".join(f"{key}=={version}\n" for key, version in sorted(stable.items())))
    try:
        audit_command("PyPI advisory audit of all released distributions (Pillow snapshot separately audited above)",
                      ["--vulnerability-service", "pypi", "--no-deps", "--disable-pip",
                       "--requirement", str(locked)], stable)
    except (RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print("PyPI audit FAILED:", str(exc), flush=True)
        errors = True
    require(not errors, "One or more candidate security gates failed")
    print("Candidate dependency audit: PASS; no ignored advisory or skipped package", flush=True)
    print("Unreleased-source coverage and native-library risks remain explicit limitations.", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["verify", "audit"])
    parser.add_argument("--inventory", required=True)
    args = parser.parse_args()
    if args.mode == "verify":
        verify_inventory(args.inventory)
    else:
        audit_inventory(args.inventory)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        print("STOP:", str(exc), file=sys.stderr, flush=True)
        raise SystemExit(1)
