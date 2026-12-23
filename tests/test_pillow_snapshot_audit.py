"""Offline regression checks for the snapshot audit's coverage and provenance gate."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HELPER = runpy.run_path(str(Path(__file__).resolve().parents[1] / "security" / "verify-pillow-snapshot.py"))
CHECK = HELPER["check_report"]
VERIFY = HELPER["verify_provenance"]
PIN = HELPER["PIN"]
VERSION = HELPER["VERSION"]


class AuditCoverageTests(unittest.TestCase):
    def test_complete_report(self):
        self.assertEqual(CHECK({"dependencies": [
            {"name": "Pillow", "version": VERSION, "vulns": []},
            {"name": "some_pkg", "version": "1.0", "vulns": []},
        ]}, {"pillow": VERSION, "some-pkg": "1.0"}), [])

    def test_missing_distribution(self):
        with self.assertRaises(RuntimeError):
            CHECK({"dependencies": []}, {"pillow": VERSION})

    def test_skipped_distribution(self):
        with self.assertRaises(RuntimeError):
            CHECK({"dependencies": [{"name": "pillow", "skip_reason": "unpublished"}]}, {"pillow": VERSION})

    def test_version_mismatch(self):
        with self.assertRaises(RuntimeError):
            CHECK({"dependencies": [{"name": "pillow", "version": "13.0.0", "vulns": []}]}, {"pillow": VERSION})

    def test_advisory_is_not_hidden(self):
        self.assertEqual(CHECK({"dependencies": [
            {"name": "pillow", "version": VERSION, "vulns": [{"id": "CVE-test"}]},
        ]}, {"pillow": VERSION}), ["pillow: CVE-test"])

    def test_exact_provenance(self):
        dist = Mock(version=VERSION)
        dist.read_text.return_value = json.dumps({"url": HELPER["URL"], "vcs_info": {
            "vcs": "git", "commit_id": PIN, "requested_revision": PIN,
        }})
        VERIFY(dist)
        dist.read_text.return_value = json.dumps({"url": HELPER["URL"], "vcs_info": {
            "vcs": "git", "commit_id": "0"*40, "requested_revision": PIN,
        }})
        with self.assertRaises(RuntimeError):
            VERIFY(dist)


if __name__ == "__main__":
    unittest.main()
