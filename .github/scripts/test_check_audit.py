"""Exercise the dependency check without downloading packages or using AWS."""
import unittest

from check_audit import check_report


class AuditTests(unittest.TestCase):
    def test_complete_clean_report(self):
        check_report({"example-pkg": "1.0"}, {"dependencies": [
            {"name": "Example_Pkg", "version": "1.0", "vulns": []}
        ]}, 0)

    def test_reject_incomplete_or_unsafe_reports(self):
        expected = {"example": "1.0"}
        clean = {"name": "example", "version": "1.0", "vulns": []}
        cases = {
            "empty inventory": ({}, [], 0),
            "missing package": (expected, [], 0),
            "unexpected package": (expected, [clean, dict(clean, name="extra")], 0),
            "wrong version": (expected, [dict(clean, version="2.0")], 0),
            "duplicate": (expected, [clean, dict(clean, name="Example")], 0),
            "skipped": (expected, [dict(clean, skip_reason="unavailable")], 0),
            "missing vulnerability list": (expected, [{"name": "example", "version": "1.0"}], 0),
            "invalid vulnerability list": (expected, [dict(clean, vulns={})], 0),
            "invalid vulnerability entry": (expected, [dict(clean, vulns=[{}])], 0),
            "finding even with exit zero": (expected, [dict(clean, vulns=[{"id": "TEST"}])], 0),
            "scanner error": (expected, [clean], 2),
            "invalid report": (expected, None, 0),
        }
        for label, (inventory, rows, status) in cases.items():
            with self.subTest(case=label), self.assertRaises(ValueError):
                check_report(inventory, {"dependencies": rows}, status)
            print(f"Rejected as expected: {label}")


if __name__ == "__main__":
    unittest.main()
