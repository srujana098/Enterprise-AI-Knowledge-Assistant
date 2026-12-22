"""Offline tests for the read-only access review parser; no AWS requests."""
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import MagicMock, call, patch

SCRIPT = Path(__file__).resolve().parents[1] / "security" / "review-v5-private-access.py"


class PrivateReviewTests(unittest.TestCase):
    def setUp(self):
        with patch.dict(sys.modules, {"boto3": MagicMock(), "botocore": MagicMock(),
                        "botocore.config": MagicMock(), "botocore.exceptions": MagicMock()}):
            self.ns = runpy.run_path(str(SCRIPT))

    def test_owner_acl(self):
        acl = {"Owner": {"ID": "owner"}, "Grants": [
            {"Grantee": {"Type": "CanonicalUser", "ID": "owner"}, "Permission": "FULL_CONTROL"}]}
        self.assertTrue(self.ns["owner_only"](acl))
        acl["Grants"][0]["Grantee"]["ID"] = "other"
        self.assertFalse(self.ns["owner_only"](acl))

    def test_iam_pagination(self):
        api = MagicMock(side_effect=[{"Names": ["a"], "IsTruncated": True, "Marker": "p2"},
                                     {"Names": ["b"], "IsTruncated": False}])
        self.assertEqual(self.ns["collect"](api, "Names", "IsTruncated", "Marker", RoleName="test"), ["a", "b"])
        self.assertEqual(api.call_args_list, [call(RoleName="test"), call(RoleName="test", Marker="p2")])

    def test_kms_pagination(self):
        api = MagicMock(side_effect=[{"Grants": [], "Truncated": True, "NextMarker": "p2"},
                                     {"Grants": ["grant"], "Truncated": False}])
        self.assertEqual(self.ns["collect"](api, "Grants", "Truncated", "NextMarker", KeyId="key"), ["grant"])
        self.assertEqual(api.call_args_list, [call(KeyId="key"), call(KeyId="key", Marker="p2")])

    def test_bad_token_stops(self):
        api = MagicMock(return_value={"Grants": [], "Truncated": True, "NextMarker": "same"})
        with self.assertRaises(RuntimeError):
            self.ns["collect"](api, "Grants", "Truncated", "NextMarker", KeyId="key")

    def test_resource_policy_unexpected_principal(self):
        review = self.ns["policy_external_review"]
        good = {"Statement": {"Effect": "Allow", "Principal": {"AWS": "role"}}}
        self.assertEqual(review(good, {"role"}), (1, 0))
        good["Statement"]["Principal"] = "*"
        self.assertEqual(review(good, {"role"}), (1, 1))
        good["Statement"]["Principal"] = {"AWS": ["role", "another"]}
        self.assertEqual(review(good, {"role"}), (1, 1))

    def test_trust_requires_exact_kb(self):
        trust = {"Statement": {"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole", "Condition": {
                "StringEquals": {"aws:SourceAccount": "account"},
                "ArnLike": {"AWS:SourceArn": "kb"}}}}
        self.assertTrue(self.ns["trust_review"](trust, "account", "kb"))
        trust["Statement"]["Condition"]["ArnLike"]["AWS:SourceArn"] = "*"
        self.assertFalse(self.ns["trust_review"](trust, "account", "kb"))

    def test_policy_scope_flags_broad_actions_and_resources(self):
        row = {"Effect":"Allow", "Action": "s3:GetObject", "Resource": "bucket/*"}
        self.assertEqual(self.ns["summarize_role_policy"]({"Statement": row}, {"bucket/*"}), 0)
        row["Action"] = "s3:*"
        self.assertEqual(self.ns["summarize_role_policy"]({"Statement": row}, {"bucket/*"}), 1)
        row["Action"] = "s3:GetObject"
        row["Resource"] = "*"
        self.assertEqual(self.ns["summarize_role_policy"]({"Statement": row}, {"bucket/*"}), 1)

    def test_key_policy_matches_original_constructor(self):
        original = runpy.run_path(str(SCRIPT.parent / "sign-integrity-manifest.py"))
        account = "123456789012"
        self.assertEqual(self.ns["normalized"](self.ns["key_policy"](account)),
                         self.ns["normalized"](original["key_policy"](account)))


if __name__ == "__main__":
    unittest.main()
