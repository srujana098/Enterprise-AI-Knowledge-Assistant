"""Offline tests of the restricted-role test harness; no AWS requests."""
from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock

NS = runpy.run_path(str(Path(__file__).resolve().parents[1] / "security/test-v5-restricted-role.py"))


class RestrictedRoleTests(unittest.TestCase):
    def test_normal_requires_expected_source_and_calls(self):
        core = SimpleNamespace(HIDDEN_QUESTION="hidden")
        turn = SimpleNamespace(status="answered", sources=[SimpleNamespace(name="doc", excerpt="safe")],
                               question="safe", answer="safe")
        check = NS["case_ok"]
        self.assertTrue(check(core, turn, "answered", "doc", None, (3, 1, 1), []))
        self.assertFalse(check(core, turn, "answered", "other", None, (3, 1, 1), []))
        self.assertFalse(check(core, turn, "answered", "doc", None, (3, 1, 0), []))

    def test_blocked_must_hide_and_skip_service_calls(self):
        core = SimpleNamespace(HIDDEN_QUESTION="hidden")
        turn = SimpleNamespace(status="question_blocked", sources=[], question="hidden", answer="blocked")
        check = NS["case_ok"]
        self.assertTrue(check(core, turn, "question_blocked", None, None, (0, 0, 0), []))
        self.assertFalse(check(core, turn, "question_blocked", None, None, (1, 0, 0), []))
        turn.question = "raw"
        self.assertFalse(check(core, turn, "question_blocked", None, None, (0, 0, 0), []))

    def test_masked_email_not_in_any_visible_output(self):
        turn = SimpleNamespace(status="answered", sources=[SimpleNamespace(name="doc", excerpt="safe")],
                               question="{EMAIL}", answer="safe")
        check = NS["case_ok"]
        self.assertTrue(check(None, turn, "answered", "doc", "test@example.com", (3, 1, 1), ["input_masked"]))
        self.assertFalse(check(None, turn, "answered", "doc", "test@example.com", (3, 1, 1), []))
        turn.sources[0].excerpt = "TEST@example.com"
        self.assertFalse(check(None, turn, "answered", "doc", "test@example.com", (3, 1, 1), ["input_masked"]))

    def test_negative_calls_provide_no_guardrail_then_wrong_version(self):
        helper, runtime = MagicMock(), MagicMock()
        helper.denied.side_effect = lambda label, fn: fn()
        settings = SimpleNamespace(model_arn="profile", guardrail_id="guard")
        NS["guardrail_denials"](helper, runtime, settings)
        first, second = [call.kwargs for call in runtime.converse.call_args_list]
        self.assertNotIn("guardrailConfig", first)
        self.assertEqual(second["guardrailConfig"]["guardrailVersion"], "1")
        self.assertEqual(first["inferenceConfig"]["maxTokens"], 8)
        self.assertEqual(second["guardrailConfig"]["trace"], "disabled")

    def test_live_permission_drift_stops(self):
        iam = MagicMock()
        account = "123456789012"
        iam.get_user.return_value = {"User": {"Arn": f"arn:aws:iam::{account}:user/enterprise-ai-streamlit-deploy"}}
        iam.list_attached_user_policies.return_value = {"AttachedPolicies": [
            {"PolicyArn": f"arn:aws:iam::{account}:policy/EnterpriseAIStreamlitBedrockAccess"}]}
        iam.list_user_policies.return_value = {"PolicyNames": []}
        iam.list_groups_for_user.return_value = {"Groups": []}
        iam.get_policy.return_value = {"Policy": {"DefaultVersionId": "v3", "AttachmentCount": 1}}
        iam.get_policy_version.return_value = {"PolicyVersion": {"Document": {"Statement": []}}}
        NS["verify_live"](iam, account, {"Statement": []})
        iam.list_user_policies.return_value = {"PolicyNames": ["extra"]}
        with self.assertRaises(RuntimeError):
            NS["verify_live"](iam, account, {"Statement": []})


if __name__ == "__main__":
    unittest.main()
