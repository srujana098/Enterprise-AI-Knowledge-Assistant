"""Test Streamlit display and session state with fake services, without AWS."""
import os
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import secure_rag as rag

APP = Path(__file__).resolve().parents[1] / "app.py"


class Stopped(Exception):
    pass


class AppDisplayTests(unittest.TestCase):
    def setUp(self):
        import request_limiter
        request_limiter._requests.clear()
        self.addCleanup(request_limiter._requests.clear)
        self.settings = SimpleNamespace(region="us-east-1", guardrail_id="example1234",
                                        guardrail_version="2", model_arn="test-model",
                                        threshold=0.5)
        self.pin = ("manifest", "public-key", "example1234", "2", "test-model", 0.5)
        self.st = MagicMock()
        self.st.secrets = {"APP_INTEGRITY_MANIFEST_SHA256": "manifest",
                           "APP_INTEGRITY_PUBLIC_KEY_SHA256": "public-key"}
        self.st.session_state = {}
        self.st.sidebar.button.return_value = False
        self.st.chat_input.return_value = None
        self.st.stop.side_effect = Stopped
        self.boto = MagicMock()

    def run_app(self, turn=None, invalid=False):
        modules = {"streamlit": self.st, "boto3": self.boto, "botocore": MagicMock(),
                   "botocore.config": MagicMock()}
        error = rag.SecurityStop("configuration_error") if invalid else None
        with patch.dict(sys.modules, modules), patch.dict(os.environ, {}, clear=True), \
                patch.object(rag, "verify_settings", return_value=self.settings, side_effect=error), \
                patch.object(rag, "process", return_value=turn) as process, \
                patch.object(rag, "event_log"):
            if invalid:
                with self.assertRaises(Stopped):
                    runpy.run_path(str(APP))
            else:
                runpy.run_path(str(APP))
            return process

    def test_old_history_not_displayed_and_revision_is_visible(self):
        self.st.session_state.update(secure_config_pin=(3, *self.pin), **{
            rag.HISTORY_KEY: [{"role": "assistant", "content": "INSUFFICIENT_EVIDENCE"}]})
        self.run_app()
        self.assertEqual(self.st.session_state[rag.HISTORY_KEY], [])
        self.st.text.assert_not_called()
        self.st.sidebar.caption.assert_any_call(f"Answer checks version: {rag.RESPONSE_SCHEMA_VERSION}")

    def test_blocked_question_only_stores_and_displays_checked_text(self):
        raw = "FAKE-PRIVATE-EXAMPLE-DO-NOT-DISPLAY"
        self.st.chat_input.return_value = raw
        turn = rag.Turn(rag.HIDDEN_QUESTION, rag.SECURITY_BLOCK, (), "question_blocked")
        process = self.run_app(turn)
        process.assert_called_once()
        self.assertEqual(process.call_args.args[0], raw)
        shown = [call.args[0] for call in self.st.text.call_args_list]
        self.assertEqual(shown, [rag.HIDDEN_QUESTION, rag.SECURITY_BLOCK])
        self.assertNotIn(raw, repr(self.st.session_state[rag.HISTORY_KEY]))

    def test_masked_question_and_checked_source_are_displayed(self):
        raw = "My email is person@example.test. How do I fix S3?"
        self.st.chat_input.return_value = raw
        turn = rag.Turn("My email is {EMAIL}. How do I fix S3?",
                        "Check permissions. [S1]",
                        (rag.Source("S1", "02-s3-access-denied.txt", "Check permissions."),),
                        "answered")
        self.run_app(turn)
        shown = [call.args[0] for call in self.st.text.call_args_list]
        self.assertEqual(shown, [turn.question, turn.answer, "[S1] 02-s3-access-denied.txt",
                                 "Check permissions."])
        self.assertNotIn("person@example.test", repr(self.st.session_state[rag.HISTORY_KEY]))

    def test_invalid_configuration_stops_before_displaying_history_or_input(self):
        self.st.session_state[rag.HISTORY_KEY] = [{"role": "assistant", "content": "Old answer"}]
        process = self.run_app(invalid=True)
        self.st.text.assert_not_called()
        self.st.chat_input.assert_not_called()
        process.assert_not_called()
        self.boto.client.assert_not_called()


    def assert_rate_limit_rejection(self):
        raw = "SYNTHETIC-REJECTED-QUESTION"
        self.st.chat_input.return_value = raw

        with patch.object(rag, "event_log") as events:
            # run_app provides its own event-log mock.
            process = self.run_app()

        process.assert_not_called()
        self.boto.client.assert_not_called()
        self.st.warning.assert_called_once_with(
            "Request limit reached. Please try again later.")
        self.assertNotIn(
            raw, repr(self.st.session_state[rag.HISTORY_KEY]))
        self.st.text.assert_not_called()

    def test_rate_limit_session_integration(self):
        import request_limiter as limiter
        with patch.object(limiter, "monotonic", return_value=100):
            self.assertTrue(
                limiter.allow_request(self.st.session_state))
            self.assert_rate_limit_rejection()

    def test_rate_limit_minute_integration(self):
        import request_limiter as limiter
        with patch.object(limiter, "monotonic", return_value=100):
            for _ in range(10):
                self.assertTrue(limiter.allow_request({}))
            self.assert_rate_limit_rejection()

    def test_rate_limit_daily_integration(self):
        import request_limiter as limiter
        for minute in range(10):
            for _ in range(10):
                self.assertTrue(
                    limiter.allow_request({}, minute * 60))
        with patch.object(limiter, "monotonic", return_value=600):
            self.assert_rate_limit_rejection()


if __name__ == "__main__":
    unittest.main()
