import contextlib
import io
import json
import unittest

import secure_rag as rag
from test_secure_rag import (
    fixture, FakeS3, FakeRetrieval, FakeRuntime
)


class SecurityEdgeCases(unittest.TestCase):

    def test_credentials_blocked_before_aws(self):
        samples = [
            "AKIA" + "A" * 16,
            "ASIA" + "B" * 16,
            "-----BEGIN PRIVATE KEY-----",
            "ghp_" + "A" * 30,
            "github_pat_" + "A" * 30,
            "xoxb-" + "A" * 24,
            "sk-proj-" + "A" * 30,
            "api_key: " + "A" * 32,
            "Bearer " + "A" * 32,
            "aws_secret_access_key=" + "A" * 40,
        ]

        for sample in samples:
            with self.subTest(kind=samples.index(sample)):
                self.assert_blocked(sample)

    def assert_blocked(self, question):
        settings = rag.verify_settings(fixture())
        runtime = FakeRuntime()
        retrieval = FakeRetrieval()
        s3 = FakeS3()
        events = []

        result = rag.process(
            question, settings, runtime,
            retrieval, s3, events.append
        )

        self.assertEqual(result.status, "question_blocked")
        self.assertEqual(result.question, rag.HIDDEN_QUESTION)
        self.assertFalse(result.sources)
        self.assertFalse(runtime.guards)
        self.assertFalse(runtime.models)
        self.assertFalse(retrieval.calls)
        self.assertFalse(s3.calls)
        self.assertEqual(events, ["question_blocked"])

    def test_hidden_control_characters_blocked(self):
        for char in ("\u200b", "\u202e", "\x00", "\x1b"):
            with self.subTest(code=ord(char)):
                self.assert_blocked("AWS question" + char)

    def test_normal_text_allowed(self):
        self.assertTrue(rag.safe_text(
            "How do I troubleshoot S3 Access Denied?"
        ))

    def test_rate_limit_event_is_safe(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rag.event_log("rate_limited")

        self.assertEqual(json.loads(output.getvalue()), {
            "component": "secure_rag",
            "event": "rate_limited"
        })

    def test_unknown_log_content_is_removed(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rag.event_log("SYNTHETIC-PRIVATE-CONTENT")

        self.assertEqual(json.loads(output.getvalue()), {
            "component": "secure_rag",
            "event": "security_check_error"
        })
        self.assertNotIn(
            "SYNTHETIC-PRIVATE-CONTENT",
            output.getvalue()
        )
