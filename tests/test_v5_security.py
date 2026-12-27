import copy
import json
import unittest
from unittest.mock import patch

import secure_rag as rag
from test_secure_rag import (
    fixture, FakeS3, FakeRetrieval, FakeRuntime, Q
)


class V5SecurityTests(unittest.TestCase):

    def setUp(self):
        self.settings = rag.verify_settings(fixture())
        self.s3 = FakeS3()
        self.retrieval = FakeRetrieval()
        self.runtime = FakeRuntime()
        self.events = []

    def turn(self):
        return rag.process(
            Q, self.settings, self.runtime,
            self.retrieval, self.s3,
            self.events.append
        )

    def test_low_relevance_diagnostic_without_model_call(self):
        self.retrieval.results[0]["score"] = self.settings.threshold - 0.01
        result = self.turn()
        self.assertEqual(result.answer, rag.NO_SUPPORT)
        self.assertFalse(self.runtime.models)
        self.assertEqual(self.events, ["no_qualifying_passage", "insufficient_support"])

    def test_empty_or_invalid_selection_diagnostic(self):
        for value in ("[]", '["S9"]', "invalid"):
            with self.subTest(value=value):
                self.events.clear()
                self.runtime.answer = value
                result = self.turn()
                self.assertEqual(result.answer, rag.NO_SUPPORT)
                self.assertFalse(result.sources)
                self.assertEqual(self.events, ["no_valid_selection", "insufficient_support"])

    def test_diagnostic_logs_have_only_fixed_labels(self):
        with patch("builtins.print") as output:
            for label in ("no_qualifying_passage", "no_valid_selection", Q):
                rag.event_log(label)
        self.assertEqual([json.loads(c.args[0]) for c in output.call_args_list], [
            {"component": "secure_rag", "event": name} for name in
            ("no_qualifying_passage", "no_valid_selection", "security_check_error")
        ])

    def test_duplicate_retrieval_results(self):
        original = self.retrieval.results[0]
        self.retrieval.results = [
            copy.deepcopy(original),
            copy.deepcopy(original)
        ]
        result = self.turn()
        self.assertEqual(result.status, "answered")
        self.assertEqual(len(result.sources), 1)
        payload = json.loads(
            self.runtime.models[0]["messages"][0]
            ["content"][0]["text"]
        )
        self.assertEqual(len(payload["sources"]), 1)

    def test_invalid_json_selections(self):
        invalid = [
            '["S1","S1"]',
            '["S99"]',
            '["S1","S99"]',
            '{"source":"S1"}',
            '[1]',
            '[null]',
            '[["S1"]]',
            '["S1"] extra text',
            '["S1",]',
            '[]'
        ]
        for value in invalid:
            with self.subTest(value=value):
                self.runtime.answer = value
                result = self.turn()
                self.assertEqual(
                    result.status, "insufficient_support"
                )
                self.assertFalse(result.sources)
                self.assertEqual(result.answer, rag.NO_SUPPORT)

    def test_malformed_model_responses(self):
        invalid = [
            None,
            {},
            {"stopReason": "end_turn"},
            {"stopReason": "end_turn", "output": None},
            {"stopReason": "end_turn", "output": {
                "message": {"role": "assistant",
                            "content": []}}},
        ]
        for value in invalid:
            with self.subTest(value=value):
                with patch.object(
                    self.runtime, "converse",
                    return_value=value
                ):
                    result = self.turn()
                self.assertIn(result.status, (
                    "security_check_error",
                    "answer_blocked"
                ))
                self.assertFalse(result.sources)

    def test_malformed_guardrail_responses(self):
        for value in (None, {}, {"action": "UNKNOWN"}):
            with self.subTest(value=value):
                with patch.object(
                    self.runtime, "apply_guardrail",
                    return_value=value
                ):
                    result = self.turn()
                self.assertNotEqual(result.status, "answered")
                self.assertFalse(result.sources)
                self.assertFalse(self.runtime.models)
                self.assertFalse(self.retrieval.calls)

    def test_model_guardrail_configuration(self):
        result = self.turn()
        self.assertEqual(result.status, "answered")
        self.assertEqual(len(self.runtime.models), 1)
        config = self.runtime.models[0]["guardrailConfig"]
        self.assertEqual(
            config["guardrailIdentifier"],
            self.settings.guardrail_id
        )
        self.assertEqual(
            config["guardrailVersion"],
            self.settings.guardrail_version
        )
        self.assertEqual(config["trace"], "disabled")

    def test_unrelated_question_refusal(self):
        self.runtime.answer = "[]"
        result = self.turn()
        self.assertEqual(result.status, "insufficient_support")
        self.assertEqual(result.answer, rag.NO_SUPPORT)
        self.assertFalse(result.sources)
