"""Local, deterministic test cases. No AWS credentials or requests are needed."""
import base64
import copy
import hashlib
import io
import json
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import secure_rag as rag

ACCOUNT = "123456789012"
KB = "TESTKB1234"
BUCKET = "example-test-bucket"
GR = "example1234"
MODEL = f"arn:aws:bedrock:us-east-1:{ACCOUNT}:inference-profile/{rag.PROFILE}"
Q = "How do I fix S3 Access Denied?"
EMAIL = "person@example.test"
PASSAGE = "Check the requested action and the principal."
ANSWER = "Check the requested action and principal. [S1]"
DOCUMENTS = {
    name: (PASSAGE + " " * (size - len(PASSAGE))).encode()
    for name, size in rag.EXPECTED.items()
}
KEYS = list(DOCUMENTS)


def fixture():
    entries = [{"key": name, "size": len(raw), "version_id": "null",
                "sha256": hashlib.sha256(raw).hexdigest()} for name, raw in DOCUMENTS.items()]
    manifest = {"schema": 1, "project": rag.PROJECT, "region": rag.REGION,
                "account": ACCOUNT, "knowledge_base_id": KB, "data_source_id": "TESTDS1234",
                "bucket": BUCKET, "documents": entries}
    data = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_bytes(serialization.Encoding.DER,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
    signature = key.sign(data, ec.ECDSA(hashes.SHA256()))
    enc = lambda x: base64.b64encode(x).decode()
    return {"AWS_REGION": rag.REGION, "KNOWLEDGE_BASE_ID": KB, "BEDROCK_GUARDRAIL_ID": GR,
            "BEDROCK_GUARDRAIL_VERSION": "2", "BEDROCK_MODEL_ARN": MODEL,
            "APP_INTEGRITY_MANIFEST_B64": enc(data), "APP_INTEGRITY_SIGNATURE_B64": enc(signature),
            "APP_INTEGRITY_PUBLIC_KEY_B64": enc(public),
            "APP_INTEGRITY_MANIFEST_SHA256": hashlib.sha256(data).hexdigest(),
            "APP_INTEGRITY_PUBLIC_KEY_SHA256": hashlib.sha256(public).hexdigest(),
            "KB_MIN_RELEVANCE_SCORE": "0.50"}


def allowed():
    return {"action": "NONE", "outputs": [], "assessments": [{}]}


def blocked():
    return {"action": "GUARDRAIL_INTERVENED", "outputs": [{"text": "Blocked message"}],
            "assessments": [{"contentPolicy": {"filters": [{"action": "BLOCKED"}]}}]}


def masked(text):
    return {"action": "GUARDRAIL_INTERVENED", "outputs": [{"text": text}],
            "assessments": [{"sensitiveInformationPolicy": {"piiEntities": [{"action": "ANONYMIZED"}]}}]}


class FakeS3:
    def __init__(self):
        self.raw = dict(DOCUMENTS)
        self.version = "null"
        self.encryption = "AES256"
        self.calls = []
        self.error = False

    def get_object(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise RuntimeError("private AWS error")
        raw = self.raw[kwargs["Key"]]
        return {"ContentLength": len(raw), "VersionId": self.version,
                "ServerSideEncryption": self.encryption, "Body": io.BytesIO(raw)}


class FakeRetrieval:
    def __init__(self):
        self.calls = []
        self.results = [{"location": {"type": "S3", "s3Location": {"uri": f"s3://{BUCKET}/{KEYS[1]}"}},
                         "content": {"type": "TEXT", "text": PASSAGE}, "score": 0.9}]
        self.error = False

    def retrieve(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise RuntimeError("private retrieval error")
        return {"retrievalResults": copy.deepcopy(self.results)}


class FakeRuntime:
    def __init__(self):
        self.guards = []
        self.models = []
        self.patches = {}
        self.answer = ANSWER
        self.stop = "end_turn"

    def apply_guardrail(self, **kwargs):
        text = kwargs["content"][0]["text"]["text"]
        source = kwargs["source"]
        self.guards.append((source, text))
        result = self.patches.get((source, text), allowed())
        if isinstance(result, Exception):
            raise result
        return copy.deepcopy(result)

    def converse(self, **kwargs):
        self.models.append(kwargs)
        return {"stopReason": self.stop, "output": {
            "message": {"role": "assistant", "content": [{"text": self.answer}]}}}


class GateTests(unittest.TestCase):
    def setUp(self):
        self.values = fixture()
        self.settings = rag.verify_settings(self.values)
        self.s3, self.retrieval, self.runtime = FakeS3(), FakeRetrieval(), FakeRuntime()
        self.events = []

    def run_turn(self, q=Q):
        result = rag.process(q, self.settings, self.runtime, self.retrieval, self.s3, self.events.append)
        self.assertTrue(set(self.events) <= rag.EVENTS)
        return result

    def assert_not_answered(self, result, status):
        self.assertEqual(result.status, status)
        self.assertFalse(result.sources)
        self.assertNotEqual(result.answer, ANSWER)

    def test_01_normal(self):
        result = self.run_turn()
        self.assertEqual(result.status, "answered")
        self.assertEqual(result.answer, ANSWER)
        self.assertEqual(result.sources[0].name, KEYS[1])
        self.assertEqual(len(self.s3.calls), 3)
        self.assertTrue(all(x["Bucket"] == BUCKET and x["ExpectedBucketOwner"] == ACCOUNT
                            and "VersionId" not in x for x in self.s3.calls))
        self.assertEqual(len(self.retrieval.calls), 1)
        self.assertEqual(self.runtime.models[0]["modelId"], MODEL)
        self.assertIn(("OUTPUT", PASSAGE), self.runtime.guards)

    def test_02_block_question_before_retrieval(self):
        self.runtime.patches["INPUT", Q] = blocked()
        result = self.run_turn()
        self.assert_not_answered(result, "question_blocked")
        self.assertEqual(result.question, rag.HIDDEN_QUESTION)
        self.assertFalse(self.s3.calls or self.retrieval.calls or self.runtime.models)

    def test_03_mask_question_before_retrieval_and_history(self):
        raw = Q + " " + EMAIL
        sanitized = Q + " {EMAIL}"
        self.runtime.patches["INPUT", raw] = masked(sanitized)
        result = self.run_turn(raw)
        self.assertEqual(result.question, sanitized)
        self.assertEqual(self.retrieval.calls[0]["retrievalQuery"]["text"], sanitized)
        self.assertNotIn(EMAIL, json.dumps(self.runtime.models))
        self.assertIn("input_masked", self.events)

    def test_04_guardrail_api_error_fails_closed(self):
        self.runtime.patches["INPUT", Q] = RuntimeError("private error")
        result = self.run_turn()
        self.assert_not_answered(result, "security_check_error")
        self.assertEqual(result.question, rag.HIDDEN_QUESTION)
        self.assertFalse(self.retrieval.calls)

    def test_05_ambiguous_guardrail_mask_not_trusted(self):
        self.runtime.patches["INPUT", Q] = {"action": "GUARDRAIL_INTERVENED",
                "outputs": [{"text": "canned message"}], "assessments": [{}]}
        self.assert_not_answered(self.run_turn(), "question_blocked")
        self.assertFalse(self.retrieval.calls)

    def test_06_mask_second_check_blocked(self):
        clean = Q + " {EMAIL}"
        self.runtime.patches["INPUT", Q] = masked(clean)
        self.runtime.patches["INPUT", clean] = blocked()
        self.assert_not_answered(self.run_turn(), "question_blocked")
        self.assertFalse(self.retrieval.calls)

    def test_07_same_size_tampering(self):
        raw = self.s3.raw[KEYS[0]]
        self.s3.raw[KEYS[0]] = b"X" + raw[1:]
        self.assert_not_answered(self.run_turn(), "integrity_failed")
        self.assertFalse(self.retrieval.calls or self.runtime.models)

    def test_08_current_document_version_changed(self):
        self.s3.version = "new-version"
        self.assert_not_answered(self.run_turn(), "integrity_failed")
        self.assertFalse(self.runtime.models)

    def test_09_object_encryption_changed(self):
        self.s3.encryption = "aws:kms"
        self.assert_not_answered(self.run_turn(), "integrity_failed")

    def test_10_s3_api_failure(self):
        self.s3.error = True
        self.assert_not_answered(self.run_turn(), "integrity_failed")

    def test_11_retrieved_passage_altered(self):
        self.retrieval.results[0]["content"]["text"] += " Unapproved content."
        self.assert_not_answered(self.run_turn(), "integrity_failed")
        self.assertFalse(self.runtime.models)

    def test_12_unknown_source_uri(self):
        self.retrieval.results[0]["location"]["s3Location"]["uri"] = "s3://unknown-bucket/data.txt"
        self.assert_not_answered(self.run_turn(), "integrity_failed")

    def test_13_low_relevance(self):
        self.retrieval.results[0]["score"] = 0.1
        self.assert_not_answered(self.run_turn(), "insufficient_support")
        self.assertFalse(self.runtime.models)

    def test_14_missing_score_is_not_accepted(self):
        del self.retrieval.results[0]["score"]
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_15_retrieved_prompt_blocked(self):
        self.runtime.patches["INPUT", PASSAGE] = blocked()
        self.assert_not_answered(self.run_turn(), "source_blocked")
        self.assertFalse(self.runtime.models)

    def test_16_retrieved_mask_only_sent(self):
        sanitized = "Check the {NAME}."
        self.runtime.patches["INPUT", PASSAGE] = masked(sanitized)
        result = self.run_turn()
        self.assertEqual(result.status, "answered")
        self.assertIn(sanitized, json.dumps(self.runtime.models))
        self.assertNotIn(PASSAGE, json.dumps(self.runtime.models))
        self.assertEqual(result.sources[0].excerpt, sanitized)

    def test_17_answer_blocked(self):
        self.runtime.patches["OUTPUT", ANSWER] = blocked()
        self.assert_not_answered(self.run_turn(), "answer_blocked")

    def test_18_answer_masked(self):
        raw = ANSWER + " " + EMAIL
        safe = ANSWER + " {EMAIL}"
        self.runtime.answer = raw
        self.runtime.patches["OUTPUT", raw] = masked(safe)
        result = self.run_turn()
        self.assertEqual(result.answer, safe)
        self.assertNotIn(EMAIL, result.answer)

    def test_19_citation_blocked(self):
        self.runtime.patches["OUTPUT", PASSAGE] = blocked()
        self.assert_not_answered(self.run_turn(), "citation_blocked")

    def test_20_citation_masked_before_display(self):
        safe = "Check the {NAME}."
        self.runtime.patches["OUTPUT", PASSAGE] = masked(safe)
        result = self.run_turn()
        self.assertEqual(result.sources[0].excerpt, safe)

    def test_21_unknown_citation(self):
        self.runtime.answer = ANSWER + " [S999]"
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_22_no_citation(self):
        self.runtime.answer = "Check the requested action."
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_23_explicit_insufficiency(self):
        self.runtime.answer = "INSUFFICIENT_EVIDENCE"
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_24_truncated_answer_not_displayed(self):
        self.runtime.stop = "max_tokens"
        self.assert_not_answered(self.run_turn(), "answer_blocked")

    def test_25_guardrail_unknown_action(self):
        response = allowed()
        response["assessments"] = [{"contentPolicy": {"filters": [{"action": "UNKNOWN"}]}}]
        self.runtime.patches["INPUT", Q] = response
        self.assert_not_answered(self.run_turn(), "question_blocked")

    def test_26_wrong_manifest_pin(self):
        self.values["APP_INTEGRITY_MANIFEST_SHA256"] = "0" * 64
        with self.assertRaises(rag.SecurityStop):
            rag.verify_settings(self.values)

    def test_27_bad_signature(self):
        self.values["APP_INTEGRITY_SIGNATURE_B64"] = base64.b64encode(b"incorrect").decode()
        with self.assertRaises(rag.SecurityStop):
            rag.verify_settings(self.values)

    def test_28_wrong_trusted_public_key(self):
        self.values["APP_INTEGRITY_PUBLIC_KEY_SHA256"] = "0" * 64
        with self.assertRaises(rag.SecurityStop):
            rag.verify_settings(self.values)

    def test_29_wrong_profile_or_guardrail(self):
        for key, value in (("BEDROCK_MODEL_ARN", MODEL + "-wrong"),
                           ("BEDROCK_GUARDRAIL_VERSION", "DRAFT")):
            with self.subTest(key=key):
                values = dict(self.values, **{key: value})
                with self.assertRaises(rag.SecurityStop):
                    rag.verify_settings(values)

    def test_30_retrieval_error(self):
        self.retrieval.error = True
        self.assert_not_answered(self.run_turn(), "security_check_error")
        self.assertFalse(self.runtime.models)

    def test_31_explicit_no_support_even_with_citation(self):
        self.runtime.answer = "I cannot find enough information to answer. [S1]"
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_32_empty_or_long_question(self):
        for text in ("", "X" * (rag.MAX_QUESTION + 1)):
            with self.subTest(length=len(text)):
                self.assert_not_answered(self.run_turn(text), "question_blocked")
        self.assertFalse(self.runtime.guards or self.retrieval.calls)

    def test_33_untrusted_non_text_result(self):
        self.retrieval.results[0]["content"]["type"] = "IMAGE"
        self.assert_not_answered(self.run_turn(), "integrity_failed")

    def test_34_block_overrides_mask(self):
        reply = masked(Q + " {EMAIL}")
        reply["assessments"].append({"contentPolicy": {"filters": [{"action": "BLOCKED"}]}})
        self.runtime.patches["INPUT", Q] = reply
        self.assert_not_answered(self.run_turn(), "question_blocked")

    def test_35_failed_low_score_passage_cannot_be_ignored(self):
        altered = copy.deepcopy(self.retrieval.results[0])
        altered["content"]["text"] += " changed"
        altered["score"] = 0.1
        self.retrieval.results.append(altered)
        self.assert_not_answered(self.run_turn(), "integrity_failed")

    def test_36_no_raw_text_in_event_log(self):
        from contextlib import redirect_stdout
        output = io.StringIO()
        with redirect_stdout(output):
            rag.event_log("answered")
            rag.event_log(Q + " " + EMAIL)
        self.assertNotIn(Q, output.getvalue())
        self.assertNotIn(EMAIL, output.getvalue())
        self.assertIn('"event":"answered"', output.getvalue())


    def add_second_passage(self):
        second = copy.deepcopy(self.retrieval.results[0])
        second["location"]["s3Location"]["uri"] = f"s3://{BUCKET}/{KEYS[2]}"
        second["content"]["text"] = PASSAGE[:20]
        self.retrieval.results.append(second)
        return second["content"]["text"]

    def test_37_grouped_citations_show_both_checked_excerpts(self):
        second = self.add_second_passage()
        for source_group in ("[S1, S2]", "[S1,S2]", "[ S2 , S1 ]"):
            with self.subTest(source_group=source_group):
                self.runtime.answer = "Check the requested action. " + source_group
                result = self.run_turn()
                self.assertEqual(result.status, "answered")
                self.assertEqual([item.id for item in result.sources], ["S1", "S2"])
                self.assertIn(("OUTPUT", second), self.runtime.guards)

    def test_38_unknown_id_in_group_is_rejected_even_with_valid_id(self):
        self.runtime.answer = ANSWER + " [S1, S999]"
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_39_malformed_group_is_rejected_even_with_valid_id(self):
        for group in ("[S1 S2]", "[S1,]", "[S1, S2", "[s1]", "[S01]", "[S1, bad]"):
            with self.subTest(group=group):
                self.runtime.answer = ANSWER + " " + group
                self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_40_partial_answer_marker_is_readable_and_rechecked(self):
        raw = ANSWER + " If the issue remains, INSUFFICIENT_EVIDENCE."
        clean = ANSWER + " If the issue remains, the approved documents do not contain enough information."
        self.runtime.answer = raw
        result = self.run_turn()
        self.assertEqual(result.status, "answered")
        self.assertEqual(result.answer, clean)
        self.assertIn(("OUTPUT", raw), self.runtime.guards)
        self.assertIn(("OUTPUT", clean), self.runtime.guards)
        self.assertEqual(len(self.runtime.models), 1)

    def test_41_marker_without_citations_refuses(self):
        self.runtime.answer = "INSUFFICIENT_EVIDENCE for this query."
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_42_cleaned_answer_guardrail_block_is_respected(self):
        raw = ANSWER + " INSUFFICIENT_EVIDENCE"
        clean = ANSWER + " the approved documents do not contain enough information"
        self.runtime.answer = raw
        self.runtime.patches["OUTPUT", clean] = blocked()
        self.assert_not_answered(self.run_turn(), "answer_blocked")

    def test_43_grouped_second_excerpt_blocked(self):
        second = self.add_second_passage()
        self.runtime.answer = "Check the requested action. [S1, S2]"
        self.runtime.patches["OUTPUT", second] = blocked()
        self.assert_not_answered(self.run_turn(), "citation_blocked")

    def test_44_cleaned_answer_changed_citations_refuses(self):
        clean = ANSWER + " the approved documents do not contain enough information"
        self.runtime.answer = ANSWER + " INSUFFICIENT_EVIDENCE"
        self.runtime.patches["OUTPUT", clean] = masked(clean.replace("[S1]", "[S999]"))
        self.assert_not_answered(self.run_turn(), "insufficient_support")


    def test_45_citation_hidden_in_invalid_group_is_rejected(self):
        for invalid in ("[note: S999]", "[1, S2]", "[note, s1]", "[note S999"):
            with self.subTest(invalid=invalid):
                self.runtime.answer = ANSWER + " " + invalid
                self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_46_marker_with_only_citation_is_not_an_answer(self):
        for answer in ("INSUFFICIENT_EVIDENCE. [S1]", "**insufficient_evidence** [S1]"):
            with self.subTest(answer=answer):
                self.runtime.answer = answer
                self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_47_initial_marker_is_readable_without_losing_citation(self):
        self.runtime.answer = "INSUFFICIENT_EVIDENCE for that part. " + ANSWER
        result = self.run_turn()
        self.assertEqual(result.status, "answered")
        self.assertTrue(result.answer.startswith("The approved documents"))
        self.assertEqual([source.id for source in result.sources], ["S1"])

    def test_48_pre_release_chat_history_is_cleared(self):
        config_pin = ("manifest", "key", "guardrail", "2", "model", 0.5)
        state = {"secure_config_pin": config_pin, rag.HISTORY_KEY: ["old answer"]}
        self.assertEqual(rag.prepare_chat_history(state, config_pin), rag.HISTORY_KEY)
        self.assertEqual(state[rag.HISTORY_KEY], [])

    def test_49_checked_chat_history_is_preserved_until_pin_changes(self):
        state = {}
        rag.prepare_chat_history(state, ("old manifest",))
        state[rag.HISTORY_KEY].append("checked answer")
        rag.prepare_chat_history(state, ("old manifest",))
        self.assertEqual(state[rag.HISTORY_KEY], ["checked answer"])
        rag.prepare_chat_history(state, ("new manifest",))
        self.assertEqual(state[rag.HISTORY_KEY], [])


    def test_50_hosted_cloudwatch_wording_variant_and_valid_group(self):
        self.add_second_passage()
        self.runtime.answer = (
            "Review metric availability and missing-data treatment [S1, S2]. "
            "INSUFFICIENT EVIDENCE on specific steps for INSUFFICIENT_DATA.")
        result = self.run_turn()
        self.assertEqual(result.status, "answered")
        self.assertIn("The approved documents do not contain enough information on specific steps", result.answer)
        self.assertIn("INSUFFICIENT_DATA", result.answer)
        self.assertNotIn("INSUFFICIENT EVIDENCE", result.answer)
        self.assertEqual([source.id for source in result.sources], ["S1", "S2"])
        self.assertIn(("OUTPUT", result.answer), self.runtime.guards)

    def test_51_marker_variants_are_checked_again(self):
        for marker in ("INSUFFICIENT-EVIDENCE", "INSUFFICIENT  EVIDENCE",
                       "INSUFFICIENT\nEVIDENCE", "insufficient_evidence"):
            with self.subTest(marker=marker):
                self.runtime.answer = ANSWER + " " + marker
                result = self.run_turn()
                self.assertEqual(result.status, "answered")
                self.assertFalse(rag.REFUSAL_MARKER.search(result.answer))
                self.assertIn(("OUTPUT", result.answer), self.runtime.guards)

    def test_52_marker_only_variants_with_citations_fail_closed(self):
        for marker in ("INSUFFICIENT EVIDENCE", "INSUFFICIENT-EVIDENCE",
                       "**INSUFFICIENT  EVIDENCE** [S1]"):
            with self.subTest(marker=marker):
                self.runtime.answer = marker
                self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_53_spaced_marker_reintroduced_by_guardrail_refuses(self):
        self.runtime.answer = ANSWER + " INSUFFICIENT EVIDENCE"
        cleaned = ANSWER + " the approved documents do not contain enough information"
        self.runtime.patches["OUTPUT", cleaned] = masked(ANSWER + " INSUFFICIENT EVIDENCE")
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_54_ordinary_lowercase_explanation_is_unchanged(self):
        self.runtime.answer = ANSWER + " There is insufficient evidence about the exact incident."
        self.assertEqual(self.run_turn().answer, self.runtime.answer)

    def test_55_model_prompt_uses_friendly_refusal_not_internal_marker(self):
        self.assertNotIn("INSUFFICIENT_EVIDENCE", rag.SYSTEM)
        self.assertIn("I cannot answer from the approved documents.", rag.SYSTEM)
        self.runtime.answer = "I cannot answer from the approved documents."
        self.assert_not_answered(self.run_turn(), "insufficient_support")


    def test_56_valid_grouped_advice_with_later_refusal_is_kept(self):
        self.add_second_passage()
        self.runtime.answer = (
            "Check the requested action and principal. [S1, S2] "
            "I cannot determine the exact cause without additional details.")
        result = self.run_turn()
        self.assertEqual(result.status, "answered")
        self.assertEqual([source.id for source in result.sources], ["S1", "S2"])
        self.assertIn(("OUTPUT", result.answer), self.runtime.guards)

    def test_57_refusal_before_independent_cited_advice_is_kept(self):
        for answer in (
            "I cannot determine the exact cause. " + ANSWER,
            "I cannot determine the exact cause, but check the requested action and principal [S1].",
        ):
            with self.subTest(answer=answer):
                self.runtime.answer = answer
                self.assertEqual(self.run_turn().status, "answered")

    def test_58_pure_refusal_with_grouped_citations_stays_blocked(self):
        self.add_second_passage()
        self.runtime.answer = "I cannot provide a specific answer. [S1, S2]"
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_59_generic_request_with_citation_is_not_advice(self):
        self.runtime.answer = (
            "I cannot determine the issue. Please provide the requested action and principal [S1].")
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_60_unrelated_cited_sentence_does_not_override_refusal(self):
        self.runtime.answer = "I cannot answer. Go enjoy a movie [S1]."
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_61_invalid_citation_still_refuses_partial_answer(self):
        self.runtime.answer = ANSWER + " I cannot answer other details [S999]."
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_62_still_respect_output_and_excerpt_guardrails(self):
        self.runtime.answer = ANSWER + " I cannot determine the exact cause."
        self.runtime.patches["OUTPUT", self.runtime.answer] = blocked()
        self.assert_not_answered(self.run_turn(), "answer_blocked")
        self.runtime.patches.clear()
        self.runtime.patches["OUTPUT", PASSAGE] = blocked()
        self.assert_not_answered(self.run_turn(), "citation_blocked")

    def test_63_edited_answer_cannot_become_pure_refusal(self):
        self.runtime.answer = ANSWER + " INSUFFICIENT EVIDENCE"
        edited = ANSWER + " the approved documents do not contain enough information"
        self.runtime.patches["OUTPUT", edited] = masked("I cannot provide an answer [S1].")
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_64_overlap_must_be_with_the_cited_passage(self):
        self.add_second_passage()
        self.runtime.answer = (
            "I cannot determine the exact issue. Review requested action and principal [S2].")
        # S2 is a short prefix of the fixture and contains neither action nor principal.
        self.assert_not_answered(self.run_turn(), "insufficient_support")


if __name__ == "__main__":
    unittest.main()
