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
ANSWER = '["S1"]'
DISPLAY = "Relevant advice from the approved support documents:\n\n[S1] " + PASSAGE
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
        self.assertNotEqual(result.answer, DISPLAY)

    def test_01_normal(self):
        result = self.run_turn()
        self.assertEqual(result.status, "answered")
        self.assertEqual(result.answer, DISPLAY)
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

    def test_18_answer_masked_invalid_selection(self):
        raw = ANSWER + " " + EMAIL
        safe = ANSWER + " {EMAIL}"
        self.runtime.answer = raw
        self.runtime.patches["OUTPUT", raw] = masked(safe)
        result = self.run_turn()
        self.assert_not_answered(result, "insufficient_support")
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

    def test_37_selection_of_two_passages(self):
        second = self.add_second_passage()
        self.runtime.answer = '["S1","S2"]'
        result = self.run_turn()
        self.assertEqual(result.status, "answered")
        self.assertEqual([s.id for s in result.sources], ["S1","S2"])
        self.assertIn(second, result.answer)

    def test_38_unknown_or_duplicate_ids(self):
        for answer in ('["S1","S999"]','["S1","S1"]','["s1"]','["S01"]'):
            with self.subTest(answer=answer):
                self.runtime.answer = answer
                self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_39_malformed_or_generated_claims_never_rendered(self):
        for answer in ('[[S1]]','[S1]]','["S1"]]','{"id":"S1"}','["S1",]',
                       'Delete the bucket [S1]', 'Do not check permissions [S1]',
                       'I cannot answer but delete the bucket [S1]',
                       '["S1"] extra facts', '"S1"', '[null]', '[{}]', '[]',
                       'INSUFFICIENT_EVIDENCE', 'INSUFFICIENT EVIDENCE [S1]',
                       'I cannot answer from the approved documents.'):
            with self.subTest(answer=answer):
                self.runtime.answer = answer
                self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_40_selected_second_passage_blocked(self):
        second = self.add_second_passage()
        self.runtime.answer = '["S1","S2"]'
        self.runtime.patches["OUTPUT", second] = blocked()
        self.assert_not_answered(self.run_turn(), "citation_blocked")

    def test_41_displayed_complete_passage_and_deduplicated(self):
        raw = self.s3.raw[KEYS[1]]
        # Use a long passage of approved bytes from the existing fixture.
        # Trailing spaces are retained to exercise length rather than semantics.
        passage = raw.decode()
        self.retrieval.results[0]["content"]["text"] = passage
        self.retrieval.results.append(copy.deepcopy(self.retrieval.results[0]))
        result = self.run_turn()
        self.assertEqual(result.status, "answered")
        self.assertEqual(len(result.sources), 1)
        self.assertEqual(result.sources[0].excerpt, passage)
        self.assertIn(passage, result.answer)

    def test_42_combined_output_check(self):
        self.runtime.patches["OUTPUT", DISPLAY] = blocked()
        self.assert_not_answered(self.run_turn(), "answer_blocked")

    def test_43_combined_output_mask_cannot_change_source_text(self):
        self.runtime.patches["OUTPUT", DISPLAY] = masked(DISPLAY + " changed")
        self.assert_not_answered(self.run_turn(), "answer_blocked")

    def test_44_guardrail_config_attached_to_converse(self):
        self.run_turn()
        self.assertEqual(self.runtime.models[0]["guardrailConfig"], {
            "guardrailIdentifier": GR, "guardrailVersion": "2", "trace": "disabled"})

    def test_45_malformed_assessment_items_rejected(self):
        for items in ([None], ["unexpected"], [1], []):
            response = allowed()
            response["assessments"] = items
            self.runtime.patches["INPUT", Q] = response
            self.assert_not_answered(self.run_turn(), "question_blocked")

    def test_46_malformed_outputs_rejected(self):
        response = masked(Q + " masked")
        response["outputs"] = [None]
        self.runtime.patches["INPUT", Q] = response
        self.assert_not_answered(self.run_turn(), "question_blocked")

    def test_47_local_credential_and_unicode_checks_precede_aws(self):
        for raw in (Q+" \u202eabc", Q+" \x00", "-----BEGIN PRIVATE KEY-----",
                    "ASIA"+"A"*16, "AKIA"+"A"*16,
                    "aws_session_token="+("A"*30),
                    "Authorization: Bearer "+("B"*30),
                    "ghp_"+("x"*36)):
            self.assert_not_answered(self.run_turn(raw), "question_blocked")
        self.assertFalse(self.runtime.guards or self.retrieval.calls or self.s3.calls)

    def test_48_model_selection_with_invisible_character_blocked(self):
        self.runtime.answer = '["S1\u202e"]'
        self.assert_not_answered(self.run_turn(), "answer_blocked")

    def test_49_old_history_cleared(self):
        config_pin = ("manifest", "key", "guardrail", "2", "model", 0.5)
        state = {"secure_config_pin": (4, *config_pin), rag.HISTORY_KEY: ["old answer"]}
        self.assertEqual(rag.prepare_chat_history(state, config_pin), rag.HISTORY_KEY)
        self.assertEqual(state[rag.HISTORY_KEY], [])

    def test_50_history_preserved_until_pin_change(self):
        state = {}
        rag.prepare_chat_history(state, ("old",))
        state[rag.HISTORY_KEY].append("checked answer")
        rag.prepare_chat_history(state, ("old",))
        self.assertEqual(state[rag.HISTORY_KEY], ["checked answer"])
        rag.prepare_chat_history(state, ("new",))
        self.assertEqual(state[rag.HISTORY_KEY], [])

    def test_51_threshold_cannot_be_silently_lowered(self):
        self.values["KB_MIN_RELEVANCE_SCORE"] = "0"
        with self.assertRaises(rag.SecurityStop):
            rag.verify_settings(self.values)

    def test_52_out_of_range_score_rejected(self):
        self.retrieval.results[0]["score"] = 1.1
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_53_numbered_version_requires_exact_signed_manifest(self):
        # Existing signed document version is null. A newly numbered version must stop.
        self.s3.version = "new-version"
        self.assert_not_answered(self.run_turn(), "integrity_failed")

    def test_54_model_cannot_inject_link_or_citation(self):
        self.runtime.answer = '["S1"] https://example.test/'
        self.assert_not_answered(self.run_turn(), "insufficient_support")

    def test_55_source_selection_no_match_refuses(self):
        self.runtime.answer = "[]"
        self.assert_not_answered(self.run_turn(), "insufficient_support")


if __name__ == "__main__":
    unittest.main()
