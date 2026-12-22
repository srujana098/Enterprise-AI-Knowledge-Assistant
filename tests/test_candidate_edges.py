import base64
import hashlib
import json
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import secure_rag as rag
from test_secure_rag import fixture, FakeRetrieval, FakeRuntime, FakeS3, KEYS, Q, BUCKET


def resign(values, manifest):
    data = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    values.update(
        APP_INTEGRITY_MANIFEST_B64=base64.b64encode(data).decode(),
        APP_INTEGRITY_SIGNATURE_B64=base64.b64encode(key.sign(data, ec.ECDSA(hashes.SHA256()))).decode(),
        APP_INTEGRITY_PUBLIC_KEY_B64=base64.b64encode(public).decode(),
        APP_INTEGRITY_MANIFEST_SHA256=hashlib.sha256(data).hexdigest(),
        APP_INTEGRITY_PUBLIC_KEY_SHA256=hashlib.sha256(public).hexdigest(),
    )
    return values


class CandidateEdges(unittest.TestCase):
    def setUp(self):
        self.values = fixture()
        self.settings = rag.verify_settings(self.values)
        self.s3, self.ret, self.rt = FakeS3(), FakeRetrieval(), FakeRuntime()

    def test_approved_numbered_update(self):
        text = "Context. " * 90 + "Use the correct bucket permission."
        raw = text.encode()
        m = self.settings.manifest
        for e in m["documents"]:
            e["version_id"] = "approved-new-version"
            if e["key"] == KEYS[1]:
                e["size"] = len(raw)
                e["sha256"] = hashlib.sha256(raw).hexdigest()
        settings = rag.verify_settings(resign(self.values, m))
        self.s3.raw[KEYS[1]] = raw
        self.s3.version = "approved-new-version"
        self.ret.results[0]["content"]["text"] = text
        result = rag.process(Q, settings, self.rt, self.ret, self.s3, lambda _: None)
        self.assertEqual(result.status, "answered")
        self.assertIn("Use the correct bucket permission.", result.answer)
        self.assertEqual(result.sources[0].excerpt, text)
        self.assertNotIn("VersionId", self.s3.calls[0])

    def test_source_id_controls_only_selection(self):
        self.rt.answer = '["S1"]'
        result = rag.process(Q, self.settings, self.rt, self.ret, self.s3, lambda _: None)
        self.assertEqual(result.status, "answered")
        self.assertEqual(result.answer.split("[S1] ", 1)[1], result.sources[0].excerpt)

    def test_large_whitespace_input_stops_before_guardrail(self):
        result = rag.process(" "*3000+Q, self.settings, self.rt, self.ret, self.s3, lambda _: None)
        self.assertEqual(result.status, "question_blocked")
        self.assertFalse(self.rt.guards)

    def test_private_key_never_sent_to_guardrail(self):
        result = rag.process("-----BEGIN RSA PRIVATE KEY-----", self.settings, self.rt, self.ret, self.s3, lambda _: None)
        self.assertEqual(result.status, "question_blocked")
        self.assertFalse(self.rt.guards)

    def test_suspicious_signed_source_fails_before_model(self):
        raw = ("Check permissions. " + "ASIA"+"A"*16).encode()
        m = self.settings.manifest
        entry = next(e for e in m["documents"] if e["key"] == KEYS[1])
        entry.update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        settings = rag.verify_settings(resign(self.values, m))
        self.s3.raw[KEYS[1]] = raw
        self.ret.results[0]["content"]["text"] = raw.decode()
        result = rag.process(Q, settings, self.rt, self.ret, self.s3, lambda _: None)
        self.assertEqual(result.status, "source_blocked")
        self.assertFalse(self.rt.models)

    def test_bidi_mask_return_is_rejected(self):
        from test_secure_rag import masked
        self.rt.patches["INPUT", Q] = masked(Q + "\u202e")
        result = rag.process(Q, self.settings, self.rt, self.ret, self.s3, lambda _: None)
        self.assertEqual(result.status, "question_blocked")
        self.assertFalse(self.ret.calls)
