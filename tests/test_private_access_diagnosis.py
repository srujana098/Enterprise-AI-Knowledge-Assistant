"""Offline tests for sanitized private-access diagnostics."""
from pathlib import Path
import contextlib
import io
import runpy
import sys
import unittest
from unittest.mock import MagicMock, patch

SCRIPT = Path(__file__).resolve().parents[1] / "security" / "diagnose-v5-private-access.py"

class PrivateDiagnosisTests(unittest.TestCase):
    def setUp(self):
        with patch.dict(sys.modules, {"boto3":MagicMock(),"botocore":MagicMock(),
                        "botocore.config":MagicMock(),"botocore.exceptions":MagicMock()}):
            self.ns = runpy.run_path(str(SCRIPT))

    def test_trust_summary_redacts_identifiers(self):
        account="123456789012"
        kb="arn:aws:bedrock:us-east-1:"+account+":knowledge-base/ABCDEFGHIJ"
        doc={"Statement":{"Effect":"Allow","Principal":{"Service":"bedrock.amazonaws.com"},
                          "Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":account},
                          "ArnLike":{"AWS:SourceArn":kb.rsplit("/",1)[0]+"/*"}}}}
        o=io.StringIO()
        with contextlib.redirect_stdout(o):
            self.ns["trust_summary"](doc,account,kb)
        self.assertIn("ALL Knowledge Bases in project account/region",o.getvalue())
        self.assertNotIn(account,o.getvalue())

    def test_policy_summary_sanitizes_resources(self):
        doc={"Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":"arn:aws:s3:::private-bucket/*"},
                          {"Effect":"Allow","Action":"iam:*","Resource":"*"}]}
        o=io.StringIO()
        with contextlib.redirect_stdout(o):
            self.ns["policy_summary"](doc,{})
        result=o.getvalue()
        self.assertIn("s3 other/wildcard resource",result)
        self.assertIn("ALL resources",result)
        self.assertIn("iam:*",result)
        self.assertNotIn("private-bucket",result)

    def test_malformed_action_not_displayed(self):
        self.assertEqual(self.ns["actions"]("s3:GetObject\nprivate-bucket"),["[unrecognized action]"])

    def test_error_code_redaction(self):
        exc=MagicMock()
        exc.response={"Error":{"Code":"AccessDeniedException","Message":"private identifier"}}
        self.assertEqual(self.ns["error_label"](exc),"AccessDeniedException")
        exc.response["Error"]["Code"]="private value"
        self.assertEqual(self.ns["error_label"](exc),"Other AWS API error")

    def test_previous_source_pin(self):
        self.ns["load_pinned"](SCRIPT.parent/"review-v5-private-access.py",self.ns["PREVIOUS_PIN"])
        with self.assertRaises(RuntimeError):
            self.ns["load_pinned"](SCRIPT.parent/"review-v5-private-access.py","wrong")

if __name__=="__main__":
    unittest.main()
