"""Validate policy preview construction offline; AWS evaluation is separate."""
import runpy
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

SCRIPT = Path(__file__).resolve().parents[1] / "security" / "preview-v5-hardening.py"


class PreviewTests(unittest.TestCase):
    def setUp(self):
        with patch.dict(sys.modules, {"boto3": MagicMock(), "botocore": MagicMock(),
                                    "botocore.config": MagicMock(), "botocore.exceptions": MagicMock()}):
            self.ns = runpy.run_path(str(SCRIPT))
        self.policy = {"Version":"2012-10-17","Statement":[
            {"Sid":"ModelProfile","Effect":"Allow","Action":"bedrock:InvokeModel","Resource":"profile"},
            {"Sid":"ModelByProfile","Effect":"Allow","Action":"bedrock:InvokeModel","Resource":["model"],
             "Condition":{"ArnEquals":{"bedrock:InferenceProfileArn":"profile"}}},
            {"Sid":"Retrieve","Effect":"Allow","Action":"bedrock:Retrieve","Resource":"kb"}
        ]}

    def test_narrow_only(self):
        out = self.ns["guarded_policy"](self.policy,"guardrail")
        self.assertNotIn("Condition", self.policy["Statement"][0])
        self.assertEqual(out["Statement"][2],self.policy["Statement"][2])
        self.assertEqual(out["Statement"][1]["Condition"]["ArnEquals"],{"bedrock:InferenceProfileArn":"profile"})
        for stmt in out["Statement"][:2]:
            self.assertEqual(stmt["Condition"]["StringEquals"],{"bedrock:GuardrailIdentifier":"guardrail:2"})
        self.assertEqual(out["Statement"][-1]["Effect"],"Deny")
        self.assertEqual(out["Statement"][-1]["Condition"]["StringNotEquals"],
                         {"bedrock:GuardrailIdentifier":"guardrail:2"})

    def test_unexpected_source_policy_stops(self):
        with self.assertRaises(RuntimeError):
            self.ns["guarded_policy"]({"Statement":[]},"guardrail")

    def test_config_parser(self):
        self.assertEqual(self.ns["parse_settings"](b'# private\nA="test"\n'), {"A":"test"})
        with self.assertRaises(RuntimeError):
            self.ns["parse_settings"](b'A="a"\nA="b"\n')
