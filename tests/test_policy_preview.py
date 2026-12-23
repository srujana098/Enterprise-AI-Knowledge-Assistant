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

    def test_access_points_without_sdk_paginator(self):
        from unittest.mock import call
        client = MagicMock()
        client.list_access_points.side_effect = [
            {"AccessPointList": [{"Name": "first"}], "NextToken": "page2"},
            {"AccessPointList": [{"Name": "second"}]},
        ]
        result = self.ns["source_access_points"](client, "account", "bucket")
        self.assertEqual(len(result), 2)
        self.assertEqual(client.list_access_points.call_args_list, [
            call(AccountId="account", Bucket="bucket"),
            call(AccountId="account", Bucket="bucket", NextToken="page2"),
        ])
        client.get_paginator.assert_not_called()

    def test_empty_access_point_inventory(self):
        client = MagicMock()
        client.list_access_points.return_value = {"AccessPointList": []}
        self.assertEqual(self.ns["source_access_points"](client, "account", "bucket"), [])
        client.list_access_points.assert_called_once()

    def test_policy_validation_lowercase_token(self):
        from unittest.mock import call
        client = MagicMock()
        client.validate_policy.side_effect = [
            {"findings": [], "nextToken": "page2"},
            {"findings": [{"findingType":"ERROR", "issueCode":"EXAMPLE"}]},
        ]
        result = self.ns["policy_findings"](client, "{}")
        self.assertEqual(len(result), 1)
        self.assertEqual(client.validate_policy.call_args_list, [
            call(policyDocument="{}", policyType="IDENTITY_POLICY"),
            call(policyDocument="{}", policyType="IDENTITY_POLICY", nextToken="page2"),
        ])
        client.get_paginator.assert_not_called()

    def test_repeated_token_fails_closed(self):
        client = MagicMock()
        client.list_access_points.return_value = {"AccessPointList": [], "NextToken": "same"}
        with self.assertRaisesRegex(RuntimeError, "repeated pagination token"):
            self.ns["source_access_points"](client, "account", "bucket")
        self.assertEqual(client.list_access_points.call_count, 2)

    def test_missing_findings_fails_closed(self):
        client = MagicMock()
        client.validate_policy.return_value = {}
        with self.assertRaisesRegex(RuntimeError, "Invalid paginated result"):
            self.ns["policy_findings"](client, "{}")

    def test_malformed_token_fails_closed(self):
        client = MagicMock()
        client.list_access_points.return_value = {"AccessPointList": [], "NextToken": 123}
        with self.assertRaisesRegex(RuntimeError, "Invalid or repeated"):
            self.ns["source_access_points"](client, "account", "bucket")

    def test_full_preview_read_only_with_fake_sdk(self):
        import hashlib
        import io
        import json
        import tempfile
        from contextlib import redirect_stdout
        from datetime import datetime, timezone
        from test_secure_rag import fixture, FakeS3, ACCOUNT, MODEL, GR

        policy = json.loads(json.dumps(self.policy))
        policy["Statement"][0]["Resource"] = MODEL
        policy["Statement"][1]["Sid"] = "InvokeModelsOnlyThroughApprovedProfile"
        policy["Statement"][1]["Condition"]["ArnEquals"]["bedrock:InferenceProfileArn"] = MODEL
        policy["Statement"][1]["Resource"] = [
            "arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-micro-v1:0",
            "arn:aws:bedrock:us-east-2::foundation-model/amazon.nova-micro-v1:0",
            "arn:aws:bedrock:us-west-2::foundation-model/amazon.nova-micro-v1:0",
        ]
        g = self.ns["main"].__globals__
        clients = {name: MagicMock() for name in
                   ("sts", "s3", "s3control", "bedrock", "kms", "iam", "accessanalyzer")}
        clients["sts"].get_caller_identity.return_value = {
            "Arn": f"arn:aws:iam::{ACCOUNT}:user/srujana-bedrock-lab"}
        s3 = clients["s3"]
        s3.get_object.side_effect = FakeS3().get_object
        s3.get_public_access_block.return_value = {"PublicAccessBlockConfiguration":{
            k:True for k in ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")}}
        s3.get_bucket_policy_status.return_value = {"PolicyStatus":{"IsPublic":False}}
        s3.get_bucket_acl.return_value = {"Grants":[{"Grantee":{"Type":"CanonicalUser"}}]}
        s3.get_object_acl.return_value = s3.get_bucket_acl.return_value
        s3.get_bucket_ownership_controls.return_value = {
            "OwnershipControls":{"Rules":[{"ObjectOwnership":"BucketOwnerEnforced"}]}}
        clients["s3control"].list_access_points.return_value = {"AccessPointList":[]}
        clients["bedrock"].get_guardrail.return_value = {"status":"READY"}
        clients["bedrock"].get_model_invocation_logging_configuration.return_value = {
            "loggingConfig":{"textDataDeliveryEnabled":False}}
        clients["kms"].describe_key.return_value = {"KeyMetadata":{"KeyState":"Enabled","KeyUsage":"SIGN_VERIFY"}}
        iam = clients["iam"]
        arn = f"arn:aws:iam::{ACCOUNT}:policy/{g['POLICY_NAME']}"
        iam.get_user.return_value = {"User":{}}
        iam.list_attached_user_policies.return_value = {"AttachedPolicies":[{"PolicyArn":arn}]}
        iam.list_user_policies.return_value = {"PolicyNames":[]}
        iam.list_groups_for_user.return_value = {"Groups":[]}
        iam.get_policy.return_value = {"Policy":{"AttachmentCount":1,"DefaultVersionId":"v3"}}
        iam.get_policy_version.return_value = {"PolicyVersion":{"Document":policy}}
        iam.list_access_keys.return_value = {"AccessKeyMetadata":[{"Status":"Active","CreateDate":datetime.now(timezone.utc)}]}
        clients["accessanalyzer"].validate_policy.return_value = {"findings":[]}
        def simulate(**kwargs):
            context = {c["ContextKeyName"]:c["ContextKeyValues"][0] for c in kwargs["ContextEntries"]}
            correct = context.get("bedrock:GuardrailIdentifier") == f"arn:aws:bedrock:us-east-1:{ACCOUNT}:guardrail/{GR}:2"
            return {"EvaluationResults":[{"EvalDecision":"allowed" if correct else "explicitDeny"}]}
        iam.simulate_custom_policy.side_effect = simulate
        g["boto3"].Session.return_value.client.side_effect = lambda name, **kw: clients[name]
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            config = folder / "app-security-secrets.toml"
            old = folder / "app-policy-candidate.json"
            config.write_text("\n".join(f"{k} = {json.dumps(v)}" for k, v in fixture().items()))
            old.write_text(json.dumps(policy))
            for path in (config, old):
                path.chmod(0o600)
            pins = {"CONFIG_PIN":hashlib.sha256(config.read_bytes()).hexdigest(),
                    "POLICY_PIN":hashlib.sha256(old.read_bytes()).hexdigest()}
            with patch.dict(g, pins), patch.object(Path, "home", return_value=folder), \
                 patch.object(sys, "argv", ["preview", "--plan-dir", directory, "--core",
                                            str(SCRIPT.parents[1]/"secure_rag.py")]), \
                 redirect_stdout(io.StringIO()) as output:
                g["main"]()
            self.assertIn("12/12 PASS", output.getvalue())
            self.assertIn("No AWS resources changed", output.getvalue())
            self.assertEqual(len(list(folder.glob("enterprise-ai-v5-policy-preview-*/candidate.json"))), 1)
        self.assertEqual(iam.simulate_custom_policy.call_count, 12)
        for client in clients.values():
            self.assertFalse(any("get_paginator" in str(call) for call in client.mock_calls))
        iam.create_policy_version.assert_not_called()
        iam.set_default_policy_version.assert_not_called()
