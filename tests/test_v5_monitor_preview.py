"""Offline tests; no calls to AWS. Use the previous actual template builders."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

SEC = Path(__file__).resolve().parents[1] / "security"
V5 = runpy.run_path(str(SEC / "prepare-v5-monitor.py"))
ORIG = runpy.run_path(str(SEC / "prepare-posture-monitor.py"))
FINAL = runpy.run_path(str(SEC / "prepare-final-posture.py"))
ACCOUNT = "123456789012"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/ProjectKB"
USER = f"arn:aws:iam::{ACCOUNT}:user/enterprise-ai-streamlit-deploy"
POLICY = f"arn:aws:iam::{ACCOUNT}:policy/EnterpriseAIStreamlitBedrockAccess"


def policy_sha(doc):
    return hashlib.sha256(V5["canonical"](doc)).hexdigest()


class FakeAWS(Exception):
    def __init__(self, code):
        self.response = {"Error": {"Code": code}}


class MonitorPreviewTests(unittest.TestCase):
    def setUp(self):
        self.docs = [{"key": f"support-documents/{i}.txt", "size": 5, "version_id": "null", "sha256": "0"*64}
                     for i in range(3)]
        self.original_cfg = {"account": ACCOUNT, "bucket": "example-private-source", "kb": "ABCDEFGHIJ",
                             "source": "ABCDEFGHIJ", "documents": self.docs, "guardrail": "abcdefgh1234",
                             "key_id": "example-key-id"}
        self.old, _, _ = ORIG["template"](self.original_cfg, f"arn:aws:sns:us-east-1:{ACCOUNT}:example")
        self.app = {"user_name": "enterprise-ai-streamlit-deploy", "user_arn": USER, "user_id": "example-user-id",
                    "policy_name": "EnterpriseAIStreamlitBedrockAccess", "policy_arn": POLICY, "policy_version": "v3",
                    "policy_sha256": V5["OLD_POLICY_PIN"],
                    "profile_arn": f"arn:aws:bedrock:us-east-1:{ACCOUNT}:inference-profile/example",
                    "models": ["approved-model"]}
        self.current, _ = FINAL["build_template"](self.old, self.app)
        self.trust = {"Statement": [{"Effect": "Allow"}]}
        self.policy_doc = {"Statement": [{"Effect": "Allow", "Action": "bedrock:InvokeModel"}]}
        self.kb_role = {"arn": ROLE, "id": "example-role-id", "trust_sha256": policy_sha(self.trust),
                        "managed": {f"arn:aws:iam::{ACCOUNT}:policy/KB{i}": policy_sha(self.policy_doc) for i in range(3)},
                        "inline": {"test": policy_sha(self.policy_doc)}}

    def test_only_two_resources_changed_no_new_wildcards(self):
        old_copy = copy.deepcopy(self.current)
        updated, new_policy = V5["build_candidate"](self.current, self.kb_role, V5["V5_POLICY_PIN"])
        self.assertEqual(self.current, old_copy)
        self.assertEqual(len(updated["Resources"]), 8)
        self.assertEqual({k for k in self.current["Resources"] if self.current["Resources"][k] != updated["Resources"][k]},
                         {"MonitorRole", "MonitorFunction"})
        self.assertEqual(new_policy["Statement"][:-4], self.current["Resources"]["MonitorRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"])
        for st in new_policy["Statement"][-4:]:
            for arn in st["Resource"] if isinstance(st["Resource"], list) else [st["Resource"]]:
                self.assertNotIn("*", arn)
        cfg = json.loads(updated["Resources"]["MonitorFunction"]["Properties"]["Environment"]["Variables"]["POSTURE_CONFIG"])
        self.assertNotIn("policy_version", cfg["app"])
        self.assertEqual(cfg["app"]["policy_sha256"], V5["V5_POLICY_PIN"])

    def test_unapproved_old_or_new_policy_and_wildcard_rejected(self):
        with self.assertRaises(RuntimeError):
            V5["build_candidate"](self.current, self.kb_role, "0"*64)
        role = copy.deepcopy(self.kb_role)
        role["arn"] = f"arn:aws:iam::{ACCOUNT}:role/*"
        with self.assertRaises(RuntimeError):
            V5["build_candidate"](self.current, role, V5["V5_POLICY_PIN"])

    def fake_extra(self):
        iam, s3, agent = MagicMock(), MagicMock(), MagicMock()
        s3.get_bucket_ownership_controls.return_value = {"OwnershipControls":{"Rules":[{"ObjectOwnership":"BucketOwnerEnforced"}]}}
        s3.get_bucket_policy.side_effect = FakeAWS("NoSuchBucketPolicy")
        agent.get_knowledge_base.return_value = {"knowledgeBase":{"roleArn":ROLE}}
        iam.get_role.return_value = {"Role":{"Arn":ROLE,"RoleId":"example-role-id","AssumeRolePolicyDocument":self.trust}}
        iam.list_attached_role_policies.return_value = {"AttachedPolicies":[{"PolicyArn":a} for a in self.kb_role["managed"]]}
        iam.list_role_policies.return_value = {"PolicyNames":["test"]}
        iam.get_role_policy.return_value = {"PolicyDocument":self.policy_doc}
        iam.get_policy.return_value = {"Policy":{"AttachmentCount":1,"DefaultVersionId":"v7"}}
        iam.get_policy_version.return_value = {"PolicyVersion":{"IsDefaultVersion":True,"VersionId":"v7","Document":self.policy_doc}}
        iam.list_access_keys.return_value = {"AccessKeyMetadata":[{"Status":"Active"}]}
        ns = {"cfg":{"kb_role":self.kb_role,"kb":"example"},"user_name":"example","iam":iam,
              "s3":s3,"agent":agent,"common":{"Bucket":"example","ExpectedBucketOwner":ACCOUNT},
              "hashlib":hashlib,"json":json}
        def evaluate():
            checks = {}
            def test(label, fn):
                try:
                    checks[label] = bool(fn())
                except Exception:
                    checks[label] = False
            ns["test"] = test
            exec("def extra():\n" + V5["EXTRA"] + "\nextra()", ns)
            return checks
        return iam, s3, agent, evaluate

    def test_extra_checks_healthy_then_deny_bucket_policy(self):
        _, s3, _, evaluate = self.fake_extra()
        self.assertEqual(evaluate(), {k: True for k in V5["EXTRA_CHECKS"]})
        s3.get_bucket_policy.side_effect = FakeAWS("AccessDenied")
        self.assertFalse(evaluate()["S3_NO_BUCKET_POLICY"])
        s3.get_bucket_policy.side_effect = None
        self.assertFalse(evaluate()["S3_NO_BUCKET_POLICY"])
        s3.get_bucket_ownership_controls.return_value = {"OwnershipControls":{"Rules":[{"ObjectOwnership":"ObjectWriter"}]}}
        self.assertFalse(evaluate()["S3_OWNER_ENFORCED"])

    def test_extra_checks_reject_iam_drift_and_keys(self):
        iam, _, agent, evaluate = self.fake_extra()
        iam.list_access_keys.return_value["AccessKeyMetadata"].append({"Status":"Active"})
        self.assertFalse(evaluate()["APP_ACTIVE_KEY_COUNT"])
        iam.get_policy_version.return_value["PolicyVersion"]["Document"] = {"Statement":[]}
        self.assertFalse(evaluate()["KB_ROLE_POLICIES"])
        agent.get_knowledge_base.return_value["knowledgeBase"]["roleArn"] = "different"
        self.assertFalse(evaluate()["KB_ROLE_TRUST"])

    def test_derive_hardened_role_from_original_baseline(self):
        with patch.dict(sys.modules, {"boto3": MagicMock(), "botocore": MagicMock(),
                         "botocore.config": MagicMock(), "botocore.exceptions": MagicMock()}):
            fix = SimpleNamespace(**runpy.run_path(str(SEC / "fix-v5-kb-access.py")))
        kb_arn = f"arn:aws:bedrock:us-east-1:{ACCOUNT}:knowledge-base/ABCDEFGHIJ"
        old_trust = {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                     "Principal":{"Service":"bedrock.amazonaws.com"},"Action":"sts:AssumeRole",
                     "Condition":{"StringEquals":{"aws:SourceAccount":ACCOUNT},
                     "ArnLike":{"AWS:SourceArn":kb_arn.rsplit("/",1)[0]+"/*"}}}]}
        trust = fix.trust_candidate(old_trust, ACCOUNT, kb_arn)
        embed = "arn:aws:bedrock:us-east-1::foundation-model/amazon.titan-embed-text-v2:0"
        embedding = {"Effect":"Allow","Action":"bedrock:InvokeModel","Resource":embed}
        marketplace = {"Effect":"Allow","Action":sorted(fix.MARKET),"Resource":"*"}
        metric = {"Effect":"Allow","Action":"cloudwatch:PutMetricData","Resource":"*",
                  "Condition":{"StringEquals":{"cloudwatch:namespace":"AWS/Bedrock/KnowledgeBases"}}}
        managed = [{"type":"managed","arn":a,"document":{"Statement":[embedding,marketplace] if i == 0 else [embedding]}}
                   for i,a in enumerate(self.kb_role["managed"])]
        base = {"account":ACCOUNT,"role_arn":ROLE,"trust":old_trust,
                "identity_policies":managed+[{"type":"inline","name":"test","document":{"Statement":[metric]}}]}
        kb = {"status":"ACTIVE","roleArn":ROLE,"knowledgeBaseArn":kb_arn,
              "knowledgeBaseConfiguration":{"vectorKnowledgeBaseConfiguration":{"embeddingModelArn":embed}}}
        role = {"Arn":ROLE,"RoleId":"example-role-id","AssumeRolePolicyDocument":trust}
        result = V5["kb_expected"](base,kb,role,fix,ACCOUNT)
        self.assertEqual(result["managed"][managed[0]["arn"]], policy_sha({"Statement":[embedding]}))
        self.assertEqual(result["trust_sha256"], policy_sha(trust))
        role["AssumeRolePolicyDocument"] = old_trust
        with self.assertRaises(RuntimeError):
            V5["kb_expected"](base,kb,role,fix,ACCOUNT)
        role["AssumeRolePolicyDocument"] = trust
        role["PermissionsBoundary"] = {"PermissionsBoundaryArn":"unexpected"}
        with self.assertRaises(RuntimeError):
            V5["kb_expected"](base,kb,role,fix,ACCOUNT)

    def test_exact_pre_activation_mismatch_only(self):
        checks = sorted(V5["CHECKS"])
        V5["expected_evaluation"](checks, ["APP_POLICY_DOCUMENT"])
        for failed in ([], ["S3_OWNER_ENFORCED"], ["APP_POLICY_DOCUMENT", "KB_ROLE_TRUST"]):
            with self.assertRaises(RuntimeError):
                V5["expected_evaluation"](checks, failed)
        with self.assertRaises(RuntimeError):
            V5["expected_evaluation"](checks[:-1], ["APP_POLICY_DOCUMENT"])

if __name__ == "__main__":
    unittest.main()
