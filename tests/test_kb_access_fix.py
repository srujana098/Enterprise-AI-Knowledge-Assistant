"""Offline tests for only the authorized policy changes; never call AWS."""
import copy
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import MagicMock, patch

SCRIPT=Path(__file__).resolve().parents[1]/"security"/"fix-v5-kb-access.py"

class KbFixTests(unittest.TestCase):
    def setUp(self):
        with patch.dict(sys.modules,{"boto3":MagicMock(),"botocore":MagicMock(),
                        "botocore.config":MagicMock(),"botocore.exceptions":MagicMock()}):
            self.ns=runpy.run_path(str(SCRIPT))
        self.account="123456789012"
        self.kb="arn:aws:bedrock:us-east-1:"+self.account+":knowledge-base/ABCDEFGHIJ"

    def test_trust_single_value_delta(self):
        old={"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"bedrock.amazonaws.com"},
             "Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":self.account},
             "ArnLike":{"AWS:SourceArn":self.kb.rsplit("/",1)[0]+"/*"}}}]}
        new=self.ns["trust_candidate"](old,self.account,self.kb)
        self.assertEqual(new["Statement"][0]["Condition"]["ArnLike"]["AWS:SourceArn"],self.kb)
        self.assertTrue(old["Statement"][0]["Condition"]["ArnLike"]["AWS:SourceArn"].endswith("*"))
        old["Statement"][0]["Principal"]={"AWS":"*"}
        with self.assertRaises(RuntimeError): self.ns["trust_candidate"](old,self.account,self.kb)

    def test_model_removes_only_marketplace(self):
        embed="arn:aws:bedrock:us-east-1::foundation-model/amazon.titan-embed-text-v2:0"
        keep={"Effect":"Allow","Action":"bedrock:InvokeModel","Resource":embed}
        remove={"Effect":"Allow","Action":sorted(self.ns["MARKET"]),"Resource":"*","Condition":{"StringEquals":{"aws:RequestedRegion":"us-east-1"}}}
        doc={"Version":"2012-10-17","Statement":[keep,remove]}
        new=self.ns["model_candidate"](doc,embed)
        self.assertEqual(new["Statement"],[keep])
        self.assertEqual(len(doc["Statement"]),2)
        with self.assertRaises(RuntimeError): self.ns["model_candidate"](doc,embed.replace("amazon.","cohere."))
        doc["Statement"][1]["Action"].append("iam:CreateUser")
        with self.assertRaises(RuntimeError): self.ns["model_candidate"](doc,embed)

    def test_cloudwatch_requires_exact_namespace(self):
        doc={"Statement":[{"Effect":"Allow","Action":"cloudwatch:PutMetricData","Resource":"*",
             "Condition":{"StringEquals":{"cloudwatch:namespace":"AWS/Bedrock/KnowledgeBases"}}}]}
        self.assertEqual(self.ns["metric_scope"](doc),["AWS/Bedrock/KnowledgeBases"])
        doc["Statement"][0]["Condition"]["StringEquals"]["cloudwatch:namespace"]="AWS/*"
        with self.assertRaises(RuntimeError): self.ns["metric_scope"](doc)

    def test_temp_key_policy_is_only_list_grants(self):
        doc={"Statement":[{"Sid":"Original","Effect":"Allow","Action":"kms:Sign"}]}
        lab="arn:aws:iam::123456789012:user/lab"
        new=self.ns["add_list_grants"](doc,lab)
        self.assertEqual(new["Statement"][:-1],doc["Statement"])
        self.assertEqual(new["Statement"][-1]["Action"],"kms:ListGrants")
        self.assertEqual(new["Statement"][-1]["Principal"],{"AWS":lab})
        with self.assertRaises(RuntimeError): self.ns["add_list_grants"](new,lab)

    def test_policy_validation_rejects_findings(self):
        analyzer=MagicMock()
        analyzer.validate_policy.return_value={"findings":[{"findingType":"WARNING","issueCode":"EXAMPLE"}]}
        with self.assertRaises(RuntimeError): self.ns["check_findings"](analyzer,{},"IDENTITY_POLICY")
        analyzer.validate_policy.return_value={"findings":[]}
        self.ns["check_findings"](analyzer,{},"IDENTITY_POLICY")

if __name__=="__main__": unittest.main()
