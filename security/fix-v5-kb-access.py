#!/usr/bin/env python3
"""Preview or apply a narrow KB trust/model permission change and a temporary KMS grant audit."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import types

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

CORE_PIN = "5b01ec3686286bfdf1ba6282d67478cccb89a4e0f0a80dff6297d906b75e617e"
REVIEW_PIN = "edf2445177f254985d11abb45024da9e8f83f1d8c7e415414fb1749a883de6b9"
CONFIG_PIN = "c59222e96d0e4b6ff0c048508fc09eb19fa2b02bd8d2c5e88af686c1c47098de"
REGION = "us-east-1"
KEY_ALIAS = "alias/enterprise-ai-document-integrity"
MARKET = {"aws-marketplace:Subscribe","aws-marketplace:ViewSubscriptions","aws-marketplace:Unsubscribe"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def pinned(path, pin, private=False):
    if private:
        require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
                and not path.stat().st_mode & 0o077 and 0 < path.stat().st_size <= 100000,
                "Expected protected local file")
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == pin, "Fingerprint mismatch")
    return raw


def as_list(v):
    if isinstance(v,str):
        return [v]
    require(isinstance(v,list) and all(isinstance(x,str) for x in v),"Invalid policy field")
    return v


def canon(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"))


def trust_candidate(old, account, kb_arn):
    new = copy.deepcopy(old)
    rows = new["Statement"]
    require(isinstance(rows,list) and len(rows)==1,"Unexpected trust statements")
    r=rows[0]
    require(set(r)<= {"Sid","Effect","Principal","Action","Condition"} and r["Effect"]=="Allow"
            and r["Principal"]=={"Service":"bedrock.amazonaws.com"}
            and as_list(r["Action"])==["sts:AssumeRole"],"Unexpected trust principal/actions")
    c=r["Condition"]
    require(set(c)=={"StringEquals","ArnLike"},"Unexpected trust conditions")
    eq=c["StringEquals"]
    like=c["ArnLike"]
    require(len(eq)==len(like)==1 and next(iter(eq)).lower()=="aws:sourceaccount"
            and as_list(next(iter(eq.values())))==[account]
            and next(iter(like)).lower()=="aws:sourcearn"
            and as_list(next(iter(like.values())))==[kb_arn.rsplit("/",1)[0]+"/*"],"Trust scope changed")
    k=next(iter(like))
    like[k]=[kb_arn] if isinstance(like[k],list) else kb_arn
    return new


def model_candidate(doc, embed):
    require(embed.startswith(f"arn:aws:bedrock:{REGION}::foundation-model/amazon."),
            "Embedding model is not confirmed Amazon; do not remove Marketplace access")
    rows=doc["Statement"]
    require(isinstance(rows,list) and len(rows)==2,"Unexpected model policy")
    keep=[]
    removed=0
    for r in rows:
        require(r["Effect"]=="Allow" and set(r)<= {"Sid","Effect","Action","Resource","Condition"},
                "Unexpected model statement")
        a=set(as_list(r["Action"]))
        if a==MARKET:
            require(as_list(r["Resource"])==["*"],"Marketplace scope changed")
            removed+=1
        elif a=={"bedrock:InvokeModel"}:
            require(as_list(r["Resource"])==[embed],"Embedding permission changed")
            keep.append(copy.deepcopy(r))
        else:
            raise RuntimeError("Unexpected model policy action")
    require(removed==1 and len(keep)==1,"Unexpected model policy shape")
    new=copy.deepcopy(doc)
    new["Statement"]=keep
    return new


def metric_scope(doc):
    rows=doc["Statement"]
    require(isinstance(rows,list) and len(rows)==1,"Unexpected CloudWatch policy")
    r=rows[0]
    require(r["Effect"]=="Allow" and set(as_list(r["Action"]))=={"cloudwatch:PutMetricData"}
            and as_list(r["Resource"])==["*"] and set(r)<= {"Sid","Effect","Action","Resource","Condition"},
            "Unexpected CloudWatch actions")
    c=r.get("Condition",{})
    approved={"AWS/Bedrock","AWS/Bedrock/KnowledgeBases"}
    require(isinstance(c,dict) and len(c)>0,"CloudWatch namespace not restricted")
    match=[]
    for op,fields in c.items():
        if op not in ("StringEquals","StringLike"):
            continue
        for k,v in fields.items():
            if k.lower()=="cloudwatch:namespace":
                items=as_list(v)
                if op in ("StringEquals","StringLike") and items and set(items)<=approved:
                    match.extend(items)
    require(bool(match),"CloudWatch namespace requires separate review")
    return sorted(set(match))


def add_list_grants(doc, lab):
    require(not any(r.get("Sid")=="TemporaryLabGrantInventory" for r in doc["Statement"]),
            "Temporary grant audit already exists")
    new=copy.deepcopy(doc)
    new["Statement"].append({"Sid":"TemporaryLabGrantInventory","Effect":"Allow",
                             "Principal":{"AWS":lab},"Action":"kms:ListGrants","Resource":"*"})
    return new


def check_findings(client, doc, kind, resource_type=None):
    kwargs={"policyDocument":canon(doc),"policyType":kind}
    if resource_type:
        kwargs["validatePolicyResourceType"]=resource_type
    seen=set()
    findings=[]
    for _ in range(100):
        result=client.validate_policy(**kwargs)
        findings.extend(result["findings"])
        token=result.get("nextToken")
        if not token:
            break
        require(token not in seen,"Repeated policy validation token")
        seen.add(token)
        kwargs["nextToken"]=token
    else:
        raise RuntimeError("Incomplete policy validation")
    print(f"{kind} candidate findings: {len(findings)}",flush=True)
    for f in findings:
        print("  Finding:",f.get("findingType","unknown"),f.get("issueCode","unknown"),flush=True)
    require(not findings,"Candidate policy requires review")


def await_match(read, expected, attempts=12):
    for i in range(attempts):
        if read()==expected:
            return
        if i+1<attempts:
            time.sleep(3)
    raise RuntimeError("Readback did not match")


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--core",type=Path,required=True)
    p.add_argument("--review",type=Path,required=True)
    p.add_argument("--plan-dir",type=Path,required=True)
    p.add_argument("--baseline",type=Path,required=True)
    p.add_argument("--baseline-sha256",required=True)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preview",action="store_true")
    mode.add_argument("--apply-approved",action="store_true")
    args=p.parse_args()
    helper={"__name__":"approved_review"}
    exec(compile(pinned(args.review,REVIEW_PIN),"review.py","exec"),helper)
    core=types.ModuleType("v5kbcore")
    sys.modules[core.__name__]=core
    exec(compile(pinned(args.core,CORE_PIN),"secure_rag.py","exec"),core.__dict__)
    values={}
    for line in pinned(args.plan_dir/"app-security-secrets.toml",CONFIG_PIN,True).decode().splitlines():
        if not line.strip() or line.lstrip().startswith("#"): continue
        key,sep,val=line.partition("=")
        require(sep and key.strip() not in values,"Invalid private configuration")
        values[key.strip()]=json.loads(val.strip())
    settings=core.verify_settings(values)
    base=json.loads(pinned(args.baseline,args.baseline_sha256,True))
    account=settings.manifest["account"]
    lab=f"arn:aws:iam::{account}:user/srujana-bedrock-lab"
    require(base["account"]==account,"Wrong baseline account")
    s=boto3.Session(region_name=REGION)
    # No automatic retries on mutations or the one approved retrieval call.
    config=Config(connect_timeout=5,read_timeout=45,retries={"total_max_attempts":1})
    def client(name): return s.client(name,config=config)
    require(client("sts").get_caller_identity()["Arn"]==lab,"Use project lab user")
    iam,kms,agent=client("iam"),client("kms"),client("bedrock-agent")
    kb=agent.get_knowledge_base(knowledgeBaseId=settings.kb_id)["knowledgeBase"]
    kb_arn=f"arn:aws:bedrock:{REGION}:{account}:knowledge-base/{settings.kb_id}"
    role_arn=kb["roleArn"]
    require(kb["knowledgeBaseArn"]==kb_arn and kb["status"]=="ACTIVE"
            and role_arn==base["role_arn"] and role_arn.startswith(f"arn:aws:iam::{account}:role/"),"KB or role changed")
    role_name=role_arn.rsplit("/",1)[1]
    def read_trust(): return iam.get_role(RoleName=role_name)["Role"]["AssumeRolePolicyDocument"]
    require(read_trust()==base["trust"],"Role trust drift")
    new_trust=trust_candidate(base["trust"],account,kb_arn)
    # Check this role is used by only the project Knowledge Base in its allowed region.
    uses=[]
    count=0
    token=None
    seen=set()
    for _ in range(100):
        page=agent.list_knowledge_bases(**({"nextToken":token} if token else {}))
        for summary in page["knowledgeBaseSummaries"]:
            count+=1
            require(count<=100,"Knowledge Base inventory too large")
            item=agent.get_knowledge_base(knowledgeBaseId=summary["knowledgeBaseId"])["knowledgeBase"]
            if item["roleArn"]==role_arn: uses.append(item["knowledgeBaseId"])
        token=page.get("nextToken")
        if not token: break
        require(isinstance(token,str) and token not in seen,"Incomplete Knowledge Base inventory")
        seen.add(token)
    else: raise RuntimeError("Knowledge Base inventory limit exceeded")
    require(uses==[settings.kb_id],"Role used by other Knowledge Bases or inventory changed")
    collect=helper["collect"]
    inline=collect(iam.list_role_policies,"PolicyNames","IsTruncated","Marker",RoleName=role_name)
    managed=collect(iam.list_attached_role_policies,"AttachedPolicies","IsTruncated","Marker",RoleName=role_name)
    old_inline=[x for x in base["identity_policies"] if x["type"]=="inline"]
    old_managed=[x for x in base["identity_policies"] if x["type"]=="managed"]
    require(len(inline)==len(old_inline)==1 and len(managed)==len(old_managed)==3
            and set(inline)=={x["name"] for x in old_inline}
            and {x["PolicyArn"] for x in managed}=={x["arn"] for x in old_managed},"Role policy attachments changed")
    require(iam.get_role_policy(RoleName=role_name,PolicyName=inline[0])["PolicyDocument"]==old_inline[0]["document"],
            "Inline policy changed")
    namespaces=metric_scope(old_inline[0]["document"])
    print("CloudWatch metrics restricted to:",", ".join(namespaces),"; retained.",flush=True)
    model=None
    for x in old_managed:
        info=iam.get_policy(PolicyArn=x["arn"])["Policy"]
        require(info["AttachmentCount"]==1 and info["DefaultVersionId"]==x["version"],"Managed policy changed or shared")
        require(iam.get_policy_version(PolicyArn=x["arn"],VersionId=x["version"])["PolicyVersion"]["Document"]==x["document"],
                "Managed policy document drift")
        if any(set(as_list(r["Action"]))==MARKET for r in x["document"]["Statement"]):
            require(model is None,"Multiple Marketplace policies")
            model=x
    require(model is not None,"Marketplace statement not found")
    embed=kb["knowledgeBaseConfiguration"]["vectorKnowledgeBaseConfiguration"]["embeddingModelArn"]
    candidate=model_candidate(model["document"],embed)
    print("Embedding model provider verified: Amazon; retain invocation only.",flush=True)
    arn=model["arn"]
    version=model["version"]
    versions=iam.list_policy_versions(PolicyArn=arn)
    require(not versions.get("IsTruncated") and len(versions["Versions"])<5,"No safe managed policy version slot")
    check_findings(client("accessanalyzer"),new_trust,"RESOURCE_POLICY","AWS::IAM::AssumeRolePolicyDocument")
    check_findings(client("accessanalyzer"),candidate,"IDENTITY_POLICY")
    meta=kms.describe_key(KeyId=KEY_ALIAS)["KeyMetadata"]
    key_id=meta["KeyId"]
    require(key_id==base["key_id"] and meta["AWSAccountId"]==account and meta["KeyState"]=="Enabled" and meta["KeyUsage"]=="SIGN_VERIFY","Signing key changed")
    pub=kms.get_public_key(KeyId=key_id)["PublicKey"]
    require(hashlib.sha256(pub).hexdigest()==values["APP_INTEGRITY_PUBLIC_KEY_SHA256"],"Signing key fingerprint changed")
    def read_key(): return json.loads(kms.get_key_policy(KeyId=key_id,PolicyName="default")["Policy"])
    original=base["key_policy"]
    normalize=helper["normalized"]
    require(normalize(read_key())==normalize(original)==normalize(helper["key_policy"](account)),"Key policy drift")
    audit_key=add_list_grants(original,lab)
    print("Plan: exact KB trust; remove one Marketplace statement; temporary KMS ListGrants; restore exact KMS policy.",flush=True)
    print("No source, vector, app IAM, monitor or application edits.",flush=True)
    if not args.apply_approved:
        print("Preview PASS. No AWS configuration changes or retrieval calls.",flush=True)
        return
    # A key-policy write may complete even if its response fails. Restore only
    # when the observed policy is ours; never overwrite unrelated concurrent edits.
    grant_count=None
    try:
        kms.put_key_policy(KeyId=key_id,PolicyName="default",Policy=canon(audit_key),BypassPolicyLockoutSafetyCheck=False)
        await_match(lambda:normalize(read_key()),normalize(audit_key))
        for attempt in range(12):
            try:
                grant_count=len(collect(kms.list_grants,"Grants","Truncated","NextMarker",KeyId=key_id))
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in {"AccessDenied","AccessDeniedException"} or attempt==11: raise
                time.sleep(3)
        print("Signing key grants inspected:",grant_count,flush=True)
    finally:
        observed=normalize(read_key())
        if observed in (normalize(audit_key),normalize(original)):
            kms.put_key_policy(KeyId=key_id,PolicyName="default",Policy=canon(original),BypassPolicyLockoutSafetyCheck=False)
        else:
            raise RuntimeError("Unexpected KMS policy; manual recovery needed")
        await_match(lambda:normalize(read_key()),normalize(original))
        print("Original signing key policy restored and verified.",flush=True)
    require(grant_count==0,"Unexpected or incomplete KMS grant inventory; stop before IAM changes")
    require(read_trust()==base["trust"] and iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]==version,
            "IAM baseline changed before apply")
    # Create replacement version inactive first; preserve old versions for rollback.
    new_version=iam.create_policy_version(PolicyArn=arn,PolicyDocument=canon(candidate),SetAsDefault=False)["PolicyVersion"]["VersionId"]
    await_match(lambda:iam.get_policy_version(PolicyArn=arn,VersionId=new_version)["PolicyVersion"]["Document"],candidate)
    def active_version(): return iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
    try:
        iam.update_assume_role_policy(RoleName=role_name,PolicyDocument=canon(new_trust))
        await_match(read_trust,new_trust)
        iam.set_default_policy_version(PolicyArn=arn,VersionId=new_version)
        await_match(active_version,new_version)
        print("Exact trust and narrowed model policy installed; waiting for IAM propagation.",flush=True)
        time.sleep(25)
        # Exactly one retrieval-only call, no generation or document writes.
        result=client("bedrock-agent-runtime").retrieve(knowledgeBaseId=settings.kb_id,
            retrievalQuery={"text":"How do I troubleshoot an S3 Access Denied error?"},
            retrievalConfiguration={"vectorSearchConfiguration":{"numberOfResults":3}})
        source={"s3://"+settings.manifest["bucket"]+"/"+e["key"] for e in settings.manifest["documents"]
                if e["key"].endswith("02-s3-access-denied.txt")}
        require(any(x.get("location",{}).get("s3Location",{}).get("uri") in source
                    and bool(x.get("content",{}).get("text")) for x in result["retrievalResults"]),
                "Retrieval-only smoke test did not find expected source")
        require(read_trust()==new_trust and active_version()==new_version,"Post-change IAM drift")
        print("Retrieval-only smoke test: PASS (approved source; no model generation).",flush=True)
        print("Targeted KB role hardening: PASS. Original managed policy version retained.",flush=True)
    except BaseException:
        # If our updates are observed, roll back. Do not overwrite unexpected changes.
        observed=active_version()
        if observed in (new_version,version): iam.set_default_policy_version(PolicyArn=arn,VersionId=version)
        else: raise RuntimeError("Unexpected active policy; manual rollback required")
        observed=read_trust()
        if observed in (new_trust,base["trust"]): iam.update_assume_role_policy(RoleName=role_name,PolicyDocument=canon(base["trust"]))
        else: raise RuntimeError("Unexpected role trust; manual rollback required")
        await_match(active_version,version)
        await_match(read_trust,base["trust"])
        print("Original IAM trust and policy version restored.",flush=True)
        raise


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print("STOP:",type(exc).__name__ if not isinstance(exc,RuntimeError) else str(exc))
        sys.exit(1)
