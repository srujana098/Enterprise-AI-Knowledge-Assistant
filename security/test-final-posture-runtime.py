#!/usr/bin/env python3
"""Stage 6.4c: test the installed 16-check monitor and verify a real scheduled run."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from datetime import datetime, timezone, timedelta

INSTALL_PIN = "7079d6206efc0f70a4745d4cfd4c6c8c676d8ffe7f47fdab9e548ab1d49cbf87"
REGION = "us-east-1"
PROJECT = "EnterpriseAIKnowledgeAssistant"
NAMESPACE = "EnterpriseAI/SecurityPosture"
METRIC = "PostureHealthy"
CHECKS = {"S3_PUBLIC_ACCESS","S3_ENCRYPTION","S3_VERSIONING","S3_SOURCE_INVENTORY",
          "DOCUMENT_1","DOCUMENT_2","DOCUMENT_3","KNOWLEDGE_BASE","KNOWLEDGE_SOURCE",
          "GUARDRAIL_VERSION","RAW_LOGGING_OFF","SIGNING_KEY_ALIAS","APP_IDENTITY",
          "APP_PERMISSION_ATTACHMENTS","APP_POLICY_DOCUMENT","INFERENCE_PROFILE"}
IST = timezone(timedelta(hours=5,minutes=30))


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def load_install():
    path = Path.home() / "execute-final-posture-changeset.py"
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid()
            and 0 < path.stat().st_size <= 60000, "Verified installation script missing.")
    raw = path.read_bytes()
    require(sha(raw) == INSTALL_PIN, "Verified installation script digest differs.")
    ns = {"__name__":"verified_install"}
    exec(compile(raw,path.name,"exec"),ns)
    return ns


def expected(mode):
    require(mode in ("manual","test-failure","scheduled"),"Unexpected test mode.")
    return {"project":PROJECT,"status":"FAIL" if mode=="test-failure" else "PASS",
            "checks":16,"failed_checks":["SIMULATED_FAILURE"] if mode=="test-failure" else [],"mode":mode}


def invoke(c, function, mode):
    result = c.invoke(FunctionName=function,InvocationType="RequestResponse",
                      Payload=json.dumps({"mode":mode}).encode())
    payload = result["Payload"]
    try:
        raw = payload.read(4097)
    finally:
        payload.close()
    require(result.get("StatusCode")==200 and not result.get("FunctionError")
            and result.get("ExecutedVersion")=="$LATEST" and 0 < len(raw) <=4096,
            "Lambda invocation failed or response was incomplete.")
    body = json.loads(raw)
    if body != expected(mode):
        failed = body.get("failed_checks",[]) if isinstance(body,dict) else []
        print("Known failed check labels:", ", ".join(x for x in failed if isinstance(x,str) and x in CHECKS)
              or "unexpected result",flush=True)
        raise RuntimeError("Lambda did not return the exact expected result.")
    print("Manual invocation: 16/16 healthy checks; PASS." if mode=="manual"
          else "Simulated unsafe result: expected FAIL; no failure metric requested.",flush=True)
    return body


def healthy_window(cw,start_ms,end_ms,exact_samples=None):
    start = start_ms//60000*60
    end = (end_ms//60000+1)*60
    points = cw.get_metric_statistics(Namespace=NAMESPACE,MetricName=METRIC,
                Dimensions=[{"Name":"Project","Value":PROJECT}],StartTime=datetime.fromtimestamp(start,timezone.utc),
                EndTime=datetime.fromtimestamp(end,timezone.utc),Period=60,
                Statistics=["Minimum","Maximum","SampleCount"],Unit="Count")["Datapoints"]
    if not points: return False
    require(all(p["Minimum"]==1 and p["Maximum"]==1 for p in points),"Unhealthy metric observed in test window.")
    if exact_samples is not None:
        require(sum(p["SampleCount"] for p in points)==exact_samples,"Unexpected metric sample count; inspect evidence.")
    return True


def events(logs,name,start_ms,end_ms,pattern):
    output = []
    for n,page in enumerate(logs.get_paginator("filter_log_events").paginate(logGroupName=name,
                startTime=start_ms,endTime=end_ms,filterPattern=pattern),1):
        require(n<=10,"Log readback exceeds the bounded review.")
        for event in page.get("events",[]):
            # Parse only the safe project status records; never print raw log content.
            output.append((event["timestamp"],json.loads(event["message"])))
            require(len(output)<=100,"Too many project status records in the review window.")
    return output


def manual_readback(cw,logs,name,receipt):
    start,end = receipt["started_ms"],receipt["finished_ms"]
    found = [body for _,body in events(logs,name,max(0,start-2000),end+15000,
                '{ $.project = "EnterpriseAIKnowledgeAssistant" }')]
    require(len(found)<=2 and all(body in (expected("manual"),expected("test-failure")) for body in found),
            "Unexpected status log in isolated test window.")
    log_ok = expected("manual") in found and expected("test-failure") in found
    metric_ok = healthy_window(cw,start,end,1)
    return log_ok and metric_ok


def scheduled_readback(cw,logs,props,start_ms):
    name = props["MonitorLogGroup"]["LogGroupName"]
    group = props["ScheduleGroup"]["Name"]
    now = int(time.time()*1000)
    rows = events(logs,name,start_ms,now,'{ $.project = "EnterpriseAIKnowledgeAssistant" && $.mode = "scheduled" }')
    require(all(body==expected("scheduled") for _,body in rows),"A scheduled run reported an unhealthy or unexpected result.")
    if not rows:
        print("No completed post-test scheduled run yet.",flush=True)
        return None
    stamp = max(t for t,_ in rows)
    start = max(start_ms//60000*60,stamp//60000*60-120)
    end = stamp//60000*60+60
    attempts = cw.get_metric_statistics(Namespace="AWS/Scheduler",MetricName="InvocationAttemptCount",
               Dimensions=[{"Name":"ScheduleGroup","Value":group}],StartTime=datetime.fromtimestamp(start,timezone.utc),
               EndTime=datetime.fromtimestamp(end,timezone.utc),Period=60,Statistics=["Sum"])["Datapoints"]
    if not (sum(x["Sum"] for x in attempts)>=1 and healthy_window(cw,start*1000,stamp)):
        print("Healthy scheduled log found; waiting for Scheduler and CloudWatch metrics.",flush=True)
        return None
    return stamp


def safe_time(now):
    # Existing cron(15 * * * ? *) is in UTC. Keep the two synchronous tests
    # outside its invocation window, including delivery delay and runtime.
    return not 10 <= (int(now)//60)%60 <= 19


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old-plan",required=True)
    parser.add_argument("--old-plan-sha256",required=True)
    parser.add_argument("--plan",required=True)
    parser.add_argument("--plan-sha256",required=True)
    parser.add_argument("--receipt-sha256",required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run-tests",action="store_true")
    mode.add_argument("--readback-only",action="store_true")
    mode.add_argument("--check-scheduled-run",action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    require(all(re.fullmatch(r"[a-f0-9]{64}",x) for x in
                (args.old_plan_sha256,args.plan_sha256,args.receipt_sha256)),"Invalid fingerprint.")
    install = load_install()
    r = install["load_review"]()
    p = r["load_preview"]()
    a = p["load_script"]("activate-posture-alerts.py",p["ALERT_SHA"])
    s = a["load_schedule"]()
    d = s["load_script"]("deploy-posture-monitor.py",s["DEPLOY_SHA"])
    ident = d["aws"]("sts","get-caller-identity")
    account = ident["Account"]
    require(re.fullmatch(r"[0-9]{12}",account) and ident["Arn"]==f"arn:aws:iam::{account}:user/srujana-bedrock-lab",
            "Use the approved project lab identity.")
    _,old,_,topic = d["load_plan"](Path(args.old_plan).expanduser(),args.old_plan_sha256,account)
    path = Path(args.plan).expanduser()
    _,candidate,record = r["checked_plan"](path,args.plan_sha256,old,args.old_plan_sha256,p)
    receipt_raw = r["private_read"](path.parent/"change-set-receipt.json",8192)
    require(sha(receipt_raw)==args.receipt_sha256,"Approved change set receipt fingerprint differs.")
    receipt = json.loads(receipt_raw)
    install["verify_receipt"](receipt,args.plan_sha256,args.old_plan_sha256,record,account,d["stack_info"]()["StackId"])
    proof = json.loads(r["private_read"](path.parent/"execution-verified.json",8192))
    require(proof["installed"] is True and proof["receipt_sha256"]==args.receipt_sha256
            and proof["candidate_sha256"]==args.plan_sha256 and proof["resource_sha256"]==record["resource_sha256"],
            "Installed monitor receipt differs.")
    import boto3
    from botocore.config import Config
    sess = boto3.Session()
    def client(service):
        return sess.client(service,region_name=REGION,config=Config(connect_timeout=5,read_timeout=90,
                            retries={"mode":"standard","total_max_attempts":3}))
    d["check_topic"](topic,account)
    props,alarm = a["verify_enabled"](d,s,candidate,account,record)
    require(alarm["StateValue"]=="OK","Monitoring alarm is not healthy.")
    install["verify_monitor"](client,props,account)
    app = json.loads(props["MonitorFunction"]["Environment"]["Variables"]["POSTURE_CONFIG"])["app"]
    install["verify_app"](client,app)
    require(props["MonitorSchedule"]["ScheduleExpression"]=="cron(15 * * * ? *)"
            and props["MonitorSchedule"]["ScheduleExpressionTimezone"]=="UTC","Unexpected schedule timing.")
    folder=path.parent
    marker=folder/"runtime-test-attempt.json"
    manual=folder/"runtime-test-receipt.json"
    verified=folder/"runtime-test-verified.json"
    cw,logs=client("cloudwatch"),client("logs")
    if args.run_tests:
        require(not any(x.exists() or x.is_symlink() for x in (marker,manual,verified)),
                "A runtime test attempt exists; use --readback-only or diagnose without repeating.")
        require(safe_time(time.time()),"Too close to the hourly schedule. Wait until after minute 20 UTC (50 IST).")
        start=int(time.time()*1000)
        install["save_once"](marker,{"plan_sha256":args.plan_sha256,"started_ms":start})
        # No automatic retry of either synchronous test invocation.
        lam=sess.client("lambda",region_name=REGION,config=Config(connect_timeout=5,read_timeout=90,
                        retries={"mode":"standard","total_max_attempts":1}))
        normal=invoke(lam,props["MonitorFunction"]["FunctionName"],"manual")
        simulation=invoke(lam,props["MonitorFunction"]["FunctionName"],"test-failure")
        end=int(time.time()*1000)
        run={"plan_sha256":args.plan_sha256,"started_ms":start,"finished_ms":end,
             "normal":normal,"simulation":simulation}
        install["save_once"](manual,run)
    else:
        run=json.loads(r["private_read"](manual,8192))
    mark=json.loads(r["private_read"](marker,8192))
    require(run["plan_sha256"]==mark["plan_sha256"]==args.plan_sha256
            and run["started_ms"]==mark["started_ms"] and proof["requested_ms"]<=run["started_ms"]<=run["finished_ms"]<=int(time.time()*1000)
            and run["normal"]==expected("manual") and run["simulation"]==expected("test-failure"),"Private runtime test evidence differs.")
    if args.check_scheduled_run:
        require(json.loads(r["private_read"](verified,8192))==run,"Verified manual result differs.")
        stamp=scheduled_readback(cw,logs,props,run["finished_ms"])
        if stamp is None:
            print("Wait for the next hourly check at minute 45 IST, then use --check-scheduled-run again.",flush=True)
            return 2
        _,alarm=a["verify_enabled"](d,s,candidate,account,record)
        require(alarm["StateValue"]=="OK","Alarm state is not OK after scheduled run.")
        print("EventBridge Scheduler invocation attempt: verified.",flush=True)
        print("Real scheduled Lambda invocation: 16/16 healthy checks.",flush=True)
        print("CloudWatch healthy metric and exact safe scheduled log: verified.",flush=True)
        print("Observed scheduled log time:",datetime.fromtimestamp(stamp/1000,IST).strftime("%d %b %Y, %I:%M:%S %p IST"),flush=True)
        result={"plan_sha256":args.plan_sha256,"observed_scheduled_ms":stamp,"checks":16}
        proof_path=folder/"scheduled-test-verified.json"
        if not (proof_path.exists() or proof_path.is_symlink()):
            install["save_once"](proof_path,result)
        else:
            old_proof=json.loads(r["private_read"](proof_path,8192))
            require(old_proof["plan_sha256"]==args.plan_sha256 and old_proof["checks"]==16
                    and run["finished_ms"]<=old_proof["observed_scheduled_ms"]<=stamp,"Existing scheduled proof differs.")
        print("Stage 6.4c scheduled test: PASS. Existing automation and alerts remain enabled.",flush=True)
        return 0
    for attempt in range(17):
        if manual_readback(cw,logs,props["MonitorLogGroup"]["LogGroupName"],run):
            break
        if attempt<16:
            print("Waiting for the two safe log records and one healthy metric...",flush=True)
            time.sleep(15)
    else:
        print("CloudWatch evidence pending; use --readback-only. Do not repeat invocations.",flush=True)
        return 2
    _,alarm=a["verify_enabled"](d,s,candidate,account,record)
    require(alarm["StateValue"]=="OK","Alarm state is not OK after manual tests.")
    if verified.exists() or verified.is_symlink():
        require(json.loads(r["private_read"](verified,8192))==run,"Existing verified runtime receipt differs.")
    else:
        install["save_once"](verified,run)
    print("CloudWatch: both exact safe log records and one healthy metric sample verified.",flush=True)
    print("Stage 6.4c manual tests: PASS. No security settings changed; no synthetic failure metric published.",flush=True)
    print("Next: verify a real hourly scheduled run (minute 45 IST) using --check-scheduled-run.",flush=True)
    return 0


if __name__=="__main__":
    try:
        sys.exit(main())
    except (Exception,KeyboardInterrupt) as exc:
        print("STOP:",str(exc) if type(exc) is RuntimeError else "AWS or local verification failed; do not blindly repeat invocations.",
              file=sys.stderr)
        sys.exit(1)
