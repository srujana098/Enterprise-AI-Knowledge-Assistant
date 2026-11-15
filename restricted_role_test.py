"""Read-only Bedrock RAG generation smoke test under the restricted IAM role."""

import boto3
from botocore.exceptions import BotoCoreError, ClientError

REGION = "us-east-1"
KNOWLEDGE_BASE_ID = "RHNVCPAZV0"
MODEL_ARN = (
    "arn:aws:bedrock:us-east-1:516807979396:inference-profile/"
    "us.amazon.nova-micro-v1:0"
)

try:
    session = boto3.Session(
        profile_name="bedrock-chatbot-test",
        region_name=REGION,
    )
    runtime = session.client("bedrock-agent-runtime")
    result = runtime.retrieve_and_generate(
        input={"text": "How can I troubleshoot a CloudWatch alarm stuck in ALARM state?"},
        retrieveAndGenerateConfiguration={
            "type": "KNOWLEDGE_BASE",
            "knowledgeBaseConfiguration": {
                "knowledgeBaseId": KNOWLEDGE_BASE_ID,
                "modelArn": MODEL_ARN,
            },
        },
    )
    answer = result.get("output", {}).get("text", "")
    print("Restricted-role RAG generation: SUCCESS")
    print("Answer preview:", answer[:250] if answer else "No answer text")
    print("Citation groups returned:", len(result.get("citations", [])))
except ClientError as exc:
    print("Restricted-role RAG generation: FAILED")
    print("AWS error code:", exc.response.get("Error", {}).get("Code", "Unknown"))
    print("AWS error message:", exc.response.get("Error", {}).get("Message", "No details"))