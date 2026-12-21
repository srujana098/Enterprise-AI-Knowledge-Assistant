#!/usr/bin/env bash
# Create a separate draft for testing. This does not modify the live chatbot.
set -euo pipefail
REGION="us-east-1"
NAME="enterprise-ai-security-guardrail"

existing=$(aws bedrock list-guardrails --region "$REGION" \
  --query "guardrails[?name=='$NAME'].id" --output text --no-cli-pager)

if [[ -n "$existing" && "$existing" != "None" ]]; then
  echo "A guardrail with this name already exists. No change was made."
  echo "Review its draft configuration before proceeding."
  exit 0
fi

aws bedrock create-guardrail \
  --region "$REGION" \
  --name "$NAME" \
  --description "Checks user prompts for prompt attacks before AI processing." \
  --content-policy-config '{"filtersConfig":[{"type":"PROMPT_ATTACK","inputStrength":"HIGH","outputStrength":"NONE","inputAction":"BLOCK","inputEnabled":true,"inputModalities":["TEXT"]}],"tierConfig":{"tierName":"CLASSIC"}}' \
  --blocked-input-messaging "This request was blocked by our security policy." \
  --blocked-outputs-messaging "This response was blocked by our security policy." \
  --tags key=Project,value=EnterpriseAIKnowledgeAssistant key=Stage,value=1 \
  --client-request-token enterprise-ai-security-guardrail-stage1-v1 \
  --query '{GuardrailId:guardrailId,Version:version}' \
  --output json --no-cli-pager

echo "Draft creation requested. Verify READY status and test before deployment."
