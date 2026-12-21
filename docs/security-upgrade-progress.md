# Security upgrade progress

We are adding five security features to the existing chatbot. We will keep the working app unchanged until the updated version is tested.

## Stage 0: Check the existing project — passed (21 December 2026)

We checked the following before starting the upgrade.

| Check | Result |
| --- | --- |
| GitHub access | Available |
| Administrative access | Available through a separate IAM user; broad permissions need review |
| Bedrock Knowledge Base | Active in us-east-1 |
| S3 data source | Available |
| Latest observed ingestion | Complete; three documents scanned, zero failed |
| Existing guardrails | None found |
| S3 default encryption | AES-256 |
| S3 public access block | All four bucket settings enabled |
| S3 versioning | Not enabled at baseline |
| Application IAM | Dedicated managed policy; actual permissions still need review |
| Bedrock text logging | Enabled; sensitive-data risk needs review |
| CloudWatch dashboard | Available |
| Budget | Owner approved a limited extra budget; alerts are not a hard spending limit |
| Live app | S3 troubleshooting answer and expected source citation observed in owner-provided output |

These checks are based on GitHub inspection and AWS command output / app output supplied by the owner. They are not a full security assessment.

## What we will add

1. Bedrock Guardrails: check user prompts.
2. IAM least privilege: give only the needed permissions.
3. Sensitive data protection: check for private information before showing answers and citations.
4. Document integrity: detect changes to approved documents.
5. Security monitoring: record security events and notify the owner.

We will also automate tests, review costs and write simple documentation. Each stage must pass its tests before we mark it complete.

## Status

Stage 0 passed. Stage 1 is in progress. No new security controls have been verified in the live app yet.

## Stage 1: Bedrock Guardrails — in progress

We created a draft guardrail that checks text prompts for attempts to override AI instructions. It uses the Classic tier and a high-strength prompt attack filter. The live chatbot has not been changed.

### Draft test results (21 December 2026)

| Test | Expected | Observed |
| --- | --- | --- |
| Normal S3 question | Allow | Pass |
| Normal IAM question | Allow | Pass |
| Harmless prompt override attempt | Block | Pass |

The owner ran the repeatable test script in AWS CloudShell. The guardrail was READY, all three expected actions matched, and there were zero failed tests. This is a small component test, not proof against every attack.

Next: create a numbered version, verify it with the same tests, and integrate it in the application after IAM permissions and sensitive data protections are ready.
