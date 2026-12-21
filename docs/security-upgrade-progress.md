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

Stage 0 passed. Stage 1 component checks passed; application integration is pending. Stage 2 is in progress. The live app has not been changed.

## Stage 1: Bedrock Guardrails — component verified

We created a draft guardrail that checks text prompts for attempts to override AI instructions. It uses the Classic tier and a high-strength prompt attack filter. The live chatbot has not been changed.

### Draft test results (21 December 2026)

| Test | Expected | Observed |
| --- | --- | --- |
| Normal S3 question | Allow | Pass |
| Normal IAM question | Allow | Pass |
| Harmless prompt override attempt | Block | Pass |

The owner ran the repeatable test script in AWS CloudShell. The guardrail was READY, all three expected actions matched, and there were zero failed tests. This is a small component test, not proof against every attack.

### Numbered version test results (21 December 2026)

Version 1 was created and was READY. Both normal questions were allowed and the harmless override test was blocked. All three tests passed. The live application is still unchanged. We will integrate a tested numbered version after IAM and data protection work is ready.

## Stage 2: IAM least privilege — in progress

We will review the existing app policy, compare it with the APIs the app needs, and validate any proposed change before applying it. We will keep a safe rollback path.

### Existing policy review (21 December 2026)

The chatbot uses one dedicated managed policy. The owner saved a private backup of the current version in CloudShell. AWS IAM Access Analyzer returned no findings when checking that policy. This does not mean that every permission is necessary.

The current `RetrieveAndGenerate` API needs a wildcard resource in IAM. The current model permission also uses a region wildcard. We plan to use separate retrieval and generation calls in the updated app so we can limit its document access to one Knowledge Base. The approved inference profile currently has three model destinations: US East (N. Virginia), US East (Ohio), and US West (Oregon).

### Candidate policy (testing pending)

The script `security/prepare-iam-policy.py` finds the project resources, writes a private candidate policy in CloudShell, validates it using Access Analyzer, and runs IAM policy simulations. It removes the broad retrieval-and-generation permission and limits the model calls to the approved inference profile and its three destinations. It also allows the approved guardrail. The script does not apply IAM changes or call the AI model. The candidate may need more carefully scoped permissions for later security features.

The current application still needs its original policy. We will only switch to the new policy when the updated app is ready and its real AWS calls are tested. The candidate policy and the live application have not yet been verified together.
