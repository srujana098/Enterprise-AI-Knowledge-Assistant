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

Stage 0 passed. Stage 1 component checks passed; application integration is pending. Stage 2 candidate policy checks passed; live policy changes and real app tests are pending. Stage 3 is in progress. The live app has not been changed.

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

## Stage 2: IAM least privilege — candidate verified; deployment pending

We will review the existing app policy, compare it with the APIs the app needs, and validate any proposed change before applying it. We will keep a safe rollback path.

### Existing policy review (21 December 2026)

The chatbot uses one dedicated managed policy. The owner saved a private backup of the current version in CloudShell. AWS IAM Access Analyzer returned no findings when checking that policy. This does not mean that every permission is necessary.

The current `RetrieveAndGenerate` API needs a wildcard resource in IAM. The current model permission also uses a region wildcard. We plan to use separate retrieval and generation calls in the updated app so we can limit its document access to one Knowledge Base. The approved inference profile currently has three model destinations: US East (N. Virginia), US East (Ohio), and US West (Oregon).

### Candidate policy (simulation passed)

The script `security/prepare-iam-policy.py` finds the project resources, writes a private candidate policy in CloudShell, validates it using Access Analyzer, and runs IAM policy simulations. It removes the broad retrieval-and-generation permission and limits the model calls to the approved inference profile and its three destinations. It also allows the approved guardrail. The script does not apply IAM changes or call the AI model. The candidate may need more carefully scoped permissions for later security features.

The current application still needs its original policy. We will only switch to the new policy when the updated app is ready and its real AWS calls are tested. The candidate policy and the live application have not yet been verified together.

### IAM simulation results (21 December 2026)

The owner ran the candidate script in AWS CloudShell. Access Analyzer returned zero findings. All 17 permission simulations passed.

| Test group | Result |
| --- | --- |
| Read the approved Knowledge Base and profile, apply the approved guardrail, invoke the approved profile | 4/4 passed |
| Reject a different Knowledge Base, guardrail, or inference profile | 3/3 passed |
| Reject broad retrieval-and-generation, IAM user creation, and S3 deletion | 3/3 passed |
| Allow the approved model through the approved profile in three regions | 3/3 passed |
| Reject direct model calls in three regions and a call through another profile | 4/4 passed |

These tests check the proposed Bedrock policy only. They do not prove that live application requests work or that other policies cannot grant more access. The current IAM policy remains unchanged.

## Stage 3: Sensitive data protection — in progress

The same Bedrock guardrail will protect personal contact details and credentials. We will mask emails and phone numbers, block detected AWS access keys, secret keys, passwords and card numbers, and add a pattern to block standard AWS access key IDs. We use fake examples, never real credentials or personal information.

The script `security/setup-dlp-draft.py` adds these rules to the existing draft, checks that the tested prompt attack filter remains in place, and runs eight small guardrail tests. It also checks whether regional text logging is enabled without reading log records. No logging settings are changed. Version 1 stays unchanged. The draft tests and numbered version 2 tests passed. Logging protection and application integration are still pending.

At baseline, Bedrock text invocation logging was enabled. The setting applies to the account in this region, so we will check its use before changing it. The upgraded app will check user prompts, retrieved text, answers and citations, and avoid writing raw sensitive text to application logs. These controls reduce the risk of data leakage but cannot detect every secret or personal detail.

### Draft data protection test results (21 December 2026)

The owner ran the setup script in AWS CloudShell. The draft reached READY. The script verified the prompt attack filter, six sensitive data types and one access key pattern.

| Test | Result |
| --- | --- |
| Normal S3 question and normal answer | 2/2 passed |
| Harmless prompt override | 1/1 passed |
| Email in prompt and answer | 2/2 masked |
| Phone number in answer | 1/1 masked |
| Dummy AWS access key ID in prompt and answer | 2/2 blocked |

All eight tests passed. The tests do not yet cover every configured data type or the full chatbot.

The logging review confirmed that Bedrock text model invocation logging is enabled and sends logs to CloudWatch Logs, not S3. No log contents were read. The regional logging setting was not changed. Existing stored logs require a separate review.

### Numbered release (component verified)

The script `security/publish-dlp-version.py` checks the draft configuration, creates version 2 if it does not exist, waits for READY, and runs the same eight tests against the fixed version. It preserves version 1 and does not update the live application. If version 2 already exists, the script checks it instead of creating another version.

### Version 2 test results (21 December 2026)

The owner created version 2 using the release script. It reached READY. All eight tests passed again on the numbered version. The prompt attack filter, six configured sensitive data types and one access key pattern were verified. Version 1 and the live chatbot remain unchanged.

### Logging review (read-only audit passed; change pending)

The text logging configuration is still enabled. The read-only script `security/review-invocation-logging.py` saves a private backup of the current configuration in CloudShell and checks retention, stored log size, encryption configuration and existing log-related monitoring. It does not read prompts, answers or other log records. It does not change the regional logging setting, delete records or change the retention period.

The owner must confirm whether other Bedrock workloads in this account and region rely on raw text logging before we disable it. Existing stored logs require a separate decision. Security event logging in the updated application will be tested in later stages.

### Logging audit results (21 December 2026)

The owner ran the review script. A private backup of the current settings was saved in CloudShell. No log events were read or changed.

| Check | Result |
| --- | --- |
| Text data logging | Enabled |
| Audio, embedding, image and video data logging | Disabled |
| CloudWatch Logs destination | Configured |
| Direct or large-data S3 logging destination | Not configured |
| Existing log retention | 14 days |
| Reported stored bytes at audit time | 0 |
| Customer KMS key | Not configured (CloudWatch Logs encrypts data at rest by default) |
| Log metric filters | 0 |
| Log subscription filters | 0 |
| Existing dashboard log-query widgets | 1 |
| Existing dashboard metric widgets | 0 |

The current dashboard uses a log-query widget. Disabling regional raw text logging may affect this widget and any other applications that need these logs. We will preserve the dashboard and existing records until the owner approves changes. The replacement monitoring plan will use privacy-safe metrics or structured security events rather than raw prompts and responses. The audit does not establish whether other workloads depend on the configuration.
