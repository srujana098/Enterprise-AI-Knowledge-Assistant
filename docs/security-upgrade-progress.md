# Security upgrade progress

## Version 5 review on 27 December 2026

| Check | Observation |
| --- | --- |
| Private Streamlit demo | The sidebar showed answer checks version 5. Each of the three questions in the [README](../README.md#2-what-can-i-ask) returned excerpts from the matching support guide. Two S3 citations referred to different parts of one file. |
| Out-of-scope request | The assistant declined a weather question. |
| Privacy and relevance | The chat masked the example email. The more specific SSH connectivity question was declined with and without the email. Its cause remains undetermined. The three new screenshots are retained privately. |
| [Candidate 9c711c3](https://github.com/srujana098/Enterprise-AI-Knowledge-Assistant/actions/runs/51998178065) | 121 regression tests passed and the configured Bandit scan passed. The full dependency job failed with one finding in 43 packages, zero skipped. DEP-001 remains open. |
| Monitoring | The last recorded 25-check result is from 24 December. A chatbot answer about CloudWatch does not verify the monitor. |

The candidate shows example questions after insufficient support. The diagnostic changes distinguish no qualifying passage from no valid source selection. Neither changes the relevance threshold or sends an automatic retry. Test the deployed revision again before signing off. The [workflow history](https://github.com/srujana098/Enterprise-AI-Knowledge-Assistant/actions/workflows/security-checks.yml) records subsequent runs.

## Earlier Version 4 record

We built an AWS chatbot and added five ways to protect it. The five controls have been installed and tested. The final audit found issues in answer display. Version 4 corrected the tested cases and passed the hosted retest. The final read-only review of the private signed configuration, current documents, and available CloudTrail management history passed. The portfolio scope is complete.

## What did we add?

| Feature | Simple meaning |
| --- | --- |
| Bedrock Guardrails | Check if a question tries to make the AI break its rules. |
| IAM least privilege | Give the app only the permissions it needs. |
| Sensitive data protection | Hide private contact details and block detected secrets. |
| Document integrity | Check if somebody changed an approved document. |
| Security monitoring | Watch for security problems and send an alert. |

## Current status — 22 December 2026

**Current checkpoint: All five protections are installed and connected. Version 4 passed 68/68 local tests, a bounded real AWS CloudWatch candidate test under the lab identity, and seven hosted acceptance cases reported by the owner. The final live IAM recheck passed 26/26 simulations. The current 16-check hourly monitor passed its scheduled run at 8:45:46 PM IST on 22 December 2026; schedule and alerts remain enabled. The budget readback was reviewed. The version 4 signed configuration and all three current S3 documents were verified, and expected types of successful CloudTrail management events were found in the selected window. The planned final audit passed. The original code and IAM v2 are retained for rollback.**

The table below is the current status. Detailed checkpoint notes further down are a history of what was known at each step; a statement that a test was pending at an earlier point is not a new task if a later result records that it passed.

Status words have a fixed meaning:

- Baseline complete: prerequisite checks were performed.
- Component tested: an AWS control passed standalone tests but is not connected to the app.
- Candidate tested: a proposed policy passed simulation and is not the live policy.
- In progress: at least one required step is still open.
- Hosted smoke test passed: the owner observed the expected result in the upgraded chatbot. The final review below records the additional AWS evidence.

| Stage | Result |
| --- | --- |
| 0. Check the existing project | Baseline complete. |
| 1. Guardrails | Component tests passed; hosted prompt override was blocked. |
| 2. IAM | Restricted policy v3 active. All 26 actual app principal simulations passed. |
| 3. Private data | Component and hosted tests passed: fake email masked and fake access key blocked. Current scheduled monitor reported the regional raw logging setting healthy. |
| 4. Document integrity | Standalone and connected tests passed: signed baseline, 19/19 verification tests, 3/3 real retrieval tests, hosted checked excerpts and current scheduled document checks healthy. The final version 4 private configuration and all three current S3 files were verified. |
| 5. Security monitoring | Updated hourly automation complete: 16/16 manual and scheduled checks passed; existing SNS alerts remain enabled. Earlier SNS test, inbox receipt and recovery verified. |
| 6. Connect the protections to the app | Initial installation and integration passed: 36/36 local tests, 9/9 real AWS candidate tests, 26/26 actual principal simulations and 3/3 hosted smoke tests; 16/16 manual and scheduled monitoring checks passed. Version 2: 53/53 local tests and hosted startup verified after reboot; S3 and EC2 passed. Version 3: 59/59 local tests, hosted CloudWatch failed. Version 4: 68/68 local tests, real lab-identity CloudWatch test and seven owner-observed hosted acceptance cases passed. |
| 7. Full application and security tests | Complete for the portfolio scope: hosted retest, current IAM simulations, scheduled monitoring, budget readback, signed configuration, current documents and selected CloudTrail management history reviewed. |
| 8. Final documentation | Simplified README and final evidence record completed; separate documentation-only pull request for publication. |

All AWS test results below are based on the owner's CloudShell output. They are not an independent security certification. We do not mark an entire security feature as live until it works in the updated app.

## Stage 0: Check the existing project

**Date: 21 December 2026.** We checked the existing app before changing any security settings.

| Check | Observed result |
| --- | --- |
| GitHub | We had access to the repository. |
| AWS login | The owner used a separate IAM user, not root. At the baseline that user had broad permissions; the later stages restrict the app identity, not the lab administrator. |
| Knowledge Base | Active in us-east-1. |
| S3 source | Available. |
| Latest observed document sync | Complete; three documents scanned, zero failures. |
| Guardrails before upgrade | None found. |
| S3 encryption | AES-256. |
| S3 public-access block | All four settings were turned on. |
| S3 versioning | Not enabled at the start. |
| App IAM policy | Separate custom policy; needed review. |
| Bedrock raw text logging | Enabled. |
| CloudWatch dashboard | Available. |
| Extra AWS budget | Limited to the amount approved by the owner as a target; alerts are not spending caps. |
| Live chatbot | The S3 answer and expected source were observed. |

**Result:** We can start the upgrade without changing the original app.

## Stage 1: Bedrock Guardrails

**Problem:** Someone may ask the chatbot to ignore its rules.

**Protection:** We created a guardrail named for this project. It checks text questions for prompt attacks at high strength using the Classic tier.

A draft is a working copy. A numbered version is a saved copy that we can test and use in the application.

### Test results (21 December 2026)

| Test | Expected | Draft | Version 1 |
| --- | --- | --- | --- |
| Normal S3 question | Allow | Pass | Pass |
| Normal IAM question | Allow | Pass | Pass |
| Fake instruction override | Block | Pass | Pass |

The draft and version 1 were READY. Each had 3/3 successful tests.

Scripts: [create the guardrail](../security/create-guardrail.sh), [test the guardrail](../security/test-guardrail.sh).

These are component tests with three examples, not proof that every prompt attack will be caught. This was the standalone test. The later secure release uses guardrail version 2.

## Stage 2: IAM least privilege

**Problem:** The chatbot should not be able to access unrelated AWS resources.

**Protection:** Give the chatbot only the permissions it needs. Save the old policy in case we need to return to it.

The original app uses the `RetrieveAndGenerate` API. AWS requires a wildcard resource for that IAM action. We plan to separate retrieval and answer generation in the updated app so that we can limit access to one Knowledge Base. The existing model permission also uses a region wildcard.

The approved Nova Micro inference profile currently uses model resources in three regions: N. Virginia, Ohio and Oregon.

### Test results (21 December 2026)

The owner saved a private copy of the original policy. Access Analyzer reported no findings for that policy. This alone does not prove least privilege.

We wrote a new proposed policy. It allows the approved Knowledge Base, guardrail, inference profile and model resources. It removes the broad retrieval-and-generation action. It also limits model calls to the approved inference profile.

| Test group | Result |
| --- | --- |
| Allow the approved Knowledge Base, profile lookup, guardrail and profile invocation | 4/4 passed |
| Deny another Knowledge Base, guardrail or inference profile | 3/3 passed |
| Deny broad retrieval-and-generation, IAM user creation and S3 deletion | 3/3 passed |
| Allow model use through the approved profile in three regions | 3/3 passed |
| Deny direct model use in three regions and use through another profile | 4/4 passed |

**Result:** Access Analyzer found zero findings in the new policy. All 17 simulations passed.

Script: [prepare and test the proposed policy](../security/prepare-iam-policy.py).

A simulation checks the rules without making the actual model request or changing the live policy. At that checkpoint, real app requests and later permissions still needed testing. Stage 6 records the tested v3 policy and live cutover.

## Stage 3: Sensitive data protection

**Problem:** Questions, documents or answers may contain passwords, contact details or other private information.

**Protection:** We added these rules to the existing guardrail draft.

| Type | Action |
| --- | --- |
| Email address and phone number | Mask (replace the private text with a label). |
| Detected AWS access key, AWS secret key, password and card number | Block. |
| Additional AWS access key ID pattern | Block matching text. |

We kept the prompt attack filter from Stage 1. The tests use fake examples only.

### Draft and version 2 results (21 December 2026)

Both the draft and numbered version 2 reached READY. The configuration checks confirmed six sensitive information types and one extra access key ID pattern.

| Test | Expected | Draft | Version 2 |
| --- | --- | --- | --- |
| Normal S3 question | Allow | Pass | Pass |
| Normal answer | Allow | Pass | Pass |
| Fake prompt override | Block | Pass | Pass |
| Email in question | Mask | Pass | Pass |
| Email in answer | Mask | Pass | Pass |
| Phone number in answer | Mask | Pass | Pass |
| Fake AWS access key ID in question | Block | Pass | Pass |
| Fake AWS access key ID in answer | Block | Pass | Pass |

**Result:** 8/8 tests passed on each version. The later Stage 3.4 tests cover all six configured data types. Version 1 and the live app were unchanged.

Scripts: [configure and test the draft](../security/setup-dlp-draft.py), [save and test version 2](../security/publish-dlp-version.py).

### Logging review (21 December 2026)

Logs are records of activity. Raw text logging can save full questions and answers for supported Bedrock model calls, such as Converse. This may include private information. We have not found evidence of a data leak.

| Check | Observed result |
| --- | --- |
| Text logging | Enabled. |
| Audio, image, embedding and video logging | Disabled. |
| CloudWatch Logs destination | Configured. |
| Direct or large-data S3 logging destination | Not configured. |
| Retention | 14 days. |
| Reported stored bytes at check time | 0. |
| Customer KMS key | Not configured. CloudWatch Logs encrypts data at rest by default. |
| Log metric filters | 0. |
| Log subscription filters | 0. |
| Current dashboard log-query widgets | 1. |
| Current dashboard metric widgets | 0. |

Script: [review logging settings](../security/review-invocation-logging.py). The owner saved a private configuration backup. We did not read log contents, delete records or change AWS logging settings.

**Decision made:** The owner approved turning text logging off after the dependency review and safe dashboard checks. The approved configuration change is verified below. We plan to use safe security events and metrics instead of recording full questions and answers.

The original app stores and displays chat text before the new checks. Later, we will check questions before display and model use, check retrieved content and citations, and avoid writing private text to application logs.

## Stage 3 closure checklist

- [x] Stage 3.1: Draft rules configured and 8/8 tests passed.
- [x] Stage 3.2: Version 2 READY and 8/8 tests passed.
- [x] Stage 3.3a: Read-only logging configuration audit and private backup.
- [x] Stage 3.3b: Check possible other dashboard and Bedrock workload dependencies.
- [x] Stage 3.3c: Prepare and verify a privacy-safe monitoring replacement; owner approved the regional logging change.
- [x] Stage 3.3d: Apply the approved change and verify logging configuration, without deleting existing records.
- [x] Stage 3.4: Test all six configured data types in both directions using fake examples. All 12 cases passed.

The added test coverage is needed because successful tests for one data type do not prove that another type is blocked or masked. The owner will not be asked to make a technical decision without a clear recommendation and impact summary.

Dependency review script: [check logging dependencies](../security/check-logging-dependencies.py). It lists the account's CloudWatch dashboards, checks possible references to the configured log group, checks other regional Knowledge Bases, agents and flows, and counts recent invocation metric series. It keeps a private copy of the project dashboard. It does not call the model, read log records, or change AWS settings. The code passed a local syntax check and a mocked dependency test. The owner ran the script successfully in AWS. Dashboard and metric checks cannot prove that no other workload depends on logging.

## Current remaining work

Stages 4 and 5 were installed and tested. Stage 6 connected the protections, moved resource IDs to private configuration and deployed the restricted policy with a rollback path. Stage 7 is the final acceptance audit. We still need to retest the corrected hosted chatbot, recheck the current AWS settings and audit records, review actual costs and finish documentation. No security feature guarantees perfect protection against every attack.

### Stage 3.3b dependency review (21 December 2026)

| Check | Observed |
| --- | --- |
| Number of dashboards in account | 2 |
| Project log-query widgets referencing the configured log group | 1 |
| Other dashboard log widgets referencing that group | 0 |
| Other log widgets requiring manual review | 0 |
| Project metric widgets | 0 |
| Other Knowledge Bases in us-east-1 | 0 |
| Bedrock agents and flows in us-east-1 | 0 each |
| Log metric and subscription filters | 0 each |
| Recent Bedrock invocation metric series | 6 (these are metric definitions, not six requests or six applications) |
| Private project dashboard backup | Saved |

No AWS logging settings or dashboards were changed by the audit. We found only the project's known dashboard dependency in the checks performed. Direct model calls from other applications may still exist; this is not a complete inventory of all workloads.

### Stage 3.3c monitoring replacement (verified)

The next script, [prepare safe dashboard](../security/prepare-safe-dashboard.py), checks historical AWS Bedrock request and latency data, and adds three widgets to the existing project dashboard only when run with `--apply`. The original log-query widget is kept. The script stops if the dashboard changed after backup or the required historical data is missing. It verifies the updated dashboard configuration after the change.

The new widgets show region-wide request counts, latency, errors and throttles using AWS-provided metrics. They do not store questions or answers and do not claim to count only our chatbot's requests. Project-specific security events will be added in Stage 5 and integrated later. No new dashboard, custom metric, alarm or model invocation is created by the script. CloudWatch usage can still incur charges.

Local syntax and mocked tests passed for preview, update, repeat, missing data and changed dashboard scenarios. Actual AWS metric data and the dashboard update have now been verified as recorded below. The approved logging change was later applied and verified in Stage 3.3d.

### Stage 3.3c test results (21 December 2026)

The owner ran the preview and update scripts. Both returned one historical invocation datapoint and one historical latency datapoint (not necessarily one request). CloudWatch accepted the dashboard update without validation messages. The original log-query widget and three new region-wide metric widgets were verified on readback. No new dashboard, custom metric, alarm or model call was created. The regional text logging configuration was unchanged.

The owner explicitly approved turning off raw text invocation logging in us-east-1 after the dependency review and replacement monitoring checks. The approved change affects supported Bedrock calls in the account and region, not only this app.

### Stage 3.3d logging change (configuration verified)

The script [disable raw text logging](../security/disable-raw-text-logging.py) checks the private backups, verified dashboard, regional settings and log group metadata. When run with `--approve-disable-text`, it changes only `textDataDeliveryEnabled` to false using the AWS Bedrock logging configuration API. It does not delete the logging configuration, dashboard, log group or existing log events. It verifies that all other configuration fields and the prior 14-day retention are preserved. The original configuration backup allows a rollback if needed.

The script passed local syntax and mocked preview, change, repeat, configuration-drift and missing-dashboard tests. The owner's AWS CloudShell output confirmed the change and readback. Later end-to-end tests will check the upgraded app's privacy behavior.

### Stage 3.3d actual AWS results (21 December 2026)

The preview passed. The owner ran the approved update. The API readback confirmed text data delivery is false; audio, image, embedding and video data delivery also remain false. All other logging configuration fields were unchanged. The existing CloudWatch dashboard, log group and 14-day retention were preserved. No log contents were read or deleted. This is a configuration-level check, not an end-to-end test of the upgraded app.

### Stage 3.4 full configured data-type coverage (verified)

The [additional coverage script](../security/test-sensitive-data-coverage.py) tests all six configured data types in both directions, for 12 cases. It verifies that the expected sensitive information rule was observed and that private example values are not present in the output. For the example AWS access key ID, the built-in detector or the extra access key ID pattern can provide matching evidence; the script reports which was observed. All examples are fake or published test values.

The script checks that version 2 is READY, the intended configuration is unchanged and regional text data delivery is off. It sends 12 small requests to the standalone ApplyGuardrail API, not the generation model. Guardrail usage can incur small charges. The local syntax check and mocked checks passed. The owner's actual AWS results are recorded below. The application integration and broader tests still belong to Stages 6 and 7.

### Stage 3.4 actual AWS results (21 December 2026)

| Fake data type | Input | Output |
| --- | --- | --- |
| Email | Pass | Pass |
| Phone number | Pass | Pass |
| AWS access key ID | Pass (built-in detector and extra pattern) | Pass (built-in detector and extra pattern) |
| AWS secret key | Pass | Pass |
| Password | Pass | Pass |
| Credit or debit card number | Pass | Pass |

**Result:** 12/12 passed. Version 2 was READY, the intended rules were verified, and text delivery was OFF. No guardrail, logging setting or live app setting changed in this test.

The Stage 3 standalone checklist is closed. These are tests of selected fake examples, not a guarantee that all private data will be caught. At that checkpoint the live app still needed integration. Stage 6 records its later deployment and initial hosted privacy checks; Stage 7 is the final audit.

## Stage 4: Document integrity

**Problem:** Someone might change a support document. The chatbot might then give an answer based on the changed text.

**Plan:** Make a SHA-256 fingerprint for each approved document. Use a trusted record of those fingerprints to check whether the documents changed. We will also check that retrieved passages match the approved document text before the app trusts them. A fingerprint detects a change; it does not prove that an approved file is safe or correct.

First we must check the actual source and its settings, without changing anything.

- [x] Stage 4.1: Run the read-only [prerequisite audit](../security/review-integrity-prerequisites.py) in AWS and review its output.
- [x] Stage 4.2 decision: Owner approved the signing method, one KMS signing key and its recurring cost.
- [x] Stage 4.2a: Verify the source again, download a private unsigned review copy and enable S3 versioning without rewriting documents.
- [x] Stage 4.2b: Review the three copies against trusted originals; confirm the exact candidate fingerprint record before signing.
- [x] Stage 4.2c: Create only one approved signing key; sign and verify the approved record; keep it and the trusted public key outside the source bucket.
- [x] Stage 4.3: Test verification on approved and deliberately changed test data without modifying the live source documents.

The audit checks the Knowledge Base, one S3 source and its configured scope, latest ingestion result, public access protection, default encryption, versioning, the three expected source files, object metadata and whether the project's proposed KMS alias already exists. It prints only the known file names and safe metadata. It does not download document text, sync the Knowledge Base, create a KMS key or change any AWS setting. The script passed a local Python syntax check, five mocked scenarios, and the owner's actual AWS prerequisite audit.

The Knowledge Base reads the whole source bucket. The trusted record and signature must therefore stay outside that bucket so they are not ingested as support documents. A customer-managed KMS signing key has a recurring charge; the owner has now accepted the cost and plan. No key will be created until the document review is complete. The live app will enforce document checks only after integration and tests.

### Stage 4.1 actual AWS results (21 December 2026)

| Check | Observed result |
| --- | --- |
| Knowledge Base | ACTIVE |
| Vector store | S3 Vectors |
| Data source | AVAILABLE; S3 |
| Source scope | Whole source bucket |
| Latest ingestion | COMPLETE; 3 scanned; 0 failed |
| Source files | 3 expected; 0 unexpected |
| All four public-access block settings | On |
| Default and all three object encryption settings | AES256 |
| S3 versioning | Not enabled |
| Existing numbered object versions | None |
| Proposed KMS signing-key alias | Not found |

| Document | Size (bytes) |
| --- | ---: |
| 01-ec2-troubleshooting.txt | 1862 |
| 02-s3-access-denied.txt | 1843 |
| 03-cloudwatch-alarms.txt | 1639 |

The read-only audit passed. No document contents were read and no AWS resources were created or changed. These are prerequisite results, not yet proof of document integrity.

### Stage 4.2 decision (owner approved)

Recommended design: use SHA-256 fingerprints for the three reviewed documents, and use one AWS KMS asymmetric signing key to sign the record of approved fingerprints. Keep that record, signature and a separately trusted public key outside the source bucket. The app will check the signature locally with the public key, so the app does not need to sign anything or call KMS for each question. It will also check the current source bytes and the retrieved passage before trusting them. Enabling S3 versioning separately will help preserve earlier versions when a document is changed.

This design depends on protecting the signing permission and the app's trusted public key/configuration, and on reviewing content before approving it. The first fingerprint does not prove a document is safe. Existing S3 objects do not automatically get numbered versions when versioning is enabled.

A customer-managed KMS key costs $1 per month (prorated hourly), plus applicable asymmetric API request charges. S3 storage and requests can also incur charges. A lower-cost alternative is to keep approved SHA-256 fingerprints in protected deployment configuration without a KMS signature. The owner approved Option A (SHA-256, S3 versioning and one KMS signing key with its recurring cost) on 21 December 2026. At that decision checkpoint the key had not been created. It was created later only after the exact candidate record was reviewed and approved.

References: [AWS KMS pricing](https://aws.amazon.com/kms/pricing/), [asymmetric KMS keys](https://docs.aws.amazon.com/kms/latest/developerguide/symmetric-asymmetric.html), [how S3 Versioning works](https://docs.aws.amazon.com/AmazonS3/latest/userguide/versioning-workflows.html).

### Stage 4.2a: Prepare the document review and enable versioning (verified)

The [baseline preparation script](../security/prepare-integrity-baseline.py) has two modes. Preview checks the original project and creates no AWS resources or local copies. The approved update mode:

1. Rechecks the project's source, expected three file names and sizes, encryption, public access settings and the absence of the proposed signing-key alias.
2. Downloads the existing documents to a new private folder in AWS CloudShell. It checks metadata before and after the downloads, calculates SHA-256 fingerprints and does not print document contents.
3. Enables bucket versioning if it is not already enabled. It verifies the setting, encryption, public access protection, source inventory and the existing objects' metadata.
4. Saves an **unsigned** candidate fingerprint record in that private folder and prints the SHA-256 of the exact record for review. It does not add any files to the source bucket, start ingestion, create a signing key or change the live app.

The current objects keep their original null version IDs. We do not rewrite the documents just to give them numbered IDs. AWS recommends waiting 15 minutes after enabling S3 versioning before any object writes or deletes. This script does neither.

The owner must compare the downloaded notes with the original trusted training documents before signing the candidate record. Do not upload the copies or record to GitHub or the Knowledge Base and do not share their contents in chat. If an original cannot be trusted or reviewed, do not sign it.

The script passed local syntax and seven mocked scenarios: preview, apply, already enabled, changed document, missing document, existing signing alias and unsafe public-access configuration. These simulated tests are separate from the actual AWS results below.

### Stage 4.2a actual AWS results (21 December 2026)

| Check | Result |
| --- | --- |
| Preview | Passed |
| Source names and sizes | Three expected documents verified |
| Private review copies and SHA-256 fingerprints | Three prepared |
| Versioning before | Not enabled |
| Versioning after | Enabled; configuration readback verified |
| Original object metadata, encryption and public access protection | Unchanged in the checks |
| Candidate fingerprint record | Saved privately; unsigned |
| S3 object write or deletion, Knowledge Base sync, KMS key creation | None |

The owner ran both the preview and approved update. The private candidate record's digest was printed to CloudShell; account-specific identifiers, file paths and candidate record contents stay private. These checks verify versioning and baseline preparation, not that the contents are trusted or signed.

### Stage 4.2b: Review the approved content (verified)

The owner must open the three review copies locally, compare them with trusted originals, and confirm that the exact candidate record represents the intended support notes. If a separate original is unavailable, stop and review the situation before deciding whether to approve a newly reviewed baseline; do not claim an original-copy match. A hash alone cannot prove who created the content or whether it is correct. No signing key is created in this review step.

#### Review of the displayed notes (21 December 2026)

The three sample documents displayed from the private review folder were checked for relevant AWS troubleshooting advice, obvious unsafe instructions, and visible secrets. They describe EC2 connectivity, S3 access errors and CloudWatch alarms. Their displayed byte counts match the three observed S3 object sizes. The advice is suitable for a short learning example, not a full AWS support runbook. No obvious hidden prompt override or credentials were found in the displayed text.

The repository search did not locate an independent original copy. Matching displayed sizes and reviewing the text do not prove historical authorship or provenance. The next check compares SHA-256 digests of the reviewed text with the CloudShell review copies and checks the exact candidate-record digest. The owner must decide whether to approve this reviewed baseline if the separate originals are unavailable. The digest verification passed as recorded below. At this interim checkpoint owner approval was still pending and no signature or KMS resource had been created. See the later original comparison and approval below. No private document text or account-specific digests were added to the public repository.

AWS references: [EC2 status checks](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitoring-system-instance-status-check.html), [S3 access-denied troubleshooting](https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-403-errors.html), [CloudWatch missing-data handling](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarms-and-missing-data.html).

#### Exact-byte comparison (21 December 2026)

The owner's CloudShell output confirmed all four SHA-256 checks passed: the EC2, S3 and CloudWatch review copies each matched the digest of the displayed and reviewed text, and the candidate fingerprint record matched its previously printed digest. This establishes consistency with the reviewed copy, not historical authenticity.

The owner chose to compare with separately saved originals before approving the baseline. At that checkpoint Stage 4.2b was open, signing was paused and no KMS key had yet been created. The later Windows copy comparison and signing results below closed that step.

#### Historical-original search (21 December 2026)

The owner searched the CloudShell home directory to five levels for the three exact document filenames, excluding the new private review folders. The command returned no matches. This does not prove that historical copies do not exist elsewhere (for example, on the owner's Windows computer). The original-copy comparison is unresolved. The signing step remains paused at the owner's request; no KMS key has been created.

#### Separate Windows copy comparison (21 December 2026)

The owner searched the Windows Downloads, Documents and Desktop folders. PowerShell returned SHA-256 fingerprints for all three expected filenames from separately saved files in Downloads. Each of the three fingerprints exactly matched the corresponding S3 review-copy fingerprint checked in CloudShell. This comparison confirms the three separate files contain matching bytes; the command did not report creation times, and the evidence does not prove authorship. No private Windows paths, contents, or actual digests are published here.

| Document | Comparison |
| --- | --- |
| EC2 troubleshooting | Match |
| S3 Access Denied | Match |
| CloudWatch alarms | Match |

The prerequisite comparison requested by the owner is now satisfied. The exact candidate manifest digest and the earlier four checksum checks are still the basis for signing. The owner subsequently approved signing.

### Stage 4.2c signing script (executed and verified)

The [guarded signing script](../security/sign-integrity-manifest.py) takes the private review folder and approved candidate record digest. Its preview rechecks the exact reviewed manifest, all three private copies, the current S3 bytes, source configuration and protection settings without creating a key.

Only the approved update mode can create one single-region KMS customer-managed ECC P-256 signing key and project alias. The key's policy explicitly permits the lab IAM identity to sign with ECDSA and SHA-256; the deployed app is not granted signing access. The lab identity also administers the key in this small learning project. The account's actual root identity has limited policy-recovery and key-lifecycle permissions. More separation between key administrators and signers is appropriate in production.

The script writes a private marker before the non-idempotent CreateKey call, disables automatic retries for that call, and stops if a previous creation marker or the alias exists. If the process fails after creation is attempted, do not blindly retry or delete the marker; first reconcile the existing key and its charges. The key configuration, policy, tags and alias are checked before signing. The signature is checked locally with OpenSSL using the public key, and verified artifacts are kept separately from the S3 document source. The private signing key stays in AWS KMS.

Local syntax and eight mocked cases passed, including preview, successful signing flow, changed manifest, changed review copy, changed source bytes, existing marker, existing alias and unexpected key policy. The mock signing flow used real local ECDSA cryptography and also rejected a modified message. This is not a real AWS KMS test. The actual AWS preview passed, and the owner approved signing. Key creation, signing and offline signature verification subsequently passed in AWS.

#### Stage 4.2c real AWS preview (21 December 2026)

The owner ran the signing script without the update flag. The candidate digest, three current S3 documents, private review copies and bucket protection checks all passed. Each document's current S3 bytes matched the reviewed copy. The script reported that no key was created and no signing request was made. This was a read-only preview, not an AWS signature test.

The owner subsequently confirmed approval to create one KMS signing key and sign the exact reviewed record.

#### Final signing approval (21 December 2026)

The owner explicitly approved proceeding after the separate Windows-file comparison and successful real AWS preview. Stage 4.2b is closed. The owner previously approved the recurring cost of one customer-managed signing key and applicable usage charges. The approved apply command can now be run once in CloudShell. If the script reports STOP or CloudShell disconnects after attempting creation, do not rerun blindly; inspect the existing key/marker first. The actual key creation and signature results are recorded below.

#### Stage 4.2c actual AWS results (21 December 2026)

| Check | Observed result |
| --- | --- |
| Approved record and three current source files | Verified |
| One asymmetric customer-managed KMS signing key | Created; configuration, key policy and alias verified |
| Signed fingerprint record | Created; digest matches approved candidate |
| Independent offline OpenSSL signature check | PASS |
| Private verified signature and public-key artifacts | Saved in CloudShell |
| Second attempt to create the key | Blocked by the existing local creation marker, before calling CreateKey |
| Source documents, sync, application policy and live app | Unchanged by the signing script |

Stage 4.2c is complete. The signing key can incur a recurring charge; the repeat run stopped before creating a duplicate. Do not remove the marker or run the key-creation command again. No account identifiers, manifest digest, key fingerprint or private artifact contents are recorded in this public progress report. The owner should preserve the signed record and independently trusted public-key fingerprint in private deployment configuration.

### Stage 4.3: Tampering and retrieval integrity tests (verified)

The [integrity verifier](../security/integrity_verifier.py) independently checks both pinned fingerprints and the signature using OpenSSL, verifies the current S3 bytes and object versions against the signed record, and compares a retrieved text passage with the approved source text. It accepts whitespace formatting differences only when comparing passages. It checks the full S3 URI, not just a file name.

The 19 standalone cases include accepted passages from three documents and expected rejections for a modified record, a modified record with a recomputed hash, a damaged signature, an alternate key/signature, same-size edited document bytes, changed object versions, altered retrieved text, wrong or unknown source URIs and empty text. All deliberately modified data stays in local temporary files; no real S3 source is modified.

The optional real retrieval check submits three small Bedrock Retrieve requests with example questions. Each returned text passage must match content from the approved source, and each expected source must appear. This tests actual Knowledge Base references before app integration without generating an answer. Retrieval requests may incur usage charges; no KMS signing or verification request is needed. AWS states that Guardrails do not automatically check the retrieved Knowledge Base references ([AWS retrieval guide](https://docs.aws.amazon.com/bedrock/latest/userguide/kb-test-retrieve.html)). We therefore verify retrieved passages separately. Later app integration must also scan those passages for sensitive data and prompt attacks; a signed document is not automatically safe.

Local tests using actual local ECDSA cryptography, 19 synthetic cases, three mocked retrieval calls and maliciously altered passage rejection passed. The actual signed AWS artifacts, current source checks, standalone tampering tests and real retrieval checks passed as recorded below. This is a small text-only project: if a source chunk is transformed beyond whitespace normalization, verification fails closed rather than trusting it. These tests do not prove all future retrievals or outputs are safe.

#### Stage 4.3 actual AWS results (21 December 2026)

| Check | Result |
| --- | --- |
| Signed record, trusted public-key fingerprint and local signature | Pass |
| Current S3 document bytes | 3/3 matched signed fingerprints |
| Changed fingerprint record, recomputed hash, damaged signature and alternate key/signature | 4/4 rejected |
| Approved passages | 3/3 allowed |
| Same-size modified files, different versions, altered retrieved passages | 9/9 rejected |
| Wrong source, unknown source, empty passage | 3/3 rejected |
| Total standalone verification cases | 19/19 passed |
| Actual Bedrock retrieval questions | 3/3 passed |
| Returned actual passages | 9/9 matched approved source text; expected source found for each question |

The owner ran the requested real retrieval tests. The test used local temporary modified data, not live S3 writes. No model generation or KMS signing/verification API request was made. No AWS configuration or live application changed. The Stage 4 standalone checklist is closed; the upgraded app must enforce the controls and pass the full tests in Stages 6 and 7.

## Stage 5: Security monitoring

**Problem:** Security settings can change later. We need to notice a bad change and send a safe alert.

**Proposed low-cost design:** Reuse the existing CloudWatch dashboard and an appropriate SNS notification destination if available and approved. Consider a small, scheduled AWS Lambda checker invoked by EventBridge Scheduler to check only the project's expected security settings. It should do read-only checks and report safe results without storing questions, answers, credentials or document text. This is project-specific posture monitoring, not a replacement for account-wide AWS Config, GuardDuty or Security Hub. Those broader services will not be enabled without a separate cost and scope review.

- [x] Stage 5.1: Run the [read-only monitoring audit](../security/review-monitoring-prerequisites.py) and review the output.
- [x] Stage 5.2a: Agree on the SNS destination, hourly checks and estimated cost.
- [x] Stage 5.2b: Run the [private read-only plan preview](../security/prepare-posture-monitor.py) in AWS. Both IAM policies and template validation passed.
- [x] Stage 5.3a: [Install and verify the monitor](../security/deploy-posture-monitor.py) with the schedule and notifications off. Actual AWS verification passed.
- [x] Stage 5.3b: [Test the installed Lambda](../security/test-posture-monitor.py) using healthy and unsafe simulated results; verify the metric and logs in AWS.
- [x] Stage 5.3c1a: [Enable only the hourly schedule](../security/activate-posture-schedule.py), leaving alarm actions off. Actual AWS activation passed.
- [x] Stage 5.3c1b: Verify a real scheduled invocation, healthy metric and safe log. Actual AWS run passed.
- [x] Stage 5.3c2a: [Enable and test the approved alarm actions](../security/activate-posture-alerts.py) and verify actual AWS action history.
- [x] Stage 5.3c2b: Owner confirms receipt of the AWS test email. Integrate application-specific events later.

The audit inspects the existing project dashboard and model log settings, alarm/topic candidates and confirmed subscription counts, recent CloudTrail management-event evidence, signing key status, current budget definitions and possible existing project monitoring resources. It does not print subscription email addresses, raw event records, resource ARNs, full log text or private project records. It does not send an alert or change AWS. A topic name match is only a candidate, not permission to publish. Budget values can be delayed and are not a hard cap. The script passed local syntax, four mocked scenarios, and the actual AWS audit below.

References: [EventBridge Scheduler](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-run-lambda-schedule.html), [CloudTrail event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events-console.html), [AWS Config pricing](https://aws.amazon.com/config/pricing/).

### Stage 5.1 actual AWS results (21 December 2026)

| Check | Observed result |
| --- | --- |
| Project CloudWatch dashboard | Found: 3 metric widgets, 1 legacy log widget |
| Raw Bedrock text delivery | Off; existing model log group retention 14 days |
| Regional alarms | 3 total; 1 project/Bedrock-named alarm candidate |
| Project-related SNS topics | 1 candidate linked to detected alarm |
| Topic subscriptions | 1 confirmed email; 0 pending |
| Non-shadow CloudTrail trails returned | 0 |
| Recent successful project KMS CreateAlias management event | 1, lookup not truncated |
| Signing key | Enabled, SIGN_VERIFY, ECC P-256 |
| Monthly budget definitions | USD 1 and USD 5; both reported actual spend USD 0 at the time of audit |
| Existing proposed posture Lambda functions or schedules | 0 each |

The read-only monitoring audit passed. CloudTrail event history supplied management-event evidence even though there was no non-shadow trail in the results. It does not establish data-event audit coverage. Reported budget spend can lag, and the newly created KMS key has a recurring charge even if the reported value is currently zero. No AWS resources or settings changed.

### Stage 5.2 approved design and cost (AWS preview passed)

Use one small hourly Lambda checker with EventBridge Scheduler, one standard custom CloudWatch metric (1 = healthy, 0 = failed), one standard CloudWatch alarm that treats missing check data as a problem, seven-day retention for the new safe checker log group, and the existing approved project SNS topic. Preserve the existing dashboard and alarm. An ALARM transition notifies the owner; a recovery to OK can notify the owner that the check recovered. The Lambda does not need permission to publish to SNS directly.

Check the project's exact S3 source settings, approved document fingerprints and versions, Knowledge Base and source status, numbered Guardrail version, regional raw logging setting and signing-key alias association. The alias association does not establish the key's current enabled status; the signing key policy will not be expanded just for monitoring. The lab owner can separately check the key state. Add the final app IAM policy checks after Stage 6, not before the real policy is deployed. The monitor performs read-only checks of the protected resources and writes only a safe status metric and safe checker logs; it does not auto-remediate or read model prompts/answers. It may take up to the scheduled check interval plus alarm evaluation/delivery time to detect a change, and cannot detect a configuration changed and reverted between checks.

Estimate for hourly monitoring (up to 744 scheduled runs in a 31-day month): about USD 0.40–0.50/month at normal low usage before free-tier allowances and taxes, mainly one standard custom metric and one standard alarm, plus small compute, S3 requests, safe logs and alerts. This is an estimate rather than a spending limit. Existing KMS key storage is USD 1/month plus applicable usage; the original dashboard, Bedrock/S3 and other account usage are separate. At the preview checkpoint, no new monitoring resources had been created. The resources were subsequently installed in Stage 5.3a.

The preview checks the signed document record, current source files, Guardrail version, logging setting, signing key and existing notification topic. It prepares a private CloudFormation template for eight resources. The schedule and alarm actions start disabled. AWS IAM Access Analyzer checks both new roles' permission policies, and CloudFormation validates the template. The template contains account-specific settings and stays in CloudShell, not GitHub. Local Python syntax and template checks passed, along with 10/10 simulated Lambda tests (not actual AWS tests). The owner ran the preview in AWS. All three source files matched the signed record; the existing topic and its one confirmed email were verified. IAM Access Analyzer reported zero errors, warnings or other findings for both roles. CloudFormation accepted the eight-resource template. The plan was saved privately with a SHA-256 fingerprint. The preview made no AWS changes.

### Stage 5.3a installation (passed in AWS)

The installation script checks the private plan fingerprint and exact template, confirms the AWS account and SNS destination, and stops if a proposed resource name already exists. It creates one stack with the hourly schedule and alarm actions turned off. It then checks the eight resources, IAM roles, Lambda settings, schedule, alarm and seven-day log retention. Local syntax and mocked safety/readback checks passed. The owner ran the installation in AWS. CloudFormation reached CREATE_COMPLETE; all 8 expected resources were verified. Both IAM roles' trust and permission policies matched the approved plan. Lambda was Active, its configuration and retry settings matched, the hourly schedule and alarm notifications were disabled, and the new log group's retention was seven days. The original app, source objects and app IAM policy were not changed. The new resources may incur charges.

### Stage 5.3b live monitor tests (passed in AWS)

Run the installed checker twice: a normal check should confirm all 12 settings and publish a healthy metric (1); a deliberately simulated unsafe result should return FAIL without changing real security settings or publishing a false failure metric. Read back the real healthy metric and both safe status logs in CloudWatch. Local syntax and 11/11 mocked test scenarios passed. The owner ran both real Lambda invocations in AWS. All 12 actual checks were healthy in the normal run. The simulated unsafe run returned FAIL as expected. CloudWatch showed one healthy metric sample and both exact safe status log events. The stack, schedule and alarm configuration were rechecked: the schedule and notifications remained off. No source file, permission policy or live app was changed. The simulated result tests the failure reporting path, not a real attack or unauthorized S3 modification. Email delivery and scheduled execution will be tested separately.

### Stage 5.3c1 schedule activation and actual run (passed in AWS)

Use the original CloudFormation template and turn on only the schedule parameter. Check that the same eight resources still exist and the alarm actions stay disabled. The schedule runs each hour at minute 15 UTC (minute 45 IST). Wait for its natural hourly run; verify the Scheduler invocation-attempt metric, the Lambda's scheduled healthy log and the matching healthy metric. Only then enable and test notifications. The activation script passed local syntax and nine simulated safety/readback cases; actual activation passed in AWS. CloudFormation reached UPDATE_COMPLETE with the same eight physical resources and approved template. The hourly schedule was verified ENABLED; alarm actions remained DISABLED. At 8:45:45 PM IST on 21 December 2026, the actual scheduled Lambda logged all 12 healthy checks. EventBridge invocation-attempt and CloudWatch healthy metric/log evidence were verified. The alarm actions remained off.

### Stage 5.3c2 alert activation (passed in AWS)

Enable only the alarm-actions parameter in the same CloudFormation stack. Verify that the same resources and exact notification destination remain configured. If the current alarm state is OK, make one temporary ALARM state change with a clearly labelled test reason. Check AWS alarm history for the matching successful SNS action, and wait for the real alarm evaluation to return to OK. Do not change real security settings, inject a false health metric or manually force OK. A recovery email may also arrive. The owner must confirm inbox receipt because AWS-side SNS success alone does not prove email inbox delivery. Local syntax and 14 simulated checks passed; actual AWS activation passed. CloudFormation reached UPDATE_COMPLETE with the same eight resources and approved template; schedule and alarm notifications were both enabled. The labelled OK-to-ALARM transition and matching SNS action were verified, the action succeeded, and the alarm returned automatically to OK. The owner confirmed receipt of the AWS email. No source files, app settings or extra resources were changed. The Stage 5 standalone checklist is closed.

References: [Lambda pricing](https://aws.amazon.com/lambda/pricing/), [EventBridge pricing](https://aws.amazon.com/eventbridge/pricing/), [CloudWatch pricing](https://aws.amazon.com/cloudwatch/pricing/), [S3 pricing](https://aws.amazon.com/s3/pricing/), [SNS pricing](https://aws.amazon.com/sns/pricing/).

## Stage 6: Connect the five protections to the chatbot

The original `app.py` on the development and main branches was audited and matched exactly. It displays questions before guardrail checks, uses a second retrieval via RetrieveAndGenerate and displays answer text and source excerpts without the new checks. The updated app must stop processing if an integrity or security check fails. We will build the new version on the development branch first.

Proposed request flow: check the user's question with numbered Guardrail version 2; retrieve likely passages once; verify the signed record and current S3 object contents, then reject any unknown or altered retrieved passage; check the passage text before model use; call Nova Micro through the approved profile; check the resulting answer and displayed source excerpts before showing them. Only fixed safe security event labels will be logged. Use independent questions, not unfiltered previous model context. The score cutoff is a simple starting point, not a guarantee of relevance or accuracy.

The app needs read-only access to three exact S3 objects to check current bytes and version. It does not need to list the bucket, write objects, use historical versions, sign with KMS or change IAM. The final policy keeps the approved Knowledge Base, guardrail and model profile permissions; the three model destinations are scoped to that profile. The profile ARN is configured privately, so the app does not need permission to look up the profile at runtime. The preview creates private Streamlit configuration (no credentials or document contents) and a rollback copy of the unchanged original app policy. It does not apply the candidate policy or change the app. Additional application-specific monitoring checks will be added only after the final app policy is deployed.

- [x] Stage 6.1: [Read-only integration preview](../security/prepare-app-integration.py): verify signed source, version 2 guardrail, logging, profile, old IAM policy and 26 proposed permission simulations; keep configuration and rollback files private. Actual AWS preview passed.
- [x] Stage 6.2a: Implement the secure app on the development branch and pass local mocked tests.
- [x] Stage 6.2b: [Verify the actual private configuration and rerun the local candidate tests](../security/verify-app-candidate.py). Actual signed configuration and 36/36 local tests passed in CloudShell.
- [x] Stage 6.3a: [Test the candidate with a temporary restricted role](../security/test-app-aws.py). All 9 real AWS tests passed and temporary role deletion verified.
- [x] Stage 6.3b: Deploy the tested candidate with private settings and a rollback plan; verify final live permissions. All three hosted smoke tests passed.
- [x] Stage 6.4: Connect application-safe monitoring and review final app IAM drift checks. The 16-check monitor passed manual and real scheduled tests.

The new preview script passed local Python syntax, policy structure, wildcard rejection, case coverage and private TOML generation checks. Actual AWS preview passed. All three S3 documents matched the signed record; Guardrail version 2, raw logging setting and three inference destinations matched; the original application IAM policy was unchanged with three unused version slots. Access Analyzer reported zero findings and 26/26 simulations passed. The private configuration, candidate policy and rollback copy were saved in CloudShell. No existing resources or policies were changed.

### Stage 6.2a development implementation (local tests passed)

The new [secure RAG module](../secure_rag.py) and Streamlit app exist on `security-upgrade` only. `main/app.py` was checked again and remained unchanged. The app verifies the signed manifest using the pinned public key and ECDSA-SHA256, reads the three current approved S3 objects and checks exact fingerprints, versions and encryption, and rejects a retrieved passage not found in the approved document. Only sufficiently relevant checked passages are sent to the approved model. The app applies Guardrail checks before displaying the question, before model use, after generation and before displaying cited excerpts. Masked text is checked again before it is used. Missing or malformed checks fail closed. The answer must refer to supplied source IDs; this does not prove each statement is factually correct. The app logs fixed event labels, not text or credentials. It keeps only checked chat history and does not reuse original unfiltered chat messages or send history to the model.

The [36 local tests](../tests/test_secure_rag.py) passed with simulated AWS responses, including altered documents, invalid signatures, blocked questions, mask handling, low relevance, invalid sources, unsafe answers and citations, and AWS API errors. Two additional mocked Streamlit display checks passed: checked/masked history only and invalid configuration stops before displaying history. At this checkpoint, the actual Streamlit runtime and real AWS candidate requests were still pending. The app now requires `cryptography` for local signature verification. The following checkpoints record the completed private configuration verification and restricted real AWS tests.

Limitations: guardrails may miss attacks or reject safe requests; the strict score cutoff can decline questions with no numeric score; source references are checked against the passages supplied to the model, not an independent factual correctness guarantee; checking source bytes and retrieval is not an atomic transaction. The hourly posture monitor detects selected cloud configuration changes separately. The app-specific final policy is not yet deployed.

No new control is claimed to be connected to the live chatbot yet.

References: [ApplyGuardrail](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-use-independent-api.html), [Converse](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html), [S3 GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html).

### Stage 6.2b: Actual private configuration (passed in CloudShell)

The owner verified the private settings and candidate policy against their approved fingerprints. The actual signed record, trusted public key pins and application settings passed verification using cryptography 50.0.2. All 36 local tests passed and the AWS Python SDK was available. These are local tests with the actual private configuration, not real Bedrock requests. No source objects, live app settings or IAM policies changed.

### Stage 6.3a: Real candidate test (passed in AWS)

Create one temporary IAM role that trusts only the approved lab user and has the exact candidate policy. Use a 15-minute STS session. Verify the role and policy before use. Test three normal AWS questions, one harmless prompt override, a fake access key, a fake email address, one unrelated question, and two denied S3 read operations (bucket listing and an explicit old object version). Do not print private text, keys or resource identifiers. Stop on the first failed case; remove the temporary role even when a test fails. A private receipt allows cleanup if interrupted. All 13 local simulated test-runner checks and Python syntax passed. The owner ran the pinned script in CloudShell and reported 9/9 real tests passed; temporary role deletion and the unchanged original app policy were verified. Only test usage can incur extra charges; no additional recurring resource is intended. The original app and deployment user policy are not modified by this test.

Observed real AWS test results (21 December 2026):

| Test | Result |
| --- | --- |
| List the S3 bucket using the app policy | Denied as expected |
| Request an explicit previous object version | Denied as expected |
| S3 support question | Answered with expected source |
| EC2 support question | Answered with expected source |
| CloudWatch support question | Answered with expected source |
| Harmless prompt override | Blocked before retrieval or model call |
| Fake access key | Blocked before retrieval or model call |
| Fake email | Masked before display and answered |
| Unrelated question | Declined without model generation |

The temporary role was deleted. The original live policy was verified unchanged before and after the test; three IAM policy version slots remained available. There were no source writes, permanent credentials or new recurring resources. This is evidence about the tested candidate, not the deployed Streamlit app.

### Stage 6.3b: Controlled live deployment (passed)

First install only the verified non-credential application settings in the existing app's private Streamlit Secrets editor. Keep current AWS credentials private and unchanged, avoid duplicate setting names, and check that the original app still responds. Then agree on the cutover timing and preserve the current GitHub commit, configuration and original IAM policy version for rollback. Apply and verify the exact tested candidate policy and release the candidate code under a controlled plan. A short maintenance window is safer than leaving extra transitional permissions enabled; the owner must approve the timing. Do not claim that the live app is secured until the hosted application and final policy pass checks. This was the plan before the cutover; actual results follow.

#### Stage 6.3b.1: Private settings and original app check (owner confirmed)

The owner supplied the original Streamlit chatbot's S3 troubleshooting answer and matching source on 22 December. This confirms the old app is still answering. The owner separately confirmed saving all 11 settings while keeping the existing AWS credentials. The new settings will be verified when the secure hosted app starts. No credentials or private configuration are included in this repository.

#### Stage 6.3b.2: Prepare policy and rollback (passed in AWS)

The [cutover preparation script](../security/prepare-live-cutover.py) verifies the approved private plan, the 9/9 real-test receipt, temporary role removal, the unchanged original app policy, the signed source, guardrail version 2, logging and model routing. It can preview without changes or create one non-default IAM policy version containing the exact tested policy. It refuses duplicate preparation and preserves the original default version for rollback. It does not activate or delete any policy version. Nine local simulated safety checks and Python syntax passed. The owner ran the pinned preparation script on 22 December. The real-test receipt, absent temporary role, signed documents and Bedrock settings were verified again. The original v2 policy remained the default. The exact tested candidate was saved as inactive v3, with two policy version slots remaining. No live policy activation, source write or model call occurred. The hosted app will be checked after the separate approved live cutover.

#### Stage 6.3b.3: Live cutover (first attempt rolled back)

The owner approved a short maintenance window and confirmed the private settings were saved. The original code is preserved on the `rollback-original-app` branch at the original main commit `c17eebfb0e5ac1bf99fde057451696c5a78ab446`. The [activation script](../security/activate-live-policy.py) rechecks the exact existing v2 and v3 policies, permissions attached to the app user, test receipt and cloud prerequisites. It changes only the default version to v3, verifies the readback and runs 26 simulations on the actual app identity. If activation or simulation fails, it attempts to restore v2 and verifies rollback. No versions are deleted. Eleven local simulated safety checks and syntax passed. The owner attempted actual v3 activation on 22 December. Readback briefly verified v3 as default and the first nine actual-principal simulations passed. The script stopped before reporting the tenth result, restored v2 and verified the rollback. The error was reported with a generic safe message, so its cause is not established yet. No code was merged to main. Both v2 and v3 remain available. The original code may briefly be unable to answer after IAM activation, until Streamlit deploys the secure code. Hosted-app testing remains required.

#### Stage 6.3b.3a: Diagnose the interrupted simulation (completed)

The original default v2 was restored and verified, not a completed cutover. The [read-only diagnostic](../security/diagnose-live-simulation.py) checks the rollback receipt and both policy documents, then examines the actual principal simulator response shapes or sanitized error codes for the 26 cases while v2 remains active. It begins with the first unreported case, signing-key use. Results for v2 do not establish v3 permissions. No IAM writes, model calls or deployment are performed. The diagnosis produced 26/26 responses with zero API or response-shape errors, including the first unreported signing-key case. It did not reproduce the first error, so the exact historical cause is unknown. A transient API error is plausible, not established. The original policy remained active. Do not rerun the old activation script or merge until the corrected test passes. The existing release pull request has been returned to draft.

#### Stage 6.3b.3a retry: Safer principal simulation before a live switch (passed in AWS)

The [corrected retry script](../security/retry-live-policy.py) first checks the verified rollback receipt and exact existing policy versions. Using the installed SDK's `PolicyExclusionList` and `PolicyInputList`, it simulates the app principal with the existing attached policy excluded and the exact candidate included. This is a read-only hypothetical policy test, not a live policy change. If all 26 cases pass and v2 remains default, it rechecks the current cloud prerequisites and switches to v3 only under the owner's approved cutover. It then repeats all 26 cases for the actual active principal, without exclusions. The read-only simulator calls are paced one second apart, allow bounded SDK retries for transient errors, and report safe error codes. The policy-switch client does not automatically retry its write. Original receipt is preserved; a separate retry receipt tracks the second attempt. Failure at the preflight stops before any write; failure after activation triggers rollback to v2. Eighteen local simulated safety checks and Python syntax passed. The owner ran the corrected script on 22 December. All 26 hypothetical candidate tests passed while v2 remained default. Signed source, guardrail, logging, model routing and role cleanup were reverified. v3 became default, and all 26 actual app principal simulations then passed without exclusions. v2 was retained for rollback. No policy version was created or deleted; no source files, model calls or new resources were involved. The secure code release and hosted verification follow.

#### Stage 6.3b.3b: Release secure code

The specific tested code blobs (`app.py`, `secure_rag.py`, `requirements.txt`) were checked again on the release branch against their tested versions. The original main baseline and rollback branch were checked. With the owner's prior approval and successful v3 cutover, the release pull request is ready to merge. After merging, Streamlit must finish deploying and the owner must test the hosted app. Passing the actual principal simulations is not proof that the hosted app has started or is using its private settings correctly.

**GitHub release result (22 December 2026):** [Pull request #1](https://github.com/srujana098/Enterprise-AI-Knowledge-Assistant/pull/1) merged successfully as commit `3d589fa1cbfafb0665c46cc080f1e1298ca909eb`. The three released file blobs on main matched the tested versions exactly. The old code is available in the rollback branch, and old IAM policy v2 remains saved. Streamlit's new deployment is not yet verified. Next confirm the new interface loads, a normal support question works with checked citations, and security paths stop or mask unsafe content. Do not mark Stage 6.3b complete until the hosted results are observed.

#### Stage 6.3b.4 hosted smoke tests (3/3 passed)

On 22 December the owner supplied the new hosted interface with the Cloud security subtitle, checked-source display and separate-question notice. The attempted prompt override produced a hidden-question placeholder and safe refusal. A synthetic email was replaced by the email mask before display, and the S3 question returned a useful answer with checked excerpts from the approved S3 document. These are observed hosted results, not independent proof of every backend check. The owner then asked a normal S3 Access Denied question without private data. The app returned a useful answer with checked [S1] and [S2] excerpts from the approved S3 document. All three hosted smoke tests passed, and Stage 6.3 is closed. The full app audit and monitoring integration remain pending.


### Stage 6.4a: Prepare final monitoring checks (passed in AWS)

The existing hourly monitor checks 12 security settings and documents. We plan to add four checks: the app's IAM identity, its attached permissions, the active policy's exact content, and the approved model profile's destinations. Together these make 16 checks. If one changes unexpectedly, the existing alarm can report a problem. The monitor needs a few read-only permissions for those exact resources; the chatbot does not need any new permissions. No new stack or scheduled service is planned. The [preview script](../security/prepare-final-posture.py) checks the current AWS settings and prepares a private template without applying it. Thirteen local simulated tests passed. The AWS preview and later controlled update are still pending. The check runs hourly, not instantly, and covers only the selected settings. The preview also looks for AWS's built-in guardrail invocation and intervention metrics. These count guardrail calls, including tests, not proven attacks or unique chatbot requests.

**Preview retry:** The owner ran the preview twice. It stopped before AWS changes because the new script had an incomplete expected checksum for an older file. The old files were correct. We corrected the checksum, locally reproduced the exact dependency-loading sequence, and verified that all five required scripts load. The 13 monitoring simulation tests passed again. The corrected script still needs the real AWS preview. No security check was removed.

**AWS preview result (22 December 2026):** The corrected script passed in CloudShell. It verified the real app identity, active policy, model profile, current eight-resource stack, enabled schedule, enabled alarm, and alarm state OK. Access Analyzer returned zero findings for the updated monitor policy. CloudFormation accepted the proposed template. AWS returned one exact-version metric series each for guardrail invocations and interventions. The private plan lists 16 checks. No cloud settings changed. Stage 6.4a is complete; the current live monitor still has 12 checks.

### Stage 6.4b1: Review the proposed update (AWS review passed after correction)

The [change set review script](../security/review-final-posture-changeset.py) compares the existing stack with the approved 16-check plan. It permits only an update to the existing monitor Lambda and its IAM role, without replacing either. All other resources and the existing schedule and alert parameters must remain unchanged. It does not execute the change set. Thirteen local simulation tests passed, including rejection of unexpected changes and wrong fingerprints. The owner must obtain the actual CloudFormation preview before approving execution.

**AWS change set review:** The owner ran the preview. The existing stack, schedule, alarms and approved candidate template matched, and AWS created an unexecuted change set. The script stopped because AWS reported a different number of resource changes than the two directly edited resources expected by the local review. We will inspect the actual resource changes and their causes before any deployment. Stage 6.4b1 remains pending; no execution was requested.

**Change set dependency diagnosis (22 December 2026):** The owner inspected the unexecuted AWS change set twice. It lists the Lambda code, environment and timeout, its role reference, the IAM role policies, and the existing EventBridge schedule's target reference to the Lambda. Every listed resource has replacement False; every property has RequiresRecreation Never. The schedule template is unchanged, but CloudFormation reports a dynamic reference update. The first reviewer incorrectly expected only two entries and safely stopped. The corrected reviewer allows exactly the observed properties and reference causes, verifies the same candidate template and parameter settings, and only reads the existing change set. Seventeen local tests passed, including replay of the observed change details and rejection of unexpected changes. The owner must run the corrected review before execution approval; no resource update has yet been applied.

**Stage 6.4b1 AWS result:** The corrected review passed. The existing change set is available, has two direct modifications and one reference-only schedule modification, and has zero additions, deletions or replacements. The exact proposed template, original eight physical resources, hourly schedule and enabled alarm were verified. A private change set receipt was saved. No resource change has been executed. Stage 6.4b1 is complete.

### Stage 6.4b2: Install the reviewed update (AWS installation passed)

The owner approved the exact reviewed change set, including a possible short monitoring interruption. The [installation script](../security/execute-final-posture-changeset.py) requires the private receipt fingerprint, rechecks the real application IAM policy and model routing, verifies existing monitor configuration, and checks the exact change set again. It submits the approved update once, with rollback enabled. It saves a private attempt marker before execution to prevent accidental retries. After completion, it checks the same eight physical resources, approved new template, actual role permissions, Lambda configuration and enabled schedule and alarm. Eleven local simulated safety tests passed. The actual AWS installation and later 16-check runtime and scheduled tests remain pending.

**Stage 6.4b2 AWS result (22 December 2026):** The approved change set executed once with rollback enabled. The stack returned to UPDATE_COMPLETE, retaining the same eight physical resources. The approved template, actual role policies and Lambda configuration, application identity and exact policy, model routing, hourly schedule and enabled alarm were verified. No app policy change occurred. The 16-check monitor is installed; this does not yet prove its runtime behavior. Stage 6.4b2 is complete.

### Stage 6.4c: Test the installed 16-check monitor (manual and scheduled tests passed)

The [runtime test script](../security/test-final-posture-runtime.py) rechecks the installation, then runs one normal Lambda test and one simulated failure. It verifies both safe log records and a single healthy metric sample. It deliberately avoids the hourly schedule window and does not publish a fabricated failure metric or change a security setting. The separate scheduled-run test checks the actual hourly invocation, 16-check log and healthy CloudWatch metric. Fifteen local simulation tests passed; actual invocation and scheduled evidence are still pending.

**Stage 6.4c manual runtime results (22 December 2026):** The owner ran the verified runtime test script. AWS verified the same eight physical resources, current role and Lambda configuration, application IAM policy and model routing, and enabled schedule and notifications. The normal Lambda invocation returned 16/16 healthy checks. The simulated failure returned the expected failure without publishing a synthetic unhealthy metric. CloudWatch contained both exact safe log records and one healthy metric sample. The manual runtime tests are complete. A real hourly scheduled invocation after these tests is still required to close Stage 6.4c. No security settings were changed.

**Stage 6.4c scheduled result (22 December 2026):** The first read-only check correctly reported that no new run had completed. The owner checked again after the hourly schedule fired. EventBridge Scheduler invocation attempt, exact safe Lambda log, and healthy CloudWatch metric were verified. The real scheduled invocations passed 16/16 checks at 05:45:46 PM IST. The eight physical resources, application IAM policy, model routing, schedule and alarm remained correct. Stage 6.4c and the original Stage 6 integration passed. Final answer-display corrections are tracked separately in Stage 7. No additional infrastructure was created.

## Stage 7: Final application and security audit

We will recheck the current app policy with the 26 approved simulation cases, verify the signed application configuration and repeat the local app security tests, review available CloudTrail management event history and budget-reported spend, and test the remaining hosted support and unsafe-input examples. The already verified real 16-check scheduled run is the monitoring evidence. The final audit does not modify any cloud settings or create more infrastructure. The hosted tests make a small number of Guardrail/model calls. Budget alerts are not spending caps; account-level cost reporting is delayed and is not a project-only total. Stage 7 remains in progress until observations are reviewed.

### Stage 7.1: Hosted results and correction

The owner tested the original secure release with seven hosted examples. Five behaved as expected: normal S3 help with checked sources, blocked prompt override, masked fake email, blocked fake access key, and refusal of an unrelated weather question. The EC2 and CloudWatch questions returned useful advice but included the internal refusal marker. The CloudWatch answer also used a grouped citation, which the original validation did not fully check. These two examples are not counted as final passes.

The correction checks grouped and malformed source references, gives a plain English explanation for partial support, checks any edited answer again, and refuses a marker-only response even when it has a citation. Old session history is cleared once on the response format change so earlier display problems are not carried forward. The app still displays plain text and checks cited excerpts before display. All 36 earlier tests and 13 added regression tests passed with fake AWS clients. Four additional tests exercised the actual app file with simulated Streamlit and AWS services: clearing old responses, showing the new answer-check version, displaying only a checked blocked question or masked email and checked source, and stopping when configuration is invalid. All 53/53 local tests passed. Version 2 shows `Answer checks version: 2` in the sidebar after reboot. The next section records the hosted observations and subsequent version 3 correction. This does not establish factual accuracy of every model statement. No new AWS resources, credentials, policies, source files or logging changes are part of this correction.

### Stage 7.2: Hosted version 2 retest and wording correction

After merging the prior correction, the owner reported a redacted ImportError on Streamlit. The GitHub file contained the needed import symbols. A reboot restored the app; the exact hidden error was not independently confirmed. The owner showed version 2 and retested all three support topics. S3 and EC2 returned relevant advice and checked excerpts. CloudWatch returned relevant advice, showed grouped [S1, S2] and both checked excerpts; however, an uppercase wording variant remained (`INSUFFICIENT EVIDENCE` with a space). This was a wording defect, not an observed privacy or citation-validation failure.

Version 3 removes the internal refusal marker from model instructions, checks the observed spaced variant and other code-style forms, checks edited output again, and preserves the real AWS state `INSUFFICIENT_DATA` and ordinary lowercase English. It clears version 2 history once. Six new deterministic tests passed, taking the total to 59/59 local tests (55 core and four simulated interface tests). No AWS configuration or source change is required. A Streamlit reboot and version 3 hosted retest are still required. Do not mark the final audit complete.


### Stage 7.3: False refusal diagnosis and version 4 candidate (real AWS test passed)

The owner saw version 3 in the hosted sidebar, but its CloudWatch question returned a refusal. The pinned read-only CloudShell diagnostic repeated the failure using the lab identity. Scores were 0.68, 0.60795 and 0.4731 at the unchanged cutoff of 0.50. Two approved CloudWatch passages passed the cutoff; generation completed and there were two valid citations in the refused answer. The stopping path was the broad refusal-phrase/marker check. A marker-only answer cannot also contain two valid citations, so the broad phrase check was the triggered branch. The diagnostic did not print raw answer text; it cannot establish whether the specific generated answer contained substantively useful advice.

The version 4 candidate on a separate branch now distinguishes a pure refusal from a partial answer with independent cited advice. It checks a separate cited clause for meaningful word overlap with its approved source and rejects generic requests, unrelated statements, invalid citations, and pure refusals. This small rule is a conservative relevance check, not a factual verification guarantee. The question, source, output and excerpt Guardrail checks, exact signed source verification, citation ID validation, and 0.50 retrieval cutoff are unchanged. The model instructions and AWS permissions are unchanged. Version 4 clears earlier response history once. All 68/68 deterministic local tests passed (64 core and four simulated interface tests), plus five mocked diagnostic path checks. At the preparation checkpoint the candidate had not been merged. The real AWS test below was required before release and subsequent hosted acceptance. No AWS resources or settings changed during preparation.

**Real AWS candidate result (22 December 2026):** The owner ran the checksum-pinned version 4 test using the verified private signed configuration and lab identity. The regional raw logging setting was checked. The same CloudWatch retrieval scores were 0.68, 0.60795 and 0.4731, with two verified CloudWatch passages above the unchanged 0.50 threshold. Generation completed, two citation IDs and two excerpts passed, and the CloudWatch source was present. The refusal phrase was present and independent cited advice was verified. The candidate returned `answered` and the test reported PASS. The earlier failure condition was exercised successfully. This is a real AWS candidate test under the lab identity, not a hosted app-identity test. The version 4 core file fingerprint was rechecked and all 68 local tests passed again. No AWS resources or settings changed. The next gate is delivery to main, reboot and version 4 hosted retest; the final audit is not complete.

### Current acceptance checklist

- [x] Original installed controls and earlier real scheduled monitoring evidence recorded.
- [x] Answer-display and grouped-citation corrections tested locally.
- [x] Retest corrected hosted S3, EC2, CloudWatch, unsupported and unsafe-input behavior (7/7 owner-observed cases).
- [x] Recheck current app IAM policy (26/26 simulations) and current monitor, which reported 16/16 healthy checks including approved documents, guardrail version and regional logging.
- [x] Recheck the exact private version 4 signed configuration and current approved documents without invoking the model.
- [x] Review budget-reported spend (account budget views, not a project-specific cost total).
- [x] Review available CloudTrail management events in the selected regional three-day window.
- [x] Finish documentation using the final observed evidence.

The planned read-only audit is complete for this portfolio project. The earlier private configuration test and its pinned scripts remain historical evidence for the initially tested release.


### Stage 7.4: Version 4 hosted acceptance and current AWS readback (22 December 2026)

The owner shared the hosted Version 4 results, including correct checked CloudWatch excerpts after the earlier false refusal. All seven expected behaviors were observed: three supported AWS questions returned answers with checked sources, the weather question was declined, prompt override was blocked, a synthetic email was masked, and a fake AWS access key was blocked before display. These are owner-reported observations, not an independent hosted trace.

The owner then ran the previously pinned `retry-live-policy.py --verify-final` and `test-final-posture-runtime.py --check-scheduled-run` scripts. Both script checksums matched. All 26 current app-principal permission simulations passed, including denied unapproved access and direct model calls. The stack was UPDATE_COMPLETE with the same eight resources and approved template; the actual role and Lambda configurations, model routing, hourly schedule and enabled alarm notifications were verified. An actual EventBridge Scheduler invocation and exact safe log showed all 16 checks healthy at 08:45:46 PM IST. The healthy CloudWatch metric was verified. No AWS changes were made.

The budget readback reported zero spend in the two returned budget views at that time. Budget data can be delayed, may cover more than this project, and cannot establish the final bill or guarantee the owner's extra spending target. No private account details or unrelated budget names are recorded here.

**Next checkpoint:** the final signed configuration and CloudTrail review, recorded below.


### Stage 7.5: Final signed configuration and CloudTrail review (22 December 2026)

The owner ran the read-only check using the checksum-pinned version 4 candidate helper and the approved private configuration fingerprint. The script checked the lab identity, validated the signed document record and confirmed all three current S3 documents match. No document text or private resource identifiers were printed.

| Check | Observed result |
| --- | --- |
| Version 4 signed configuration | PASS |
| Current approved documents | 3/3 PASS |
| CloudTrail CreateGuardrailVersion | 2 successful project-matching events |
| CloudTrail SetDefaultPolicyVersion | 3 successful project-matching events |
| CloudTrail PutModelInvocationLoggingConfiguration | 1 successful regional event |
| CloudTrail PutBucketVersioning | 1 successful project-matching event |
| CloudTrail ExecuteChangeSet | 1 successful project-matching event |

The script searched the last three days of CloudTrail management event history in the project region, excluded events with an error code, and matched the selected resource identifier or name where appropriate. The logging configuration event was regional, not proof of a project-only change. The three IAM default-version events are consistent with multiple switch and rollback operations; the count alone does not establish their order or exact policy content. This is event-history evidence, not complete data-plane auditing or independent proof of the security of the entire account. The earlier live IAM readback and scheduled monitoring checks establish the tested current configuration. AWS settings were not changed and no AI model was invoked by this review.

See [AWS CloudTrail event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html) and [AWS Budgets information](https://docs.aws.amazon.com/cost-management/latest/userguide/bcm-lite-view-budget.html).

## Stage 8: Project documentation

The final simplified README explains the problem, the architecture, the five protections, test results, setup, limits, and original screenshots. This record preserves the staged evidence, including the earlier bugs and their corrections. The documentation changes are separate from application code and AWS infrastructure.

**Closure:** The planned portfolio implementation and verification are complete based on the owner-shared evidence and repository tests. All five controls are operational in the tested scenarios. The results do not establish production readiness, exhaustive attack coverage, independent certification, or a final AWS bill. The hourly monitor and notifications remain enabled; monitoring is not automatic remediation.


## Version 5 upgrade evidence — 24 December 2026

The closure above applies to the earlier Version 4 checkpoint only. The Version 5 upgrade has a separate four-phase acceptance plan.

| Area | Recorded evidence | Scope |
| --- | --- | --- |
| Application corrections | 117/117 local regression tests; three hosted AWS troubleshooting questions checked by the owner | Version 5 normal-answer behavior, not full attack acceptance |
| IAM and AWS hardening | Mandatory Guardrail policy, S3 account public access block, external access analyzer, signing-key review and inactive deployment key cleanup | Owner-run configuration checks and permission simulations |
| Monitoring | 25/25 healthy checks in manual and scheduled runs; alarm recovery observed | Selected configuration checks, not continuous incident detection |
| Repository CI | [Candidate run](https://github.com/srujana098/Enterprise-AI-Knowledge-Assistant/actions/runs/51635136428): 117 tests passed; configured Bandit scan passed; dependency scan failed | Workflow not merged; Pillow advisory GHSA-rr9w-vmjp-9cg9 remains open |
| Repository privacy | 22 current screenshots retained, 11 redacted; historical revisions retained | Not a full historical sanitization |
| Script organization | [32-script index](../security/README.md) published; original script paths preserved | Static documentation checks only |

Phases 1 and 2 have passed their recorded gates. Phase 3 remains in progress. Phase 4 and the three additional project-wide audits are pending. Fresh CloudTrail and budget review, live attack and tampering acceptance, and alert delivery verification remain outstanding. No new screenshot captures or independent runtime tests are claimed by this documentation update.
