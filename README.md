# Enterprise AI Knowledge Assistant

**An AI chatbot that helps people solve common AWS problems by reading support notes.**

Built with Amazon Bedrock, Amazon S3, RAG, IAM, Python and Streamlit.

> **Status:** The five security protections are installed. The first secure release passed 36 local tests, nine real AWS candidate tests and three hosted smoke tests. The restricted IAM policy passed 26 permission simulations. The hourly monitor passed 16 checks in a real scheduled run. Answer checks version 2 loaded after a reboot. S3 and EC2 answers passed, and both grouped CloudWatch source excerpts appeared. A wording variant in the CloudWatch answer required one more correction. Version 3 had an unnecessary CloudWatch refusal. The real AWS diagnostic identified the cause. Version 4 passes 68 local tests and a real CloudWatch candidate test under the lab identity; hosted retesting and the final AWS audit are pending.

[Private live demo](https://enterprise-ai-knowledge-assistant-jprjlvxltm25xan2mctpjq.streamlit.app/) (the owner must invite you first) | [Security upgrade progress](docs/security-upgrade-progress.md) | [All project screenshots](screenshots/SCREENSHOT_INDEX.md)

## 1. What problem does this project solve?

A cloud engineer may have many support documents and need to find an answer quickly.

Instead of searching each document by hand, the engineer can ask a question in this chatbot. It looks for useful information in the documents, creates an answer and shows the source.

The chatbot gives advice. It does **not** change AWS resources or fix them automatically.

## 2. What can I ask?

The Knowledge Base has three original sample training documents. They are not official AWS support guides.

| Document | Example question |
| --- | --- |
| `01-ec2-troubleshooting.txt` | Why can't I connect to my EC2 instance? |
| `02-s3-access-denied.txt` | How do I fix an S3 Access Denied error? |
| `03-cloudwatch-alarms.txt` | How do I investigate a CloudWatch alarm? |

If the chatbot cannot find enough useful information, it should say so instead of showing unrelated sources.

## 3. How does the secured chatbot work?

```mermaid
flowchart TD
    U[User asks a question] --> G[Check and mask question]
    G -->|Allowed| V[Verify signed record and current S3 files]
    G -->|Blocked| N[Stop safely]
    V -->|Verified| K[Find up to 3 matching passages]
    V -->|Failed| N
    K --> P[Check matching passages and private data]
    P -->|Enough safe information| M[Nova Micro writes answer from checked passages]
    P -->|Not enough or unsafe| N
    M --> A[Check answer and cited excerpts]
    A -->|Safe| O[Display answer and sources]
    A -->|Unsafe| N
    H[Hourly security monitoring] --> C[CloudWatch alarm and SNS email]
```

1. The guardrail checks the question before the app displays it or uses it to search.
2. The app checks that the three approved S3 files still match their signed record.
3. Bedrock Knowledge Bases finds up to three useful passages. The app checks that each passage belongs to a verified file.
4. The guardrail checks those passages. If there is enough safe information, Nova Micro writes an answer.
5. The app checks the answer and cited excerpts before showing them.
6. A separate hourly monitor checks selected AWS security settings and can send an email alert when the alarm detects a problem.

**RAG means Retrieval-Augmented Generation.** Find useful information first, then use AI to write the answer. The relevance score of 0.50 is a starting value, not a guarantee of accuracy. If checks fail, the app stops rather than showing unverified information.

## 4. AWS services used

| Service or tool | What it does here |
| --- | --- |
| Amazon S3 | Stores the support notes. |
| Bedrock Knowledge Bases | Finds useful parts of the notes. |
| Amazon Nova Micro 1.0 | Writes an answer from the information. |
| Boto3 | Lets Python talk to AWS. |
| AWS IAM | Gives the chatbot only the permissions it needs. |
| Bedrock Guardrails | Checks questions, passages, answers and shown source text. |
| AWS KMS | Signs the record of approved documents. |
| AWS Lambda and EventBridge Scheduler | Run an hourly security check. |
| Amazon SNS | Sends the monitoring alarm email. |
| CloudWatch | Helps monitor AWS activity. |
| AWS Budgets | Sends a cost alert at a set amount. |
| Streamlit | Shows the chatbot in a browser. |
| GitHub | Stores the project code and documentation. |

The project uses AWS Region `us-east-1` and the Nova Micro inference profile `us.amazon.nova-micro-v1:0`.

## 5. What did we test in the original project?

These are earlier manual tests from 16 November 2026. The screenshots show the results.

| Test | Observed result |
| --- | --- |
| S3 Access Denied | Answer and S3 source shown. |
| EC2 connection problem | Answer and EC2 source shown. |
| CloudWatch alarm problem | Alarm answer and source shown; an EC2 monitoring excerpt also appeared. |
| Question about Mumbai weather | After a fix, the app declined the unsupported question without unrelated sources. |
| S3 question after the fix | The S3 answer and source still appeared. |
| Streamlit sharing | Private access setting checked. |
| Budget alert | Email recipient and early alert setting checked. |

On 21 December 2026, the owner also checked that the Knowledge Base was active, the earlier document sync showed three documents scanned with zero failures, and the live chatbot still answered the S3 question with the expected source.

These checks show the tested examples worked. They are not a guarantee for all questions or production workloads.

## 6. Security in the original project

- The app has its own IAM deployment user. It does not need administrator access.
- The new restricted app policy replaced the original broader policy. The original version is retained for rollback.
- Private AWS credentials belong in Streamlit Secrets, not in GitHub.
- The Streamlit demo is private. This is a sharing setting, not a custom login or per-user document access system.
- The S3 bucket has all four public-access block settings enabled and default AES-256 encryption, as observed in the Stage 0 check.
- A CloudWatch dashboard and an AWS budget alert were configured. A budget alert warns about cost; it does not stop spending.
- At the start of the security upgrade, the regional Bedrock raw text logging setting was enabled. We have now turned text data delivery off and verified the setting.

## 7. Security upgrade: five extra protections

These five controls passed their earlier tests and are connected to the app. The first secure release passed three hosted smoke tests. The final audit found two answer-display problems. The first fixes passed local tests and were checked on the hosted app. Version 3 fixed the wording variant but unnecessarily refused a supported CloudWatch question. Version 4 passed a real AWS candidate test; the hosted retest is still pending.

| Protection | Why we need it | Current status |
| --- | --- | --- |
| Bedrock Guardrails | Stop attempts to make the AI ignore its rules. | Version 1: 3/3 component tests passed. The active version 2 blocked the hosted prompt override. |
| IAM least privilege | Give the app only the access it needs. | Active policy: 26/26 preflight and 26/26 actual app-user simulations passed. |
| Sensitive data protection | Hide contact details and block detected secrets. | Guardrail version 2: 8/8 initial tests and 12/12 private-data tests passed; text logging off. Hosted fake email was hidden. |
| Document integrity | Check that approved files have not been changed. | Versioning and signature verified; 19/19 verification tests and 3/3 retrieval checks passed. Checked source excerpts appeared in the hosted app; final audit pending. |
| Security monitoring | Record security events and send alerts. | Standalone monitor complete: hourly checks and alerts enabled, actual scheduled run passed 12/12, test email received, alarm returned to OK. Updated monitor passed all 16 checks in both manual and real scheduled runs. |

**What did we test?** All 36 local security tests passed for the first secure release. The temporary restricted role passed nine real AWS candidate tests: three normal support questions, a blocked prompt override, a blocked fake access key, a masked fake email, a declined unrelated question, and two denied S3 operations. The temporary role was removed. The first IAM switch was safely rolled back after an incomplete simulation. A read-only diagnosis and improved preflight followed; all 26 hypothetical tests and all 26 actual app-user simulations passed during the second switch. The original policy is preserved for rollback. Three hosted smoke tests passed: a blocked prompt override, a masked fake email with a useful answer, and a normal question with checked sources.

**What did we fix during the final audit?** The previous version could show an internal message instead of plain English and miss some grouped source references. The correction checks every source ID in grouped references, refuses invalid references, replaces that internal message with simple English, checks edited answers again, and clears old session history once so old display problems do not remain. Version 2 passed 53 local tests. After a Streamlit reboot, S3 and EC2 worked and both grouped CloudWatch sources appeared. CloudWatch still showed an uppercase wording variant, so version 3 removes the internal label from the model instructions and handles the known variants without changing the real AWS alarm state INSUFFICIENT_DATA. It clears older chat answers once. All 59 local tests passed (55 core tests and four simulated interface tests). They use fake AWS and Streamlit services. Version 3's hosted CloudWatch question was unnecessarily refused. A diagnostic confirmed that two relevant CloudWatch passages were found and the answer had two valid citations, but a refusal phrase triggered the app's full refusal. Version 4 keeps separate checked, cited advice while still refusing a response with no useful supported advice. All 68 local tests passed (64 core tests and four simulated interface tests). The real AWS candidate test also passed: two CloudWatch excerpts were checked and returned, with the refusal phrase present and independent cited advice confirmed. Look for **Answer checks version: 4** in the sidebar after reboot. The hosted retest is still pending. No AWS permissions, configured services or source documents were changed.

**Why are we reviewing logging?** Raw model logs may store full questions and answers for supported Bedrock APIs. Instead, we want to record safe events, such as "a request was blocked", without recording passwords or private messages. The logging setting applies to the region in the account. We kept the original log-query widget, added three privacy-safe metric widgets to the existing dashboard, and turned off text data delivery with the owner's approval. The existing log group and 14-day retention were preserved. Hosted prompt-block and email-mask tests passed; broader privacy checks remain part of the final audit.

See [the security upgrade progress and test record](docs/security-upgrade-progress.md) and [AWS's guide to model invocation logging](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html). The tests use fake examples, not real passwords or credentials. No security filter can catch every possible attack.

## 8. Project files

| File | What it is for |
| --- | --- |
| `app.py` | Chatbot interface; checks content before display. |
| `secure_rag.py` | Checks the signed documents, questions, model answers and shown sources before use. |
| `tests/test_secure_rag.py` | 64 local security and regression tests using fake AWS responses. |
| `tests/test_app_display.py` | Four local interface tests using fake Streamlit and AWS services. |
| `requirements.txt` | Python libraries used by the app. |
| `.gitignore` | Helps keep local files and credentials out of Git. |
| `restricted_role_test.py` | A small Bedrock test using a named local AWS CLI profile. It does not create or assume an IAM role. |
| `security/` | Separate scripts to prepare and test the new security controls. |
| `docs/security-upgrade-progress.md` | Security work and observed test results. |
| `screenshots/` | Screenshots of the original implementation. |

## 9. How to run the secured app

The code needs a private signed document record, guardrail, existing Knowledge Base, model profile, and the restricted IAM policy. Configure these for your own AWS account. The original code is preserved in the `rollback-original-app` branch.

You need Python 3.12, the AWS CLI, safe AWS authentication, access to an existing Knowledge Base and model, and the right IAM permissions.

Example for Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
aws login
aws sts get-caller-identity
python -m streamlit run app.py
```

Use another approved AWS login method if necessary. Running this code does not create a Knowledge Base. To use your own AWS account, prepare your own signed record and set the resource identifiers in private configuration. Do not hardcode AWS credentials or private settings in the code.

The utility scripts in `security/` help prepare and verify each control. Read their instructions before making AWS changes.

### How the app is hosted

Streamlit Community Cloud deploys from branch `main`, file `app.py`, using Python 3.12. Keep the app private and invite approved users only.

Set the AWS credentials in the private Streamlit Secrets editor. The names below are placeholders, not real keys.

```toml
AWS_ACCESS_KEY_ID = "SET_ONLY_IN_PRIVATE_SECRETS"
AWS_SECRET_ACCESS_KEY = "SET_ONLY_IN_PRIVATE_SECRETS"
KB_MIN_RELEVANCE_SCORE = "0.50"
```

The secure app also requires private resource settings and the signed record, signature, public key and trusted fingerprints. Use the private configuration produced by the integration preparation step. The sample above alone is not sufficient to start the secured app.

Do not share real keys in a README, screenshot, code file or chat. The current hosted setup uses long-term IAM user credentials; temporary credentials are better where the hosting platform supports them. Never give the chatbot administrator access to make it work.

## 10. What still needs improvement?

- The chatbot knows only three sample documents.
- It can give incorrect answers or miss relevant information. The score and answer checks are simple safeguards.
- Private sharing does not provide separate access rules for each document or user.
- The app has no formal load test or production availability guarantee.
- The secure version uses protected configuration instead of writing AWS resource IDs into the application code.
- AWS charges can apply. Budget alerts are not spending limits.
- The first release passed three hosted smoke tests and all 16 scheduled monitoring checks. The version 4 correction passed 68 local tests and a real AWS CloudWatch candidate test; its hosted retest and final AWS audit are pending.

## 11. Project screenshots

These are earlier project screenshots, not a live security audit.

| Knowledge Base | Chatbot answer |
| --- | --- |
| ![Knowledge Base ready](screenshots/06-bedrock-knowledge-base-ready.webp) | ![EC2 answer in Streamlit](screenshots/13-streamlit-ec2-troubleshooting-answer.webp) |

| Source document | AWS monitoring |
| --- | --- |
| ![Source excerpts](screenshots/14-streamlit-citation-source-excerpts.webp) | ![Earlier CloudWatch dashboard](screenshots/10-cloudwatch-bedrock-dashboard.webp) |

[See all 22 project screenshots](screenshots/SCREENSHOT_INDEX.md).

---

This is a hands-on portfolio project to learn Cloud, AI and Security. It is not an official AWS support service or a production-ready security platform.
