# Enterprise AI Knowledge Assistant

**An AI chatbot that helps people solve common AWS problems by reading support notes.**

Built with Amazon Bedrock, Amazon S3, RAG, IAM, Python and Streamlit.

> **Status:** The original chatbot works as a small learning project. The secure development version has passed its local tests and all nine real AWS tests using the proposed restricted policy on `security-upgrade`. The live chatbot on `main` is still unchanged.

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

## 3. How does the original chatbot work?

```mermaid
flowchart TD
    U[User asks a question] --> S[Private Streamlit chatbot]
    S --> B[Boto3: Retrieve]
    B -->|Find up to 3 passages| K[Bedrock Knowledge Base]
    D[Three sample documents in S3] --> K
    K --> Q{Enough relevant information?}
    Q -->|No| N[Say not enough information]
    Q -->|Yes| R[RetrieveAndGenerate: search documents and use Nova Micro]
    R --> O[Answer and sources in Streamlit]
```

1. The user types a question in Streamlit.
2. The app asks Amazon Bedrock Knowledge Bases to find up to three matching passages using the `Retrieve` API.
3. If no matches are found, or all returned numeric relevance scores are below the cutoff (default 0.50), the app does not ask the model to generate an answer. If no numeric scores are returned, the app uses its answer check later.
4. For a supported question, the app calls `RetrieveAndGenerate`. Bedrock uses the Knowledge Base and the Amazon Nova Micro model to make an answer.
5. The app shows the answer and short source excerpts. If the answer says that there is not enough information, the app hides the sources.
6. The user can ask another question or start a new conversation.

**RAG means Retrieval-Augmented Generation.** In simple words: find useful information first, then use AI to write the answer. It helps the model use our documents, but it does not guarantee that every answer is correct. The relevance score of 0.50 is a starting value chosen for this project.

## 4. AWS services used

| Service or tool | What it does here |
| --- | --- |
| Amazon S3 | Stores the support notes. |
| Bedrock Knowledge Bases | Finds useful parts of the notes. |
| Amazon Nova Micro 1.0 | Writes an answer from the information. |
| Boto3 | Lets Python talk to AWS. |
| AWS IAM | Controls what the app can access. |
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
- The account uses a custom app policy. Some permissions are still broader than we want, so we are improving it.
- Private AWS credentials belong in Streamlit Secrets, not in GitHub.
- The Streamlit demo is private. This is a sharing setting, not a custom login or per-user document access system.
- The S3 bucket has all four public-access block settings enabled and default AES-256 encryption, as observed in the Stage 0 check.
- A CloudWatch dashboard and an AWS budget alert were configured. A budget alert warns about cost; it does not stop spending.
- At the start of the security upgrade, the regional Bedrock raw text logging setting was enabled. We have now turned text data delivery off and verified the setting.

## 7. Security upgrade: five extra protections

We are building these protections on a separate branch. The live app and its IAM policy are unchanged.

| Protection | Why we need it | Current status |
| --- | --- | --- |
| Bedrock Guardrails | Stop attempts to make the AI ignore its rules. | Version 1: 3/3 component tests passed. |
| IAM least privilege | Give the app only the access it needs. | Final proposed policy: 26/26 simulations passed; not applied. |
| Sensitive data protection | Hide contact details and block detected secrets. | Guardrail version 2: 8/8 initial tests and 12/12 private-data tests passed; text logging off. Live app connection pending. |
| Document integrity | Check that approved files have not been changed. | Versioning and signature verified; 19/19 verification tests and 3/3 retrieval checks passed. Live app connection pending. |
| Security monitoring | Record security events and send alerts. | Standalone monitor complete: hourly checks and alerts enabled, actual scheduled run passed 12/12, test email received, alarm returned to OK. App integration pending. |

Next, connect all five protections to the chatbot. Check questions before displaying them, trust only verified documents, and check answers before showing them. The live app still uses its original code. The private app configuration and restricted candidate permissions were prepared in AWS. The development version has these checks. All 36 local simulated tests passed again in CloudShell using the actual verified private settings. All nine real AWS tests also passed using a temporary role with only the proposed permissions. The three normal support questions worked, the prompt override and fake access key were blocked before retrieval, the fake email was masked, the unrelated question was declined, and two forbidden S3 read operations were denied. The temporary role was removed. The live app still does not use these new checks; controlled deployment and hosted application tests are pending.

**Why are we reviewing logging?** Raw model logs may store full questions and answers for supported Bedrock APIs. Instead, we want to record safe events, such as "a request was blocked", without recording passwords or private messages. The logging setting applies to the region in the account. We kept the original log-query widget, added three privacy-safe metric widgets to the existing dashboard, and turned off text data delivery with the owner's approval. The existing log group and 14-day retention were preserved. Live application privacy tests are still pending.

See [the security upgrade progress and test record](docs/security-upgrade-progress.md) and [AWS's guide to model invocation logging](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html). The tests use fake examples, not real passwords or credentials. No security filter can catch every possible attack.

## 8. Project files

| File | What it is for |
| --- | --- |
| `app.py` | Secure candidate on this branch; original chatbot remains on main. |
| `secure_rag.py` | Checks the signed documents, questions, model answers and shown sources before use. |
| `tests/test_secure_rag.py` | 36 local security tests using fake AWS responses. |
| `requirements.txt` | Python libraries used by the app. |
| `.gitignore` | Helps keep local files and credentials out of Git. |
| `restricted_role_test.py` | A small Bedrock test using a named local AWS CLI profile. It does not create or assume an IAM role. |
| `security/` | Separate scripts to prepare and test the new security controls. |
| `docs/security-upgrade-progress.md` | Security work and observed test results. |
| `screenshots/` | Screenshots of the original implementation. |

## 9. How to run the original app

The original application is on the main branch. Switch to main before following the original setup below. The new development app also needs the private signed configuration and the newer restricted permissions, which are not yet deployed.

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

Use another approved AWS login method if necessary. Running this code does not create a Knowledge Base. To use your own AWS account, you must update the resource identifiers in the code and configure suitable permissions.

The development smoke-test script requires a local AWS CLI profile named `bedrock-chatbot-test`. It is a manual test, not a CI pipeline.

### How the original app is hosted

The original Streamlit app is deployed from branch `main`, file `app.py`, using Python 3.12. Keep the app private and invite approved users only.

Set the AWS credentials in the private Streamlit Secrets editor. The names below are placeholders, not real keys.

```toml
AWS_ACCESS_KEY_ID = "SET_ONLY_IN_PRIVATE_SECRETS"
AWS_SECRET_ACCESS_KEY = "SET_ONLY_IN_PRIVATE_SECRETS"
KB_MIN_RELEVANCE_SCORE = "0.50"
```

Do not share real keys in a README, screenshot, code file or chat. The current hosted setup uses long-term IAM user credentials; temporary credentials are better where the hosting platform supports them. Never give the chatbot administrator access to make it work.

## 10. What still needs improvement?

- The chatbot knows only three sample documents.
- It can give incorrect answers or miss relevant information. The score and answer checks are simple safeguards.
- The original app has private sharing, not separate access rules for every document or user.
- The original app has no formal load test or production availability guarantee.
- The original code has some resource identifiers written into it. The development app now uses protected configuration instead; the live release is pending.
- AWS charges can apply. Budget alerts are not spending limits.
- The new security controls must pass live-app tests before we call the upgrade complete.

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
