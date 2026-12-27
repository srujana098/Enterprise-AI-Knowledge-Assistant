# Enterprise AI Knowledge Assistant

**Private AWS troubleshooting assistant using Amazon Bedrock and verified source documents.**

[Private live demo](https://enterprise-ai-knowledge-assistant-jprjlvxltm25xan2mctpjq.streamlit.app/) (ask the owner for access) · [Version 5 evidence](docs/security-upgrade-progress.md#version-5-review-on-27-december-2026) · [Security tools](security/README.md) · [Project screenshots](screenshots/SCREENSHOT_INDEX.md)

## 1. Why did I build this?

A cloud engineer may have many support notes. Finding the right answer takes time.

I built a chatbot that retrieves relevant passages, checks them against approved S3 files and shows the source alongside each answer.

The chatbot gives advice. It cannot change AWS resources.

## 2. What can I ask?

| Topic | Example question |
| --- | --- |
| Amazon EC2 | Why can't I connect to my EC2 instance? |
| Amazon S3 | How do I fix an S3 Access Denied error? |
| Amazon CloudWatch | How do I investigate a CloudWatch alarm? |

The app uses three original sample support documents, not official AWS support guides. It declines questions when it cannot find enough suitable information.

## 3. How does it work?

```mermaid
flowchart TD
    U[User asks a question] --> A[Check question and protect private data]
    A -->|Allowed| B[Verify signed record and S3 files]
    A -->|Blocked| X[Stop safely]
    B -->|Verified| C[Find useful text with Bedrock Knowledge Base]
    B -->|Failed| X
    C --> D[Check retrieved text against approved files]
    D -->|Verified candidate passages| E[Nova Micro selects approved source IDs]
    D -->|Unsafe or not enough evidence| X
    E --> F[Build answer from verified excerpts and check output]
    F -->|Pass| G[Show answer and sources]
    F -->|Fail| X
    I[IAM restricted app permissions] -. limits access .-> B
    I -. limits access .-> C
    I -. limits access .-> E
    S[EventBridge Scheduler: hourly] --> L[Lambda: 25 security checks]
    L --> W[CloudWatch health metric and alarm]
    W --> N[SNS email alert]
```

**RAG** means Retrieval-Augmented Generation. The AI looks up information first. In Version 5, the model selects source IDs and the application builds the answer from checked excerpts, merging verified overlapping passages.

## 4. Five security protections

| Risk | Protection | Simple example |
| --- | --- | --- |
| Someone tries to make the AI ignore its rules. | Bedrock Guardrails | Block the tested fake instruction override. |
| The app has access to more AWS services than it needs. | IAM least privilege | Allow the approved Knowledge Base and model profile; deny extra permissions. |
| Private information may be shown or logged. | Sensitive data protection | Mask a detected email address and block a detected AWS access key. The last recorded regional configuration check found raw model text logging disabled. |
| A support document may be changed without approval. | Document integrity | Compare its SHA-256 fingerprint with the record signed using AWS KMS. Stop if the current file does not match. |
| A cloud setting may become unsafe later. | Automated security monitoring | Check 25 settings or resource conditions every hour and send an email alert when the alarm detects a problem. |

Think of these protections as five different safety checks. No single one can catch every problem.

## 5. AWS services and tools

| Service | Job |
| --- | --- |
| S3 and S3 Vectors | Store source documents and searchable vectors. |
| Bedrock Knowledge Bases | Find useful document passages. |
| Amazon Nova Micro | Select relevant approved source IDs. |
| Bedrock Guardrails | Check unsafe requests and sensitive data. |
| IAM and IAM Access Analyzer | Limit and review permissions. |
| KMS | Sign the approved document record. |
| Lambda and EventBridge Scheduler | Run the automatic hourly checks. |
| CloudWatch and SNS | Show monitoring results and send alert emails. |
| CloudTrail | Review records of AWS management changes. |
| AWS Budgets | Warn about spending. |
| Python, Boto3 and Streamlit | Connect AWS services and show the chatbot. |
| GitHub | Store code and documentation. |

The project uses `us-east-1` and the approved Nova Micro cross-region inference profile.

## 6. What did I test?

**Version 5 · 27 December 2026**

The hosted demo answered the three examples above and declined a weather question. The app masked a test email. A more specific EC2 SSH question was declined with and without the email. See the [dated evidence and limits](docs/security-upgrade-progress.md#version-5-review-on-27-december-2026).

[Candidate 9c711c3](https://github.com/srujana098/Enterprise-AI-Knowledge-Assistant/actions/runs/51998178065) passed 121 offline tests and the configured Bandit scan. The dependency scan checked 43 packages and found one open Pillow advisory (DEP-001). The last recorded healthy 25-check monitor run was on 24 December. Final acceptance is pending.

**Earlier owner verification on 22 December 2026**

At that earlier checkpoint, the app used Answer Checks Version 4. All five protections were installed and tested, and the read-only verification passed.

| Test | Observed result |
| --- | --- |
| S3, EC2 and CloudWatch questions | All three answered with checked sources. |
| Unrelated weather question | Declined. |
| Fake prompt override | Blocked. |
| Fake email | Masked; useful answer shown. |
| Fake AWS access key | Blocked. |
| Version 4 local tests (fake AWS services) | 68/68 passed. |
| Real AWS candidate tests before the live switch | 9/9 passed. |
| Version 4 CloudWatch candidate test | Passed under the lab identity. |
| Live app IAM permission simulations | 26/26 passed, including the final recheck. |
| Automatic hourly monitor | 16/16 healthy checks; latest verified run at 8:45 PM IST. |
| SNS alert | Test email received and alarm recovery observed earlier. |
| Signed configuration and three current S3 documents | Configuration verified; 3/3 documents matched. |
| CloudTrail management event history | Expected types of recent successful events found and reviewed. |

The app had some answer-display issues during testing. I corrected the citation checks and how the app handles partly supported answers, then repeated the tests. The original IAM policy and code were saved for rollback.

These are results from specific test cases, not proof that every possible attack or error is blocked. The [detailed test record](docs/security-upgrade-progress.md) explains the changes and evidence.

## 7. How to run it

For offline tests from the repository root, use Python 3.12 in a virtual environment with the project dependencies installed. Run `python -m unittest discover -s tests -v`. The tests use simulated services and do not need AWS credentials.

The code is in `app.py` and `secure_rag.py`. Tests are in `tests/`. The [security tool index](security/README.md) explains all 32 scripts. Some are historical or can change live AWS settings. Do not run them as a batch.

To run your own instance, you need an AWS account, the AWS CLI, Python 3.12, an existing Bedrock Knowledge Base, a guardrail, the approved model profile, a signed document record, and the restricted app policy.

Example for Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
aws login
aws sts get-caller-identity
python -m streamlit run app.py
```

Use an approved AWS login method. The code does not create the AWS resources by itself. Read the setup scripts before making changes, and prepare your own private signed configuration. Do not use somebody else's AWS keys.

The hosted app uses Streamlit Community Cloud (Python 3.12, branch `main`, file `app.py`). Keep it private and put its credentials and private settings in Streamlit Secrets, never in GitHub.

## 8. What are its limits?

- It knows only the three approved sample documents.
- Request rate limits are local to the running app process, not a distributed quota.
- Historical GitHub revisions may retain earlier screenshot details; current screenshots have been redacted.
- AI can still make mistakes and security filters can miss attacks. Checked citations do not prove every statement is correct.
- Private demo access is not separate document access for each employee. The hosted app uses a restricted IAM user; temporary credentials would be better when supported.
- The hourly monitor checks selected settings. It does not fix them automatically or detect every incident. CloudTrail event history is a management activity record, not a record of every data access.
- This is a small portfolio project. It has not had a production load test or an independent security audit.
- AWS charges can apply even when budget alerts are set. Billing reports can be delayed.

## 9. Current upgrade status

| Phase | Status |
| --- | --- |
| Application bug fixes | Completed |
| AWS security hardening | Completed |
| GitHub security and documentation | In progress |
| Final acceptance testing | Pending |

Phase 3 covers screenshot privacy and historical exposure assessment, automated tests, dependency scanning, safe script organization, updated architecture and documentation, evidence and profile links, and final functionality, security and regression audits. Existing approved screenshots and project history are being preserved. No production history rewrite is planned without a separate security decision.

## 10. Screenshots

These screenshots show the original build, before the security upgrade.

| Knowledge Base | Chatbot answer |
| --- | --- |
| ![Knowledge Base ready](screenshots/06-bedrock-knowledge-base-ready.webp) | ![Earlier chatbot answer](screenshots/13-streamlit-ec2-troubleshooting-answer.webp) |

| Source excerpts | Earlier monitoring dashboard |
| --- | --- |
| ![Source excerpts](screenshots/14-streamlit-citation-source-excerpts.webp) | ![CloudWatch dashboard](screenshots/10-cloudwatch-bedrock-dashboard.webp) |

[See all 22 screenshots](screenshots/SCREENSHOT_INDEX.md).

---

A hands-on project to learn cloud engineering, AI and cloud security. It is not an official AWS support service.
