# Enterprise AI Knowledge Assistant

**A document-grounded AWS troubleshooting assistant built with Amazon Bedrock, Retrieval-Augmented Generation (RAG), Python, and Streamlit.**

**Project status:** Working portfolio proof of concept | **Deployment:** Streamlit Community Cloud (private access) | **AWS Region:** `us-east-1`

> **Live demo (invitation required):** https://enterprise-ai-knowledge-assistant-jprjlvxltm25xan2mctpjq.streamlit.app/
>
> This is a private demo, not an unrestricted public service. Access must be granted by the owner.

## Engineering results at a glance

| Area | Documented result |
| --- | --- |
| Knowledge retrieval | Three original sample documents indexed in Amazon Bedrock Knowledge Bases |
| Functional validation | EC2, S3 and CloudWatch questions tested; out-of-scope query refusal retested |
| Deployment | Streamlit proof of concept with private sharing |
| Security and observability | Dedicated deployment identity, CloudWatch monitoring and budget notification |

[Architecture](#3-architecture) · [Validation results](#9-validation-results) · [Security design](#8-security-design) · [Evidence gallery](#11-project-screenshots)

These are historical implementation results; current service availability and production security have not been independently certified.

## 1. Project overview

Cloud support engineers often search multiple troubleshooting documents to resolve incidents. This project demonstrates how a conversational assistant can retrieve relevant passages from a small, curated set of AWS support documents, generate an answer using an Amazon Bedrock foundation model, and display the supporting document excerpts.

The assistant currently covers three **original sample training documents** (not official AWS support runbooks):

| Knowledge Base document | Example question |
| --- | --- |
| `01-ec2-troubleshooting.txt` | How do I troubleshoot an unreachable EC2 instance? |
| `02-s3-access-denied.txt` | How do I troubleshoot an S3 Access Denied error? |
| `03-cloudwatch-alarms.txt` | How do I investigate a CloudWatch alarm in the `ALARM` state? |

The assistant is **read-only**: it suggests troubleshooting steps from documents; it does not log in to EC2 instances, modify S3 policies, change CloudWatch alarms, or automatically fix infrastructure.

## 2. Implemented features

- Chat interface in **Streamlit**, deployed to **Streamlit Community Cloud**.
- **Amazon Bedrock Knowledge Base** for document retrieval.
- **Amazon Nova Micro 1.0** used through the `us.amazon.nova-micro-v1:0` inference profile for answer generation.
- Two-stage RAG workflow: **`Retrieve`** for an initial relevance check, then **`RetrieveAndGenerate`** for supported questions.
- Configurable starting relevance threshold, **`KB_MIN_RELEVANCE_SCORE=0.50`**; this value is a project-specific heuristic, not a universal accuracy guarantee.
- An additional answer-level check to suppress citations when an answer indicates the Knowledge Base lacks sufficient support.
- Deduplicated document names and short supporting excerpts under **View source documents** for supported answers.
- Conversational session state and a **Start new conversation** control.
- Restricted AWS deployment identity, credentials stored in Streamlit's Secrets settings, and private app sharing.
- AWS-side Bedrock monitoring resources and a budget alert for cost awareness.

## 3. Architecture

```mermaid
flowchart TD
    User[Authorized viewer] --> UI[Private Streamlit Cloud app]
    Repo[Public source repository] -->|Code updates| UI
    UI --> SDK[Boto3 AWS SDK]
    SDK -->|Retrieve: relevance pre-check| KB[Amazon Bedrock Knowledge Base]
    Docs[Amazon S3: sample support documents] -->|Data source / indexing| KB
    SDK -->|GetInferenceProfile| Profile[Amazon Nova Micro inference profile]
    SDK -->|RetrieveAndGenerate if supported| RAG[Bedrock RAG runtime]
    RAG --> KB
    RAG --> Profile
    RAG -->|Answer and citations| UI
    BedrockLogs[Amazon CloudWatch model metrics / invocation logs] -.->|Observes Bedrock usage| Profile
```

**Request flow:**

1. An authorized viewer asks a question in Streamlit.
2. Boto3 calls the Knowledge Base `Retrieve` API, requesting up to **3** matching results.
3. If retrieval is empty or available relevance scores fall below the configured threshold, the app returns an insufficient-information message **without unrelated citations**.
4. Otherwise, the app resolves the configured Nova Micro inference profile and calls `RetrieveAndGenerate` for a document-grounded answer.
5. If the generated answer explicitly reports insufficient support, the app suppresses citations. Otherwise, it displays deduplicated source documents and short excerpts.
6. Streamlit stores chat messages and the Bedrock conversation session ID during the browser session. Starting a new conversation resets both.

**Important:** Retrieval scores can vary by Knowledge Base configuration. The threshold and refusal-pattern checks are practical safeguards, **not** a formally evaluated semantic-relevance or hallucination-prevention system.

## 4. Technology stack

| Layer | Technology | Role |
| --- | --- | --- |
| User interface | Streamlit, Python | Chat UI and session state |
| Application SDK | Boto3 | Calls AWS APIs |
| Retrieval | Amazon Bedrock Knowledge Bases | Retrieves indexed document excerpts |
| Source-document storage | Amazon S3 | Stores original sample troubleshooting files |
| Generation | Amazon Bedrock / Amazon Nova Micro 1.0 | Generates responses using retrieved context |
| Identity and access | AWS IAM | Deployment user and restricted custom policy |
| Monitoring | Amazon CloudWatch | AWS-side Bedrock metrics/dashboard and invocation logging |
| Code and version control | GitHub | Public source repository, tracked updates |
| Hosting | Streamlit Community Cloud | Runs the deployed app |
| Cost awareness | AWS Budgets | Email notifications when configured thresholds are exceeded |

### CloudWatch scope

An AWS CloudWatch dashboard named `EnterpriseAI-Bedrock-Monitoring` was configured for Bedrock-related model and retrieval metrics, and text invocation logging was enabled for the Bedrock model in the AWS account. **Streamlit Community Cloud application logs are separate**; this README does not claim centralized application tracing or automated incident remediation.

## 5. Repository contents

| File | Purpose |
| --- | --- |
| `app.py` | Streamlit chat UI, Bedrock RAG calls, relevance screening and citations |
| `requirements.txt` | Python dependencies |
| `.gitignore` | Prevents local environments and common secret files from being committed |
| `restricted_role_test.py` | A development RAG smoke-test script using a named local AWS CLI profile; it does not create or assume an IAM role |
| `README.md` | Project documentation |

The smoke-test script is **not** an automated CI pipeline. It uses the local AWS CLI profile `bedrock-chatbot-test`; that profile must exist and have the required Bedrock permissions before the script can run. Its filename does not by itself prove the use of an IAM role.

## 6. Local development

**Prerequisites:** Python 3.12, AWS CLI and permissions to invoke the existing Bedrock resources, and an AWS CLI authentication method configured on the developer machine.

Example for **Windows PowerShell** from the repository folder:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
aws login
aws sts get-caller-identity
python -m streamlit run app.py
```

If your AWS environment uses another approved login method, use that method instead of `aws login`. The app accesses an **existing** Bedrock Knowledge Base; running it does not create one. The constants in `app.py` identify the current project's region, Knowledge Base and inference profile. To reuse the project in another AWS account, update those resource identifiers and permissions first.

## 7. Streamlit Cloud deployment

1. Connect the GitHub repository to Streamlit Community Cloud.
2. Deploy branch `main`, main file `app.py`, with Python **3.12**.
3. Configure the application under **App settings → Secrets** using the approved deployment identity. Use actual credentials **only in the private Secrets editor**, never in code, README files, commits, screenshots, or chat messages.
4. Keep **Make this app public** switched **off**, and invite only authorized viewers.
5. Test the app after deployment and after credential or code changes.

The Streamlit Secrets editor accepts these **variable names**:

```toml
AWS_ACCESS_KEY_ID = "REPLACE_IN_STREAMLIT_SECRETS_ONLY"
AWS_SECRET_ACCESS_KEY = "REPLACE_IN_STREAMLIT_SECRETS_ONLY"
AWS_DEFAULT_REGION = "us-east-1"
AWS_REGION = "us-east-1"
KB_MIN_RELEVANCE_SCORE = "0.50"
```

These are **placeholders**, not credentials. The relevance variable is optional; the current application defaults to `0.50` when it is absent.

**Security note:** For this hosted proof of concept, a dedicated IAM user supplies restricted long-term credentials via Streamlit Secrets. Long-lived keys require careful storage, monitoring and rotation; temporary role-based credentials are preferable where supported. Do **not** attach AdministratorAccess or AmazonBedrockFullAccess to the hosted application just to resolve an error.

## 8. Security design

- A dedicated deployment identity, `enterprise-ai-streamlit-deploy`, was created with **AWS Management Console access disabled**.
- The custom managed policy `EnterpriseAIStreamlitBedrockAccess` grants the Bedrock permissions required by the current application, including retrieval, generation, model invocation and inference-profile lookup.
- The policy is **narrower than administrator access**, but this project does **not** claim formally proven least privilege; Bedrock and IAM resource constraints should be audited before any production use.
- Credentials are stored outside the repository in the Streamlit Secrets service. An exposed development key was replaced, and its old inactive key removed.
- The source repository is now public; the hosted Streamlit application was configured for private sharing during testing. **Private access is a platform sharing control**, not a custom application authentication system.
- A verified email recipient is configured for the existing `$1` AWS budget, with an early **actual cost > $0.01** alert.
- **Budget alerts do not stop AWS spending**. AWS usage can incur charges even when a budget or alert exists.

## 9. Validation results

**Manual checks observed on November 16, 2026** (the checks below are demonstrated by the deployed app and screenshots; this is not a full automated test suite):

| Test | Expected behavior | Observed result |
| --- | --- | --- |
| S3 Access Denied question | Answer grounded in S3 document | **Passed**; `02-s3-access-denied.txt` shown |
| Unreachable EC2 instance | Troubleshooting steps from EC2 document | **Passed**; `01-ec2-troubleshooting.txt` shown |
| CloudWatch alarm in `ALARM` state | Explain alarm investigation | **Passed**; `03-cloudwatch-alarms.txt` shown; an EC2 monitoring excerpt also appeared |
| Out-of-scope Mumbai weather question | Decline unsupported question without unrelated citations | **Passed after relevance fix**; no unrelated citations in new response |
| Regression test after relevance fix | S3 answer still includes valid citation | **Passed**; `02-s3-access-denied.txt` shown |
| Streamlit application access | Restrict sharing | **Checked**; “Make this app public” switch off |
| AWS budget notification | Verified recipient, alert configured | **Checked**; early alert configured and not exceeded in screenshot |

**Interpretation:** The tested use cases work. Results do not establish accuracy, security or reliability for arbitrary documents, users or production traffic.

## 10. Limitations and future improvements

- Current scope is **three original sample troubleshooting documents**, not an enterprise-wide knowledge catalog.
- The relevance cutoff is a configurable heuristic and may need tuning as the dataset expands.
- Citation suppression relies partly on recognizing unsupported-answer wording; it is not a complete semantic validator.
- Access is controlled through Streamlit's private-sharing mechanism. No custom SSO, per-user authorization, audit trail, or tenant isolation is claimed.
- No automated production deployment, CI test suite, formal load testing, or high-availability guarantee is claimed.
- Model usage incurs AWS costs; existing budget notifications are not a hard quota.
- Potential future work: systematic evaluation with a labeled question set, more documents and versioning, structured feedback, improved observability, credential federation, and stronger access controls.


## 11. Project screenshots

The screenshots below document the **portfolio proof-of-concept implementation** and selected manual test results. They were curated from project evidence and sanitized before upload. They represent historical captures—not a live audit of current AWS settings. The application and AWS resources are not modified by these screenshots.

### Amazon Bedrock Knowledge Base and RAG

| Knowledge Base configuration | Knowledge Base data source sync |
| --- | --- |
| ![Amazon Bedrock Knowledge Base overview](screenshots/03-bedrock-knowledge-base-overview.webp) | ![Bedrock data source synchronization](screenshots/04-bedrock-data-source-sync.webp) |

| Document indexing | Retrieval and generation test |
| --- | --- |
| ![Indexed support documents](screenshots/07-bedrock-indexed-document-list.webp) | ![Bedrock RAG test response](screenshots/11-bedrock-rag-test-response.webp) |

Additional evidence: [Knowledge Base ready](screenshots/06-bedrock-knowledge-base-ready.webp) · [Knowledge Base test query](screenshots/08-bedrock-knowledge-base-test-query.webp) · [Nova Micro generated answer](screenshots/12-bedrock-nova-micro-generated-answer.webp)

### Streamlit deployment and functional testing

| EC2 troubleshooting answer | Source citation excerpts |
| --- | --- |
| ![Streamlit EC2 troubleshooting answer](screenshots/13-streamlit-ec2-troubleshooting-answer.webp) | ![Streamlit cited source excerpts](screenshots/14-streamlit-citation-source-excerpts.webp) |

| CloudWatch alarm test | Supporting source documents |
| --- | --- |
| ![Streamlit CloudWatch test answer](screenshots/18-streamlit-cloudwatch-test-answer.webp) | ![Streamlit supporting documents](screenshots/22-streamlit-supporting-documents.webp) |

Additional evidence: [Streamlit deployment configuration](screenshots/17-streamlit-deployment-configuration.webp) · [Private sharing control](screenshots/19-streamlit-private-sharing-disabled-public-access.webp)

### AWS monitoring and cost awareness

| CloudWatch monitoring dashboard | CloudWatch invocation logs |
| --- | --- |
| ![CloudWatch Bedrock monitoring dashboard](screenshots/10-cloudwatch-bedrock-dashboard.webp) | ![Bedrock invocation log events](screenshots/09-cloudwatch-invocation-log-events.webp) |

| AWS budget | Budget notification configuration |
| --- | --- |
| ![AWS budget overview](screenshots/20-aws-budget-overview.webp) | ![AWS budget alert configuration](screenshots/21-aws-budget-alert-configuration.webp) |

Additional evidence: [Nova Micro invocation metrics](screenshots/01-cloudwatch-nova-micro-invocations.webp) · [Nova Micro latency metrics](screenshots/02-cloudwatch-nova-micro-latency.webp) · [Initial monitoring dashboard](screenshots/05-cloudwatch-monitoring-dashboard-initial.webp)

### GitHub and portfolio documentation

| Repository files | README architecture |
| --- | --- |
| ![GitHub repository file structure](screenshots/15-github-repository-files.webp) | ![GitHub README architecture documentation](screenshots/16-github-readme-architecture-documentation.webp) |

For the complete list of curated captures, see the [screenshot index](screenshots/SCREENSHOT_INDEX.md).

**Privacy:** Do not upload raw unreviewed console screenshots or credential-bearing images. The screenshot gallery does not replace AWS-side security verification or independent application testing.

---

**Note:** This is a portfolio learning project demonstrating cloud integration and responsible AWS usage. It is not an official AWS support product or a production-ready enterprise security platform.
