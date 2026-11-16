# Enterprise AI Knowledge Assistant

**A document-grounded AWS troubleshooting assistant built with Amazon Bedrock, Retrieval-Augmented Generation (RAG), Python, and Streamlit.**

**Project status:** Working portfolio proof of concept | **Deployment:** Streamlit Community Cloud (private access) | **AWS Region:** `us-east-1`

> **Live demo (invitation required):** https://enterprise-ai-knowledge-assistant-jprjlvxltm25xan2mctpjq.streamlit.app/
>
> This is a private demo, not an unrestricted public service. Access must be granted by the owner.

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
    Repo[Private GitHub repository] -->|Code updates| UI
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
| Code and version control | GitHub | Private source repository, tracked updates |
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
| `restricted_role_test.py` | A development smoke-test script for Bedrock RAG using an explicitly configured local AWS CLI profile |
| `README.md` | Project documentation |

The smoke-test script is **not** an automated CI pipeline. It requires the corresponding local AWS profile to exist before it can run.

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
- The GitHub repository and the deployed Streamlit app are private at the time of testing. **Private access is a platform sharing control**, not a custom application authentication system.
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

## 11. Interview summary

> “I built an Enterprise AI Knowledge Assistant using Amazon Bedrock and RAG. I uploaded AWS troubleshooting documents to an Amazon Bedrock Knowledge Base and created a Python Streamlit chatbot that retrieves relevant information, generates answers using Amazon Nova Micro, and displays document citations. I also configured IAM permissions, AWS monitoring, a billing alert, and private Streamlit Cloud deployment. I tested EC2, S3 and CloudWatch questions, plus an out-of-scope question to check how the app handles missing information.”

---

**Note:** This is a portfolio learning project demonstrating cloud integration and responsible AWS usage. It is not an official AWS support product or a production-ready enterprise security platform.








