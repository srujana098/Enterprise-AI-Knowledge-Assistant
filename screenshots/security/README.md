# Security implementation evidence

The original 22 screenshots show the first chatbot build. This folder is for real, redacted evidence of the five security protections. No new screenshots have been collected yet.

## What to capture

| File name | Where to capture | What it proves |
| --- | --- | --- |
| 01-guardrail-version.png | Bedrock > Guardrails > published version 2 | Prompt attack filter and ready version |
| 02-iam-policy-check.png | CloudShell final IAM verification | 26/26 permission checks from the approved live version |
| 03-data-protection.png | Private chatbot | Synthetic email masked, synthetic unsafe request blocked |
| 04-document-integrity.png | CloudShell signed-document check | Three current files match the approved signed record |
| 05-monitor-scheduled-run.png | CloudShell scheduled check | Actual hourly run, 16/16 healthy checks (for Version 4) |
| 06-alert-email.png | Gmail AWS notification | Test alert arrived (redact addresses and account identifiers) |
| 07-cloudtrail-audit.png | CloudShell management-event summary | Management changes reviewed without raw identifiers |
| 08-v5-tests.png | GitHub Actions candidate run | Candidate test step, plus the open dependency advisory (do not hide a failed audit) |
| 09-v5-hosted.png | Private chatbot after approved cutover | New version and normal source-based answer |

Take real screenshots only after the relevant screen or output is visible. Do not rerun resource-creation scripts to get a screenshot. Keep original evidence private; crop or cover account IDs, email addresses, AWS ARNs, bucket names, access keys, secret configuration, raw logs and unrelated tabs. Do not upload secret configuration files.

The owner can provide screenshots for review. Only publish reviewed redacted copies, with the actual version/date and a short description. Older evidence can be labelled historical instead of being confused with the final version.
