# Security implementation evidence

The original 22 screenshots show the first chatbot build. This folder is for real, redacted evidence of the five security protections. Collected security evidence is recorded below. Other screenshots remain to be collected.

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

## Collected evidence — 22 December 2026

![Read-only security review and IAM candidate simulation](23-security-hardening-iam-validation.png)

Actual owner-provided CloudShell screenshot of the read-only preview: signed configuration, three documents, guardrail, S3 protections, current IAM baseline and 12/12 proposed IAM simulations. Cropped only to remove private local file paths and fingerprints. The proposed policy was not activated. Subsequent grant and service-role reviews and restricted-role tests are documented in the [hardening review](../../docs/hardening-review.md). This is not proof that Version 5 is live.


![Version 5 real restricted-role security tests — 11 of 11 passed](25-v5-restricted-role-tests.png)

Actual owner-provided CloudShell evidence of 11/11 real AWS checks, including missing/wrong Guardrail denial, normal support questions, blocked inputs, and temporary role deletion. Cropped to show only the result lines, omitting private local paths and unrelated browser/terminal UI. Version 5 is still a candidate; the current application IAM policy remains v3.

## Collected evidence — 23 December 2026

![Version 5 read-only monitor preview — 20 of 21 checks](26-v5-monitoring-preview.png)

Actual owner-provided CloudShell screenshot. Twenty checks passed; the only mismatch is expected because the older v3 application IAM policy is still active. IAM Access Analyzer reported zero findings for the proposed monitoring policy. The 21-check monitor is a preview, not a live deployment. No AWS resources or application settings changed. Local paths and the template fingerprint are removed; the test results are unchanged.
