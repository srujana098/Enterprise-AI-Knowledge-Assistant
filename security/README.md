# Security tools

These 32 scripts preserve the project's security development and deployment history. They are not the Streamlit application entry point. The current application uses `../app.py`, `../secure_rag.py` and `../request_limiter.py`.

**Do not run these scripts as a batch.** Some change live AWS settings, create resources, invoke paid services or require private local receipts. The historical scripts are not a fresh-install guide. Review current AWS state, region, permissions, cost and rollback plan before executing any administrative operation. Never commit private receipts, secrets or credentials.

## Script index

### Review and verification

Read-only AWS review or local verification; may create local evidence files.

- [check-logging-dependencies.py](check-logging-dependencies.py)
- [diagnose-live-simulation.py](diagnose-live-simulation.py)
- [integrity_verifier.py](integrity_verifier.py)
- [review-integrity-prerequisites.py](review-integrity-prerequisites.py)
- [review-invocation-logging.py](review-invocation-logging.py)
- [review-monitoring-prerequisites.py](review-monitoring-prerequisites.py)
- [verify-app-candidate.py](verify-app-candidate.py)

### Preparation and change review

Prepare candidates or review changes. Some have apply modes; inspect arguments and code first.

- [prepare-app-integration.py](prepare-app-integration.py)
- [prepare-final-posture.py](prepare-final-posture.py)
- [prepare-iam-policy.py](prepare-iam-policy.py)
- [prepare-integrity-baseline.py](prepare-integrity-baseline.py)
- [prepare-live-cutover.py](prepare-live-cutover.py)
- [prepare-posture-monitor.py](prepare-posture-monitor.py)
- [prepare-safe-dashboard.py](prepare-safe-dashboard.py)
- [review-final-posture-changeset.py](review-final-posture-changeset.py)

### Administrative and historical deployment

May change AWS resources or permissions. Historical receipts and assumptions may be stale.

- [activate-live-policy.py](activate-live-policy.py)
- [activate-posture-alerts.py](activate-posture-alerts.py)
- [activate-posture-schedule.py](activate-posture-schedule.py)
- [create-guardrail.sh](create-guardrail.sh)
- [deploy-posture-monitor.py](deploy-posture-monitor.py)
- [disable-raw-text-logging.py](disable-raw-text-logging.py)
- [execute-final-posture-changeset.py](execute-final-posture-changeset.py)
- [publish-dlp-version.py](publish-dlp-version.py)
- [retry-live-policy.py](retry-live-policy.py)
- [setup-dlp-draft.py](setup-dlp-draft.py)
- [sign-integrity-manifest.py](sign-integrity-manifest.py)

### Live or candidate testing

May call AWS, incur charges or emit monitoring signals; inspect each script before running.

- [test-app-aws.py](test-app-aws.py)
- [test-cloudwatch-v4-candidate.py](test-cloudwatch-v4-candidate.py)
- [test-final-posture-runtime.py](test-final-posture-runtime.py)
- [test-guardrail.sh](test-guardrail.sh)
- [test-posture-monitor.py](test-posture-monitor.py)
- [test-sensitive-data-coverage.py](test-sensitive-data-coverage.py)

## Maintenance notes

- Keep existing paths: scripts reference one another and private files, including files under the operator's home directory.
- Earlier monitor deployment scripts may not represent the current 25-check deployed configuration. Do not redeploy old templates without a fresh review.
- Offline regression tests are in [`../tests/`](../tests/). Live tests in this directory are separate.
- DEP-001 (Pillow dependency advisory) remains open; this index does not resolve it.
- Classification is based on static inspection, not a new execution of these tools.
