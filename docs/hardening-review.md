# Final security hardening — candidate version 5

This branch is a proposed upgrade to the working Version 4 demo. It has passed local tests and bounded real AWS tests, but the Version 5 chatbot and its candidate IAM policy have not been installed on the live deployment. Separate targeted Knowledge Base role hardening was applied and smoke-tested.

## What changed?

- The AI chooses approved passages. The app displays the checked passage text, not new claims written by the AI. This prevents the tested made-up claim and malformed citation cases. It can still choose the wrong passage or omit useful context.
- Duplicate passages are removed. Full checked passages are shown, so a short preview cannot hide the useful part.
- Unexpected Guardrail response items, invisible control characters, and common credential patterns are rejected. AWS Guardrails still check user questions, retrieved passages, model selections and displayed content.
- Model requests include Guardrail version 2. A proposed IAM policy will require this exact version. The policy is NOT active yet.
- A shared in-memory limit allows three requests in a rolling minute, 30 in a rolling 24 hours, and one in-flight request per server process. It is not a hard AWS cost cap; restarts or multiple workers can reset or multiply the limit.
- A signed record can now approve different byte lengths and numbered versions of the same three document names. Existing version and fingerprint checks remain strict. Changes still need an owner-approved record, re-sync, updated private settings and monitor reconciliation; old provisioning scripts assume the original baseline.
- An old test script is retired. Private file ignore rules and automated offline tests and dependency-audit workflow are added. The first GitHub dependency scan found one known advisory. It remains a release gate; see below.
- Three old screenshots have been redacted. Earlier Git commits may still contain the original images; history was not rewritten.

## Verified locally

Run `python -m unittest discover -s tests -v`. No real AWS requests are made by these tests. Version 4 free-form answer tests are superseded by tests of the new selection-only response format. The historical Version 4 test record remains in the repository history.

## GitHub Actions results

The candidate workflow [run 51116212303](https://github.com/srujana098/Enterprise-AI-Knowledge-Assistant/actions/runs/51116212303) installed the pinned requirements, reported no incompatible requirements, and passed 71/71 offline tests. The dependency audit found one moderate-severity advisory: [CVE-2026-137940 (Pillow 13.0.0)](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9). The advisory lists no patched released version as of 22 December 2026. The application does not accept images or use Pillow ImageMath. That reduces the direct exposure to the described crash scenario; it does not remove the affected dependency.

Keep the demo private, do not add image-upload or image-math features, retain the failing security check, and upgrade to a compatible patched release as soon as it is available. Do not ignore the advisory or claim zero vulnerabilities. The separate dependency update workflow can help notice releases. A clean audit and AWS verification remain required for final sign-off.

## Remaining owner-side checks

1. Read-only review with `security/preview-v5-hardening.py`. Review any problems, not just the count of passing checks.
2. Run the bounded lab test with `security/test-v5-candidate.py` after approving the small usage cost.
3. Test the new IAM permissions under a temporary restricted role before changing the live policy. Check cross-region model routing; AWS documents the `bedrock:GuardrailIdentifier` condition key. Confirm all other old denied and allowed cases still hold.
4. Review source bucket external access, service and key policies, app credential lifecycle, and monitor coverage. Avoid new paid infrastructure without budget approval. The current live monitor expects the old app IAM policy fingerprint; reconcile its approved template before activating a new policy.
5. Confirm the automated CI dependency and test job completes successfully. Fix any findings. Do not interpret local tests as a full vulnerability scan.
6. Deploy from a verified commit only after the owner agrees to the coordinated cutover and rollback plan. Test the private hosted app and scheduled monitor. Keep the original working version for rollback.

AWS advises temporary workload credentials when supported. The current private Streamlit deployment has a restricted long-term IAM user. Do not change or expose the keys until a supported migration/rotation plan is validated.

[AWS Guardrail enforcement documentation](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-permissions-id.html) · [AWS IAM best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

## Evidence

See [security screenshot checklist](../screenshots/security/README.md). Do not present planned screenshots or local fake-service tests as cloud deployment proof.

### Owner-side preview checkpoint

The owner ran the checksum-verified read-only preview. The signed configuration and three current documents passed; Guardrail version 2 was ready; regional raw invocation logging was off; all four S3 public-access blocks were on; the bucket policy was not classified as public; no group ACL grants were found on the bucket or the three approved objects; and Object Ownership was BucketOwnerEnforced. These observations do not establish that every form of external sharing is absent.

The preview then stopped because the CloudShell SDK did not provide a paginator for ListAccessPoints. The script now follows the documented continuation tokens directly for both access-point enumeration and policy validation. Regression tests cover empty and multi-page responses, repeat or invalid tokens, malformed findings and a complete simulated preview using the actual signed-document verification path. 78 local tests passed. Actual remaining AWS checks and the new candidate IAM simulations are pending an owner rerun. No policy activation or cloud configuration change is part of this preview.

### Owner-side preview result — successful rerun

The corrected read-only preview ran successfully. Both downloaded file checksums matched. The earlier signed-document, guardrail, regional logging, S3 public-access and ownership checks passed again.

| Check | Observed result |
| --- | --- |
| Regional access points for the source bucket | 0 |
| KMS signing key state | Enabled (sign/verify use also checked) |
| Current live application IAM v3 policy | Exact approved policy matched |
| Active application access keys | 1, age 36 days at the time of the check |
| Proposed Guardrail-required IAM policy validation | 0 findings |
| Proposed policy simulations | 12/12 passed |
| Actual model requests during preview | 0 |
| AWS configuration changes during preview | None |

The owner ran the preview and shared the terminal output. This is policy simulation, not a real inference authorization test. The existing live v3 IAM policy remains the default. The new policy was saved locally for private review, not activated. The result does not prove absence of every external access path, and the remaining service-role, signing-key policy and private-grants reviews are still required. No private configuration, credential, or account identifier is published here.

### Owner-side bounded lab test — 22 December 2026

The owner ran the exact checksum-verified Version 5 candidate through six real AWS lab tests. All six passed: three normal support questions answered using the expected sources, an unrelated question was refused, a prompt override was blocked and a fake access key was blocked. There were three model calls total; the three refused or blocked requests made no model calls. The lab identity, signed settings and raw logging setting were verified. The live application and its IAM policy were not changed. The temporary restricted-role test and hosted Version 5 tests remain pending.

The added read-only private access review (`security/review-v5-private-access.py`) checks S3 ACL ownership, resource policies, the KMS key and policy, grants and the Knowledge Base service role. It reports unexpected or inaccessible policies for follow-up; it is a limited scope screen, not an account-wide external-access audit. Eight new offline parser tests passed, bringing the local test count to 86. The owner has not run this new review yet.

### Owner-side private access review — 22 December 2026

The checksum-verified AWS review showed four passing sections: all four ACLs are owner-only; there is no source bucket policy; the live signing public key matches its pin; and the signing key policy matches the approved baseline. Four sections need follow-up. KMS grant listing returned a ClientError (the exact error code is not yet known); the Bedrock role trust did not match the single-Knowledge-Base trust screen; two of six allow statements across three managed policies and one inline policy need action/scope review; the vector bucket exists but returned no resource policy. No policy change or model call occurred. Absence of a vector bucket policy alone is not evidence of a vulnerability: access can be managed using identity policies, and S3 Vectors always blocks public access.

A new read-only diagnostic prints the trust conditions, action names, redacted resource scopes and safe AWS API error codes. The actual policy documents stay in an owner-only local baseline file for later rollback planning. Five additional offline tests passed (91 total). Real diagnostic results and any changes are pending. Do not treat a REVIEW as a confirmed flaw or claim all access paths have been verified.

### Targeted Knowledge Base access fixes — approval received

The detailed owner-side diagnosis confirmed that the role is limited to the project account and region but trusts all Knowledge Bases there. The first flagged permissions statement is CloudWatch metric publishing with a condition; the second grants three AWS Marketplace subscription actions, also with a condition. The source bucket, embedding invocation, and vector index permissions were scoped to their project resources. KMS grant inspection returned AccessDeniedException; the current key policy still matches the approved baseline. Vector bucket policy lookup returned NotFoundException for the verified existing vector bucket. These findings do not establish a breach.

The owner approved a narrow change, with rollback: replace the Knowledge Base wildcard with the exact Knowledge Base ARN, remove the Marketplace allow statement only if the embedding model is an Amazon model, retain namespace-restricted CloudWatch metrics, and temporarily allow only ListGrants to the existing lab identity on the existing signing key, then restore the original key policy. There is no additional infrastructure. The script checks the saved private baseline, role exclusivity, managed policy attachment count/versions, and IAM Access Analyzer findings before applying. It runs one retrieval-only smoke test after the IAM changes and attempts rollback if verification fails. A missing vector bucket resource policy is not itself a flaw; existing identity permissions are retained. The live application IAM policy is unchanged. Five new offline helper tests passed (96 total); owner execution and actual readback are pending.


### Targeted Knowledge Base fixes — owner execution passed (22 December 2026)

The owner ran the checksum-verified approved fix and reported the following results:

- The Knowledge Base service role now trusts the exact project Knowledge Base, not every Knowledge Base in the region.
- The embedding model is an Amazon model. The unnecessary Marketplace subscription permissions were removed; embedding invocation was retained.
- CloudWatch metric publishing remains limited to the required namespace.
- Both candidate policy validations found zero findings. The signing key grant inspection found zero grants at the time of the review, and the original key policy was restored and verified.
- A real retrieval-only smoke test returned an approved source. It made no generation request. The old managed policy version is retained for rollback.

The script reported PASS. This does not prove there are no other account-wide access paths. The live application IAM v3 policy, source documents, vector configuration, monitoring and hosted application were not changed by this fix.

### Restricted-role test prepared — awaiting owner execution

The owner approved a bounded temporary-role test of the exact V5 candidate. It requires the original private plan and the checksum-pinned code, candidate policy and helper scripts. It checks the current live v3 policy and model routing before creating a single role, assumes it for 15 minutes, tests two S3 denials, two inference denials (missing and wrong guardrail version), and seven application cases. It stops on unexpected results and verifies cleanup. It uses no permanent credentials and does not activate the candidate or deploy the app. The script can request at most nine inference calls (including the two expected-denied calls), with no SDK retries; other AWS requests may also incur usage charges. Five new offline tests passed, for 101 local tests in total. At this checkpoint real restricted-role results were still pending. See the result below; local tests alone are not sufficient to activate V5.


### Owner-side Version 5 restricted-role test — passed (22 December 2026)

The owner's [actual CloudShell screenshot](../screenshots/security/25-v5-restricted-role-tests.png) shows all 11 checks passing with the exact candidate policy in a temporary 15-minute STS session. The role was removed and the original live v3 application policy was confirmed unchanged.

| Check | Result |
| --- | --- |
| S3 bucket listing and historical document read | Both denied |
| AI inference without a Guardrail or with the wrong version | Both denied by AWS |
| S3, EC2 and CloudWatch questions | All answered using approved source excerpts |
| Unrelated question | Refused without a model call |
| Prompt override and synthetic access key | Blocked without S3, retrieval or model calls |
| Synthetic email | Masked; approved-source answer returned |
| Temporary role | Deletion verified |

These are real, bounded tests of the candidate IAM policy and V5 code, not a live rollout or an account-wide penetration test. The current live IAM policy remains v3.

The latest candidate CI run ([51124114908](https://github.com/srujana098/Enterprise-AI-Knowledge-Assistant/actions/runs/51124114908)) completed installation, dependency compatibility checks and offline regression tests successfully, but the advisory audit failed. The Pillow 13.0.0 advisory remains a release gate. [Upstream's planned 13.1.0 release](https://github.com/python-pillow/Pillow/issues/10276) is scheduled for January 2, 2027; the published release and a clean dependency audit must be verified before authorizing deployment. Do not bypass the CI failure. The monitor policy fingerprint also needs a coordinated update and hosted/scheduled testing after the cutover.


### Phase 2 closure gate — 23 December 2026

Phase 1 candidate bug fixes are implemented and tested. Phase 2 (AWS security hardening) is still open. No sign-off for Phase 2 or later phases is permitted until the coordinated deployment and actual security verification pass. Earlier documentation and screenshot additions record evidence only; they do not constitute a Phase 3 sign-off.

The existing 16-check monitor still expects the current v3 application policy. A new **read-only** preview script, `security/prepare-v5-monitor.py`, drafts an update to the existing Lambda and its role. It retains the eight physical resources, current schedule, alarm and SNS topic. It proposes five more checks: S3 bucket ownership, absence of a source bucket policy, exact hardened Knowledge Base role trust, exact KB role policy fingerprints and one active app access key. It checks the actual default application policy against the exact tested V5 fingerprint, regardless of its eventual version number. New monitor permissions are restricted to the named project bucket, KB role, existing KB managed policies and app IAM user. The signing key policy remains restricted; its key state, public key and policy are checked using the lab identity only; grants were audited earlier at a point in time. No continuous KMS grant inventory is claimed.

The preview verifies the pinned current monitor and the prior restricted-role test receipt. Before activation, its lab-identity evaluation must report exactly 20 of 21 healthy checks and the single expected candidate-policy mismatch (the original v3 remains active). Any other result stops the preview. IAM Access Analyzer and CloudFormation template validation must also pass; a local private candidate is saved for review. No change set is created or executed, no metrics are published, and no AI inference is requested. At this checkpoint actual owner execution was pending; see the following result. Six new offline tests passed, bringing the local total to 107. Offline tests do not demonstrate actual monitor permissions or scheduled execution.

Pillow 13.0.0 remains the known dependency release gate. Recheck the published patched release and run the full dependency audit before any live V5 rollout. No phase completion percentage or bug-free guarantee is asserted.


### Owner-side Phase 2 monitoring preview — passed, 23 December 2026

The owner ran the checksum-verified preview. The existing eight resources, alarm, hourly schedule, monitor roles, Lambda configuration, app identity, active v3 policy, model routing and pinned signing key were verified. The read-only evaluation returned exactly **20/21** healthy checks with only `APP_POLICY_DOCUMENT` failing as expected: the V5 policy is not active. Monitor IAM policy validation returned **zero findings**. The proposed 21-check template passed CloudFormation validation and was saved privately with its fingerprint. No stack update, IAM activation, model call, new resource or published metric occurred. The previous KMS grant inventory remains point-in-time evidence.

The [latest code CI run](https://github.com/srujana098/Enterprise-AI-Knowledge-Assistant/actions/runs/51265790952) passed dependency installation, compatibility checks and offline regression tests, but failed the dependency advisory audit. PyPI still lists Pillow 13.0.0 as the latest release at this check; upstream plans version 13.1.0 for January 2, 2027. Do not bypass the security check or execute the prepared monitor template before the coordinated cutover. Phase 2 remains **open**; actual monitor installation, live IAM enforcement and post-cutover verification are still required. No further owner command required until the next approved step.

### Alternative patched Pillow source — candidate verification (23 December 2026)

The owner approved testing an official source snapshot rather than waiting for the stable release planned for January 2, 2027. Pillow's maintainers merged [the exact division and remainder fix](https://github.com/python-pillow/Pillow/pull/10641) on November 27. The selected [immutable upstream commit](https://github.com/python-pillow/Pillow/commit/745939afe952f2a7478f269653fea5fdf534346e) includes that fix and subsequent patches, and all 53 upstream check runs succeeded at the time of selection. Its real version is 13.1.0.dev0, not a released 13.1.0. The application still uses Streamlit and the same signed support documents, candidate AWS policy and monitor plan. Streamlit's pinned release allows the Pillow version range used by this snapshot; actual compatibility must be demonstrated.

The draft now requests the exact Git commit (not a moving main branch, fork, altered version or ignored advisory). Three native source-build prerequisites are declared. CI installs the app and scanner in separate environments; checks the installed package's recorded source commit; runs the upstream edge-case regression with a child process; verifies the entire locked dependency inventory; runs the application regression tests; scans all installed distributions via OSV, including Pillow; checks the exact commit with OSV; confirms that OSV detects the advisory against the known-vulnerable 13.0.0 positive control; and independently scans every published distribution via PyPI. No ignored advisories or skipped entries are accepted. An unpublished source snapshot is not equivalent to a stable released package and database coverage can be incomplete. A zero-finding scan alone does not prove absence of vulnerabilities; the specific source fix and regression results are additional evidence. Native OS libraries and build-time dependencies are not comprehensively assessed by Python advisory scans. No AWS or live app changes occurred. Candidate CI and hosted tests are pending; do not deploy or mark Phase 2 complete. After a verified stable patched release becomes available, return to the stable pin and standard release scanning.

### First snapshot test — source fix passed; installer gate found (23 December 2026)

[Run 51286359114](https://github.com/srujana098/Enterprise-AI-Knowledge-Assistant/actions/runs/51286359114) installed the official source, verified the exact committed provenance and all 41 locked requirements, passed both native ImageMath regression cases and passed 113 offline tests. OSV detected the expected vulnerable 13.0.0 positive control, returned zero findings for the exact upstream source commit, and checked all 44 installed distributions without skips. The expanded OSV and PyPI scans failed solely on the virtual environment's bundled pip installer (six distinct advisory IDs, duplicated in the scanner output). No Pillow finding was reported. The old audit had only covered the application requirements, not this bundled installer. We now pin the official released pip 26.3.1 and update both isolated installers before use; all other application pins and the source fix remain unchanged. Full dual-audit rerun pending. This is a candidate change; no live app or AWS change occurred.

### Verified alternative candidate — both dependency audits passed (23 December 2026)

[Run 51286777520](https://github.com/srujana098/Enterprise-AI-Knowledge-Assistant/actions/runs/51286777520) on code commit `42921df9f66805da3e8b40d40879573bdf053ac3` completed successfully. Actual installation of the official patched Pillow snapshot and pip 26.3.1 succeeded. All 42 locked dependency versions matched, and no broken requirements were found. The native division and remainder regressions passed. All 113 offline application and audit-helper tests passed. OSV detected the vulnerable 13.0.0 baseline as a positive control, returned zero findings for the exact pinned source commit, and scanned 44/44 installed distributions (including Pillow, installer and transitive dependencies) with zero findings and zero skips. The independent PyPI scan covered 43/43 published distributions with zero findings and zero skips. The unreleased Pillow source was explicitly covered by the provenance test, native regressions and OSV scan; it was not silently omitted from the overall audit. No advisory ignore or exception was used.

This is verified candidate CI, not a published stable Pillow release or proof that the hosted deployment is healthy. Security databases can miss new or unpublished-source issues, and the native OS libraries and transient build environment are outside these Python-advisory results. Continue with an explicitly approved, rollback-capable live cutover only after validating the existing IAM and monitoring plans. Phase 2 remains open pending actual hosted application and scheduled monitoring evidence. Return to a verified stable Pillow release and repeat the audit when available.
