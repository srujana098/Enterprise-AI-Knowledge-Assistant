# Security policy

## Reporting a security concern

Please use a private communication channel with the repository owner to report a suspected vulnerability. Do not post credentials, private AWS identifiers, sensitive document contents or exploit details in public issues. If a private channel is unavailable, request one without including sensitive details.

## Project scope

This is an independent learning and portfolio project, not an official AWS support service. The hosted demo is private. Do not test against the hosted app or AWS resources without the owner's permission.

## Current security status

Version 5 final acceptance is pending. The candidate CI run identified an unresolved Pillow dependency advisory (GHSA-rr9w-vmjp-9cg9). The configured dependency scan has not passed. See the [security evidence record](docs/security-upgrade-progress.md) and [security tools index](security/README.md) for scope and limitations.

Do not commit secrets or run historical AWS administration scripts without reviewing their effects and current configuration. No response-time guarantee or production security certification is offered.
