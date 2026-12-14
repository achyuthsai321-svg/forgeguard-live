# Security policy

Use only on authorized systems. Report vulnerabilities privately to the repository maintainer through GitHub private vulnerability reporting when enabled. Do not post credentials or telemetry in public issues.

This release candidate uses polling, not complete kernel event capture. Single VPS and single backend process are not highly available. No MFA, SSO, multi-tenancy, signed agent packages, or real containment. Queue limits can cause event loss. Cross-store atomicity is not guaranteed; an outbox and reconciliation are future improvements. Session revocation and certificate rotation require further work. Never expose an unvalidated deployment to the public internet.
