# Refusal codes

Generated from `corro_kernel::refusal::RefusalReason`; do not edit by hand.
A refused command exits with code 5 (`refused`) and reports one of these codes.

| Code | Step | Meaning |
| --- | --- | --- |
| `unauthenticated` | authz | No enrolled, unrevoked credential matches the local key. |
| `unknown-credential-kind` | authz | The credential kind is not one this version knows. |
| `bootstrap-requires-deployment-operator` | authz | A bootstrap credential belongs to the deployment operator only. |
| `sso-required` | authz | Single sign-on is required and was not satisfied. |
| `membership-required` | authz | The principal is not a member of the boundary. |
| `recovery-credential-not-allowed` | authz | A recovery credential was used for an operation outside its allowlist. |
| `platform-only-requires-bootstrap` | authz | A platform-only operation needs the bootstrap credential. |
| `permission-denied` | authz | No role of the principal holds the permission. |
| `acceptable-use-not-accepted` | acceptable-use | The operator has not accepted the current acceptable-use text in this boundary. |
| `retest-authorisation-incomplete` | engagement | A re-test engagement needs a bounded window and explicit tool families to be created, activated or run. |
| `engagement-transition-invalid` | engagement | The requested status change is not allowed by the engagement lifecycle. |
| `engagement-not-executable` | gate | The engagement is completed or archived, or is not an engagement of the authorised boundary. |
| `window-not-started` | gate | The authorisation window has not started. |
| `window-ended` | gate | The authorisation window has ended. |
| `scope-denied` | gate | A deny entry matched the target (a malformed deny entry matches every target). |
| `scope-not-allowed` | gate | No allow entry matched the target. |
| `tool-family-not-permitted` | gate | The rules of engagement do not permit the tool family. |
| `blackout-active` | gate | A blackout of the rules of engagement is active. |
| `sandbox-unavailable` | gate | The analyzer sandbox cannot be established. |
| `resource-limits-unavailable` | gate | The sandbox resource limits cannot be enforced. |
| `audit-unavailable` | gate | The allow decision could not be written to the audit chain. |
| `plugin-signature-invalid` | plugin | A plugin bundle's signature or component hash does not verify against a trusted key. |
| `plugin-contract-mismatch` | plugin | A plugin bundle declares a contract this version does not run. |
| `retention-policy-unsigned` | retention | A retention period below the default needs a signed retention policy. |
| `retention-below-floor` | retention | A retention period is below the floor of its class. |
