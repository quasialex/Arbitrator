# Security hardening — review and verification register

This is an incremental defensive code review of the capstone, not an independent penetration test or a production-security certification. Scope: application HTTP boundary, local authentication, connectors, ingestion, authorization and business logic. Only synthetic/authorized data; external provider tests are mocked.

## Initial code review (December 5, 2026)

| ID | Observation | Change | Evidence status |
|---|---|---|---|
| SH-01 | Prefix-based route policy did not fail closed for newly registered routes; ServiceNow handler and middleware permissions disagreed. | Explicit method/template policy for all 77 API routes; deny unlisted matched routes; preserve deliberate any-of rules and handler object-level checks. | Regression tests added; CI pending. |
| SH-02 | Browser response headers did not provide consistent framing, MIME-sniffing, referrer or cache protections. | Apply headers to normal responses, redirects and authorization denials; HSTS for HTTPS. CSP restricts framing, base URI, objects and forms. | Header tests added; browser validation pending. |
| SH-03 | Cross-origin login submission, unbounded password input, unequal work for nonexistent accounts, and non-ASCII CSRF values needed defensive handling. | Reject explicit cross-origin login requests; cap password length, validate scrypt encoding, dummy hash for unknown/disabled/locked accounts, restrict session token format, safely reject malformed CSRF tokens. | Regression tests added; CI pending. |
| SH-04 | File size limit applied after multipart parsing. | 3 MiB request-body cap before parsing, including chunked requests; retain 2 MiB file limit. | HTTP and ASGI boundary tests added; CI pending. |
| SH-05 | Malformed connector URL ports could raise unexpected exceptions; decrypted payload structure and API header values were insufficiently validated. | Strict HTTPS ServiceNow DNS-origin allowlist, validate stored destination again, reject malformed Tenable key characters/structures. | Synthetic connector tests added; no live provider calls. |
| SH-06 | Multicast may be reported as global by the IP library; this is not unicast exposure. | Classify multicast as Review required. | IPv4/IPv6 regression cases added. |

## Remaining work and boundaries

- Independently review privilege transitions, object access, concurrent state changes, connector idempotency, and source parser abuse cases. No tenant isolation is claimed: this is a single-organization workspace with role-based access.
- The initial CSP deliberately does not restrict inline script/style execution; existing templates must be refactored and tested before a script-level CSP can be claimed.
- Login origin checks are browser-oriented safeguards, not a full pre-authentication CSRF-token scheme. Existing authenticated mutations require per-session CSRF tokens. Rate limiting at the reverse proxy and connection/time limits remain deployment responsibilities; per-account lockout is not distributed brute-force protection.
- A DNS-origin allowlist is not a guarantee against compromised DNS, proxy or network configuration. Restrict outbound access at deployment; do not expose credentials to logs or source control. Secret storage is encrypted with an externally supplied key, which must be protected separately from the database.
- Audit resolved dependencies and pin a reproducible release environment, verify container runtime behavior, back up persistent data, test restore, and document HTTPS/proxy configuration. No claim that these are completed until evidence exists.
- Concurrency and remote exactly-once behavior remain unproven. Do not equate passing tests with complete security assurance.


## Regression corrections during PR #27

CI run #84 failed during test collection due to malformed authentication source; commit 9bc8c56 repaired it. Run #85 executed 349 passing tests and one failing legacy assertion on both Python versions. The assertion expected missing-CSRF validation (422) for an unauthorized viewer, but the explicit route policy rejects the viewer before form parsing (403). The revised test separately checks missing/invalid CSRF for an authorized administrator, authorization denial with and without a valid viewer token, and absence of credential writes.

Manual browser validation also exposed a legitimate login rejection. The WHATWG Fetch standard describes how referrer policy can cause HTML form submissions to serialize Origin as null (https://fetch.spec.whatwg.org/#append-a-request-origin-header). The login response now uses same-origin referrer policy; other application responses retain no-referrer. The guard accepts an opaque Origin only with browser-controlled same-origin Fetch Metadata, rejects same-site/cross-site submissions and contradictory explicit origins, and retains compatibility for nonbrowser clients with neither header. Header-based regression tests cover successful login and retry as well as denial cases. Browser retest and corrected CI are pending; header-based tests do not replace browser execution.


## Shared governance queue and role hardening (next increment)

- Explicit shared-queue capability (governance.tasks.queue) plus work-item read permission grants visibility into the queue; manager capability retains management scope. Viewing does not grant resolution, approval, cancellation or reassignment authority. Requests default to the shared queue without an assignee. Specific assignments remain optional responsibility markers and preserve assigned-user/role access for existing workflows.
- A governance reviewer can mark a risk request in progress with rationale, but only an authorized approver can approve/reject. Creator access to a submitted item does not grant action authority. The service rechecks active actor and current permissions. Optional assignment choices exclude incompatible task capabilities; the backend independently validates them.
- Compare-and-set updates on item status and updated timestamp serialize competing changes to the same request; a rejected or invalid approval rolls back the status update with the decision. Reassignment also requires current manager authority at the service boundary. This protects one work item from duplicate terminal decisions, not all independent requests for a finding, direct decisions, or a full separation-of-duties policy.
- Fresh defaults are Administrator, Security Analyst, Security Manager, Governance Analyst, Governance Manager, Business Representative, Read-only Viewer. Approval remains a granular capability and can be delegated via a custom role. Default security roles are not restricted to offensive assessments. On upgrade, only recognizable, unmodified legacy defaults are migrated. Existing referenced role IDs and grants are retained, except the explicit shared-queue grant for untouched governance/admin defaults (and retained default Governance Approver); unused untouched redundant roles can be removed. Customized roles must be reviewed manually. This migration assumes a single application instance during startup. No user or work-item history is deleted.
- Align cryptography range with merged Dependabot PR #26; audit exact resolved CI Python dependencies using pip-audit in a separate tooling environment. JSON findings and frozen dependency inventory are saved as evidence. Audit failures block CI; no advisories are ignored. This is a known-vulnerability check against the advisory database, not an assurance of zero vulnerabilities, and not a substitute for OS/base-image auditing or a release lock file. See https://github.com/pypa/pip-audit.

Execution evidence for this increment is pending. Independent penetration testing, comprehensive concurrency review, release-environment reproducibility, and reverse proxy/egress controls remain open.

### Individual assignment refinement

New role-based assignments are prohibited at both service and HTTP boundaries. Only active individual accounts with current read plus task-specific completion authority are eligible. Prior role references remain readable and may be explicitly reassigned with an audit event; no legacy assignments are silently removed. Queue operators' independent authority is unchanged. Current eligibility is checked again for submitted account IDs, including forged or stale selections; tests exercise role-ID rejection, ineligible and inactive accounts, and legacy reassignment. Browser and final CI verification pending.

- Retired contact management is no longer an authorization surface. Imported non-demo identities have no permissions and are disabled; fictional assignment-only users have no usable credentials. Login, session resolution and governance mutation services reject unprovisioned actors. Historical attribution has a separate account foreign key from the authenticated actor; no past event is relabeled as an authenticated action. The additive SQLite migration requires a backup and single-instance startup.

### v0.20.0 packaging controls

The deployment configuration specifies non-root execution, a read-only root filesystem, a dedicated writable SQLite volume, dropped capabilities, no-new-privileges and loopback-only host port publication. Tag publication requires full CI plus a second smoke test and Python dependency audit of the actual image. Build constraints are version-pinned but not hash-locked; the base image tag can change. Independent assessment, OS-level vulnerability scanning and live reverse-proxy/integration validation remain outside the established evidence. See [deployment](DEPLOYMENT.md).
