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

