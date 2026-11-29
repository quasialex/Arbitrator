# Import formats and field interpretation

| Input | Primary fields | Notes |
|---|---|---|
| Generic consultant CSV | Asset/Host, Finding/Title, Severity | Optional plugin/rule ID, CVE, evidence, description, remediation, port, protocol, path; supports common consultant column layouts |
| Nessus CSV | Host/IP, plugin/title, risk/severity | Numeric risk 0–4 recognized for Nessus; source columns retained in observation metadata |
| Nuclei JSONL | `template-id`, `info.name`, `info.severity`, `host`/`matched-at` | Service port, transport, URL path and template metadata retained where available |
| PlexTrac PTRAC (JSON content) | `flaws_array` or `findings`, title, severity, affected assets | Multiple affected assets and declared service ports yield separate observations; not all vendor-specific backup formats are supported |
| Tenable API export | Plugin, asset, severity, detection information | Uses configured credentials, filters and chunked export; retains plugin CVEs (full source value in observation metadata and complete normalized IDs on the vulnerability definition); live service validation remains outstanding |

Each parsed row becomes a source-scoped vulnerability definition (plugin ID or stable fallback), a global asset record when new, a tracked finding instance, and an observation linked to the selected assessment/import batch. Imported owner labels are metadata, not trustworthy assignment authority. No low/informational records are silently dropped. Validation rejects missing severity rather than silently creating an `Unknown` severity.

Nuclei service locations include explicit ports or HTTP/HTTPS default ports. SSL and HTTP records use TCP; JavaScript records retain the port without assuming a transport. Conflicting port metadata and mismatched target hostnames are rejected. Normalized service locations contribute to finding fingerprints, so existing Nuclei records imported before this change may need manual reconciliation before reimporting. No existing findings are rewritten automatically.

CVE fields in CSV, Nuclei, PlexTrac and Tenable imports are normalized to uppercase complete identifiers, deduplicated in source order, and retained without the former 64-character limit. Nessus HTML supports an explicit CVE field when present. Raw CVE source data is retained in observation metadata (Nessus CSV source columns are subject to the existing metadata field limits). Correlation considers the complete normalized list; finding identities remain unchanged and associations are advisory only. Existing SQLite databases accept the longer text without a table rebuild because SQLite does not enforce VARCHAR length. Old truncated records are not silently repaired; a new authorized import can refresh their vulnerability metadata. The existing latest-nonempty-import policy for vulnerability CVEs is unchanged.

Additional legacy input parsers may exist internally for backward compatibility but are **not public UI formats**.

PlexTrac port collections may contain direct port objects, keyed objects or nested ID/object pairs. Annotated port lists and structured merged-asset IP/port fallbacks retain multiple services. An explicit URL port takes precedence over the asset-level list to avoid assigning a URL path to an unrelated service. Older records are not rewritten automatically. Synthetic fixtures in `sample_data/import_validation/` cover PlexTrac, Nessus CSV and generic consultant CSV; they are reference-informed examples, not genuine vendor exports.

### Tenable export validation

The connector uses the documented vulnerability export endpoint (`POST /vulns/export`), status polling and returned chunk identifiers. The legacy `last_seen` selection maps to `last_found`; `first_found` and `indexed_at` are also supported. Explicit end dates are inclusive UTC calendar dates; records with unverifiable timestamps cause the export to fail rather than escape the requested range. Defaults are OPEN/REOPENED findings and NONE/RECASTED severity modifications. Multiple values in a tag category are ORed; different categories are ANDed, as documented by Tenable. No separate category-union requests or external DNS lookups are performed. Failed, cancelled or incomplete exports are rejected before ingestion. Polling remains bounded to ten attempts; long-running exports and automatic retry/resume are not implemented.

Contract references: [Tenable vulnerability exports](https://developer.tenable.com/reference/exports-vulns-request-export), [filter examples](https://developer.tenable.com/docs/refine-vulnerability-export-requests), [export status](https://developer.tenable.com/reference/exports-vulns-export-status). Tests use synthetic HTTP responses and no live credentials; actual vendor behavior, permissions, throughput and rate limits remain unverified.

### Optional structured correlation context (CSV)

Generic consultant CSV and Nessus CSV accept optional organization-normalized fields:

| Column | Interpretation |
|---|---|
| `component_instance` | Stable identifier for the specific deployed component, not merely a product name |
| `affected_object` | Stable identifier for the affected operation, parameter, library or other object |
| `weakness_id` | Explicit CWE identifier, e.g. `CWE-89` |
| `correlation_scope` | `component` or `endpoint` |

These are optional enrichment fields, not native Nessus export fields. Use a consistent organizational namespace and case-sensitive component/object identifiers. Missing or invalid values provide no positive evidence. Context is retained per observation and used only when consistent across the latest imported batch. It supports advisory matching and never automatically confirms asset identity, merges findings or changes governance state. See [Validation methodology](VALIDATION.md#structured-correlation-evidence-additional-experiment) for the conditional 90% precision and recall result and its limitations.
