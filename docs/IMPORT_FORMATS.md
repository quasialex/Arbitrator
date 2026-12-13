# Import formats and field interpretation

| Input | Primary fields | Notes |
|---|---|---|
| Generic consultant CSV | Asset/Host, Finding/Title, Severity, CVSS base score | Optional plugin/rule ID, CVE, evidence, description, remediation, port, protocol, path; supports common consultant column layouts |
| Nessus CSV | Host/IP, plugin/title, risk/severity, CVSS base score | Numeric risk 0–4 recognized for Nessus; source columns retained in observation metadata |
| Nuclei JSONL | `template-id`, `info.name`, `host`/`matched-at` (severity and CVSS optional) | Service port, transport, URL path and template metadata retained where available |
| PlexTrac PTRAC (JSON content) | `flaws_array` or `findings`, title, severity, CVSS base score, affected assets | Multiple affected assets and declared service ports yield separate observations; not all vendor-specific backup formats are supported |
| Tenable API export | Plugin, asset, severity, CVSS base score, detection information | Uses configured credentials, filters and chunked export; retains plugin CVEs (full source value in observation metadata and complete normalized IDs on the vulnerability definition); live service validation remains outstanding |

Each parsed row becomes a source-scoped vulnerability definition (plugin ID or stable fallback), a global asset record when new, a tracked finding instance, and an observation linked to the selected assessment/import batch. Imported owner labels are metadata, not trustworthy assignment authority. No low/informational records are silently dropped. Validation rejects missing severity for all sources except Nuclei. A Nuclei record without supplied severity uses a versioned CVSS-derived category if available, otherwise Unknown.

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

## Mandatory scoring policy

New generic pentest CSV, PlexTrac, Nessus CSV and Tenable API records must contain both an explicit supported severity and a numeric CVSS base score. Legacy Nessus HTML and positional consultant adapters are subject to the same rule. CWE, CVE, vector and version are optional. Nuclei alone may omit severity and/or CVSS. A missing score is NULL, never a fabricated 0.0; explicitly supplied zero is valid, including for informational inventory records. The full import is rejected before writes if any required field is missing or any supplied base score is invalid. Tenable and Nessus can legitimately return unscored informational or other findings; this is a deliberately stricter application policy, not a claim that vendors always supply scores. Prepare/enrich the authorized report with genuinely assessed scores or select a suitable scored export; never invent zero or silently discard findings.

| Source | Supported scoring fields |
|---|---|
| Generic CSV | CVSS Score / CVSS Base Score, CVSS Version, CVSS Vector, CWE; versioned base-score/vector columns also accepted |
| Nessus CSV / HTML | CVSS, CVSS v2.0/v3.0/v3.1/v4.0 Base Score and associated vectors, CWE where supplied |
| Nuclei | info.classification.cvss-score, cvss-metrics, cwe-id |
| Tenable | plugin.cvss_base_score, cvss3_base_score, cvss4_base_score and corresponding vector objects/strings, plugin.cwe |
| PlexTrac | documented fields.scores.cvss / cvss3 value and calculation, common_identifiers.CWE; supported explicit version-keyed risk_score objects and normalized cvss_score/version/vector fields |

PlexTrac modern risk_score layouts have not been tested with genuine vendor PTRAC files. The explicit supported normalized forms and documented legacy fields are tested synthetically. Arbitrary likelihood × impact, VPR, temporal, threat and environmental scores are not substitutes for base CVSS. The non-public positional Sec-1 adapter accepts explicitly normalized appended score/version/vector/CWE at positions 10–13 (zero-based, after optional evidence at 9); old Sec-1 accepts them at positions 8–11. These are Arbitrator extension positions, not claimed native vendor fields. Legacy reports without those explicit fields must be normalized first.

The numeric score is validated in [0.0, 10.0] with at most one decimal of precision. Versions 2.0, 3.0, 3.1, 3.x (minor unknown) and 4.0 are retained; missing version is Unspecified, not automatically 3.1. All supplied base ratings and available raw fields remain in observation provenance; the newest identified standard is selected as the displayed primary rating. Conflicting scores for an identical version are rejected. Vector text is retained and explicit version conflicts rejected, but no CVSS vector calculator or complete vector grammar/score consistency verification is provided. CVSS-derived severity uses the FIRST v3/v4 boundaries; no derived category is asserted for v2 or unspecified versions. Reported severity remains authoritative for the register and governance workflow; discrepancy is visible for analyst review. Missing Nuclei severity is derived only if a supported v3/v4 score is known, otherwise Unknown.

References: [FIRST CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document), [Tenable plugin attributes](https://developer.tenable.com/docs/tenable-plugin-attributes), [Tenable export chunk example](https://developer.tenable.com/reference/exports-vulns-download-chunk), [PlexTrac finding object](https://docs.plextrac.com/plextrac-documentation/api-documentation/object-structures/finding-object), [Nuclei syntax reference](https://github.com/projectdiscovery/nuclei/blob/dev/SYNTAX-REFERENCE.md).


### Explicit service mapping evidence (proposed post-v0.20.0 increment)

The normalized generic/Nessus CSV context supports two additional optional fields:

| Field | Meaning |
|---|---|
| `service_mapping_ref` | Case-sensitive reference to an actual organization-maintained listener mapping (for example a configuration revision or change record); maximum 160 characters |
| `service_port_pair` | Two distinct decimal ports, comma-separated (1–65535), quoted in CSV; normalized to ascending order |

Both observations must cite the same reference and exact observed pair of ports, on the **same recorded asset**, with the same explicit TCP or UDP transport, the same single CVE, the same structured component/object/weakness/scope evidence and identical paths (a missing path is allowed only for component scope). The reference is an externally supplied claim, not automatically verified by Arbitrator. The organization must validate it against actual deployment configuration. Invalid, missing, conflicting or stale evidence cannot authorize the cross-port exception. A matching mapping only yields a Review suggestion; it cannot change finding fingerprints, original ports, asset identity, ownership, or governance state. Never represent a load balancer and its backend pool as aliases. There is no cross-asset topology inference or automatic discovery.

Example normalized CSV (fictional configuration, not a native scanner export):

```csv
asset,title,severity,plugin_id,cve,port,protocol,path,cvss_score,cvss_version,component_instance,affected_object,weakness_id,correlation_scope,service_mapping_ref,service_port_pair
app.example.test,Account authorization flaw,High,example-a,CVE-2026-91001,443,tcp,/records,8.1,3.1,app-a,GET records:id,CWE-639,endpoint,config:app-a-listeners-v1,"443,8443"
```

A separate source's observation on port 8443 would need equivalent explicit evidence. The two findings remain independent. See [the experiment protocol](SERVICE_MAPPING_VALIDATION.md).
