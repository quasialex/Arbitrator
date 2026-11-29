# Changelog

## v0.19.0 — Functional baseline (2026-11-29)

Development preview for the MSIT capstone. Functional development is frozen for the subsequent security-hardening and deployment-validation phases; this is not a production-ready release.

### Added and improved

- Import normalization and validation across generic CSV, Nessus, Nuclei, PlexTrac and mocked Tenable API exports; complete CVE lists and retained observation provenance.
- Reversible analyst-confirmed asset identity reconciliation, unified inventory presentation and conservative exposure classification.
- Cross-source correlation with explicit service constraints, grouped CVE uncertainty, and optional normalized CSV component, object, weakness and scope evidence. No automatic merging or identity confirmation.
- Finding evidence history, governance work items and authority enforcement, ServiceNow group mapping and work-note synchronization validation.
- Consistent dashboard metrics and governance outcomes, responsive form containment and vertical-only textarea resizing.
- Reproducible correlation experiments, regression checks and SQLite backup/restore validation.

### Validation

- 277 tests passed locally on Python 3.14.4 (21.44 s); PR #23 CI and its merged development CI passed on Python 3.11 and 3.12.
- On the 31-record enriched synthetic challenge (228 pairs, 10 positive pairs), the combined structured-evidence and verified-identity scenario achieved 90% candidate precision, 90% recall and 90% F1 (9 TP, 1 FP, 1 FN, 217 TN).
- Without identity verification the enriched result was 88.89% precision and 80% recall. The original unenriched challenge remains below the threshold. Developer-authored synthetic labels do not establish independent field accuracy.
- Tenable and ServiceNow remain mocked integrations pending live-environment validation.
- Security hardening, independent validation and deployment/release readiness remain outstanding.

See [validation methodology](docs/VALIDATION.md), [import formats](docs/IMPORT_FORMATS.md) and [security policy](SECURITY.md).

## v0.18.0

Previous development release.
