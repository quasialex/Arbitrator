# Changelog

## v0.20.1 — Capstone maintenance revision

- Add optional organization-normalized service-mapping reference and exact port-pair context to generic/Nessus CSV imports. A narrow same-asset cross-port Review exception requires a shared single CVE, matching structured issue evidence and identical transport/path context; no automatic merging or topology inference.
- Preserve the original identifier-aware challenge and add a same-label enriched counterpart and separate balanced stress matrix, including mapping ablation and strict acceptance gates. [Measured results](docs/SERVICE_MAPPING_VALIDATION.md): 100% precision/recall on 18 enriched pairs and 92% precision / 95.83% recall on 48 stress pairs; subgroup limitations remain.
- Historical fixture schema compatibility and CLI help formatting corrected; 521 tests passed per Python version with 93.36% application line coverage in [PR #38 CI](https://github.com/quasialex/Arbitrator/actions/runs/49108224688). The v0.20.0 tag and published artifact remain unchanged.
- Quantitative ingestion fidelity: 300/300 correct baseline records across generic CSV, Nessus CSV and Nuclei JSONL, 16/16 integrity checks and 600 retained observations after retest. Added the consolidated FR/NFR acceptance verifier and 1,000-finding pagination test.
- Final PR #38 [verification](https://github.com/quasialex/Arbitrator/actions/runs/49114243455) passed 527 tests on both Python versions, 93.38% line coverage, all automated acceptance gates and all 15 container smoke checks. The final local Python 3.14 run passed all 13 acceptance gates with no reported resource warnings; median import and matching times were 1,237.67 ms and 450.30 ms respectively.
- SQLite backup regression connection cleanup; no database schema change or dependency constraint change relative to the verified PR #38 baseline. Version metadata, deployment examples and release documentation updated for 0.20.1. Publication and tagged-image verification remain separate release gates.

## v0.20.0 — Capstone release baseline

Feature freeze: release packaging, documentation and defect correction only.

- Unified governance identities under Accounts & permissions; retired independent contact and label management. Additive migration preserves historical attribution without inventing authenticated authorship.
- Shared governance work queue, task-specific individual responsibility, granular access roles and consistent dashboard/register navigation.
- Three fictional assignment-only accounts with no default passwords; explicit provisioning required for authentication.
- Rootless-compatible OCI container, Compose configuration, persistent SQLite storage, container smoke tests, pinned runtime dependency constraints and tag-gated release publication to GitHub Container Registry.
- Deployment, backup/restore, upgrade, rollback and release procedures; complete release notes and CI evidence.

Validation status and immutable image digest are recorded by the release workflow for the actual tagged commit. The pre-packaging development baseline passed 381 tests on both Python 3.11 and 3.12, SQLite restore and dependency audit ([CI evidence](https://github.com/quasialex/Arbitrator/actions/runs/47542683309)). [Release-branch CI](https://github.com/quasialex/Arbitrator/actions/runs/47555197430) subsequently passed 381 tests on each Python version, 87% full-suite line coverage, container smoke checks and Python dependency audits. Local rootless Podman 5.7.0 passed all 15 smoke checks and the persistent Compose service started successfully. These results do not substitute for validation of the final tagged image. No independent security audit or live integration validation is claimed.

The [PR #32 verification run](https://github.com/quasialex/Arbitrator/actions/runs/47558716437), at commit `8299a3e3ea054197a0f43416a203cd4efe5f12e5`, passed 443 regression tests on each of Python 3.11 and 3.12. Both measured 3,395 of 3,638 application statements covered (93.32%; 243 missed; CI displays 93%). The 90% minimum line-coverage acceptance criterion is now enforced by `scripts/run_coverage.sh`. The container job and Python dependency audits also passed; no known Python dependency vulnerabilities were reported at execution time. These are pre-publication measurements, not verification of the final tagged artifact.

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
