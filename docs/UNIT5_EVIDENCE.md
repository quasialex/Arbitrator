# MSIT 5910 Unit 5 — evidence register

Purpose: preserve actual implementation and output validation, unit/regression test results and version-control evidence for the 1,000–1,500-word Unit 5 assignment. Due December 17, 2026. This is an engineering evidence register, not the academic submission. Check exact LMS wording, formatting and references before submitting.

## Core logic and output validation

| Capability | Demonstrable behavior | Evidence |
|---|---|---|
| Normalization and validation | Source-specific adapters, required severity/CVSS policy, optional Nuclei scoring, atomic import rejection and historical scoring | PRs #9, #10, #13–15, #25; app/importers.py, app/source_adapters.py, app/scoring.py, app/services.py; tests/test_scoring.py |
| Finding identity and evidence | Source-scoped fingerprints, repeated observations, duplicate-batch prevention, reversible asset links | PRs #12, #16; app/asset_identity.py, app/services.py; docs/VALIDATION.md |
| Correlation | Conservative service/asset constraints; advisory candidates; optional normalized context | PRs #18, #22, #23; app/correlation.py, app/correlation_context.py; frozen synthetic ground truth and controlled evidence ablation |
| Governance | Remediation ownership, access control, task transitions and authenticated decisions, no automatic technical closure | PR #20; app/routing.py, app/workflows.py, app/governance_tasks.py |
| Reporting and integration | Consistent dashboard counts, mocked Tenable/ServiceNow flows | PRs #19, #21, #25; UI and integration tests |

Measured correlation result: 90% candidate precision and recall in the 31-record, 228-pair enriched synthetic challenge with verified identity links, 9 TP/1 FP/1 FN/217 TN. Review candidates included. The independent dataset target remains outstanding; no claim of generalization to real scanner exports. See docs/VALIDATION.md. The prior 32-record challenge remains below target.

## Unit/regression testing evidence

Verified GitHub Actions run [#81](https://github.com/quasialex/Arbitrator/actions/runs/46446939918), November 30, 2026, PR #25 implementation head 809e932713ff788b9d277124b5f2c7248aa0e5cf:

| Environment | Result | Measured pytest duration | Statement coverage |
|---|---:|---:|---:|
| Python 3.11.18 | 310 passed | 38.47 s | 79% (3509 statements, 754 missed) |
| Python 3.12.16 | 310 passed | 33.31 s | 79% (3509 statements, 754 missed) |

Run #79 failed on both environments for the same legacy consultant CSV regression (307 passed, 1 failed in each). The newly stricter named-header validation accidentally blocked headerless positional CSVs. The fix restored the fallback only for recognizable positional data; two regression tests preserved mandatory CVSS and duplicate-header rejection. Run #81 passed all tests, correlation evaluations, core import/retest and backup/restore. These are measured results for that commit, not the later hardening branch.

Capture the CI summary, coverage output and a sanitized screenshot of the real application. After security/deployment PRs merge, add their exact final commit and measured CI results here, without replacing this baseline.

## Version control evidence

- Repository: https://github.com/quasialex/Arbitrator
- Stable main and integration development branches; short-lived feature branches, reviewed PRs and automated checks before merging.
- PR #24 promoted v0.19.0 functional baseline to main; PR #25 separately added CVSS/CWE normalization to development.
- Confirm actual Git tags and published GitHub releases before claiming them. The application version alone is not evidence that a tag exists.
- Capture the commit graph, PR #25 regression/fix and final release tag as reproducible evidence.

## Open academic evidence

Actual code/output screenshots, updated security and deployment validation, current final coverage, verified tags/releases, exact course instructions and relevant academic citations. Keep security limitations and mocked connector scope explicit. Unit 6 requires integration, quantitative and qualitative evidence and deployment documentation; collect those during the next milestone rather than inventing results.

## First hardening increment — verified December 5, 2026

[CI run #86](https://github.com/quasialex/Arbitrator/actions/runs/47527013274), PR #27 head 4f5f4c8cfb1683eee37f885201a81ad6e611c405, passed both Python versions with **359 tests**, 78% statement coverage (3,591 statements; Python 3.11: 789 missed; Python 3.12: 777 missed). Initial run #84 failed during collection because of a syntax error; #85 had 349 passes and one authorization-order assertion failure. Manual browser validation also exposed the login referrer-policy conflict. The correction addressed both issues; additional header-based tests, manual login retest and CI enabled merging PR #27. The lower aggregate percentage reflects a larger codebase and is not evidence that every security path is exercised.

The shared governance queue increment adds capability-based queue access, optional responsibility markers, seven default roles, non-destructive migration for referenced/custom roles, compare-and-set task transitions and resolved dependency auditing. Record actual test/audit results after CI; deployment validation and final release are separate pending milestones.

The final governance assignment design uses shared-queue submission or an eligible named account, rather than role assignment. Eligibility is based on current task-specific completion authority; legacy assignments are preserved until explicitly changed. This strengthens the distinction between role-based authority and individual responsibility. Final execution evidence is pending.

## Release acceptance — verified 5 December 2026

The [PR #32 verification run](https://github.com/quasialex/Arbitrator/actions/runs/47558716437), at commit `8299a3e3ea054197a0f43416a203cd4efe5f12e5`, passed 443 regression tests on each of Python 3.11 and 3.12. Both measured 3,395 of 3,638 application statements covered (93.32%; 243 missed; CI displays 93%). The 90% minimum line-coverage acceptance criterion is now enforced by `scripts/run_coverage.sh`. The container job and Python dependency audits also passed; no known Python dependency vulnerabilities were reported at execution time. These are pre-publication measurements, not verification of the final tagged artifact.

| Environment | Result | Measured pytest duration | Statement coverage |
|---|---:|---:|---:|
| Python 3.11 | 443 passed | 61.04 s | 93.32% |
| Python 3.12 | 443 passed | 58.26 s | 93.32% |

PR #32 added 62 regression cases, including rejected malformed input, import limits, legacy formats, authorization-related workflow validation and mocked connector failures. Two test expectations initially failed (441 passed, 2 failed per environment); the correction in `8299a3e` preserved production behavior. The full-suite coverage baseline of 87.14% increased to 93.32%, with the same 3,638 measured application statements. Capture final promotion and release workflow evidence separately.
