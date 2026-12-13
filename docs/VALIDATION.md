# Validation methodology

## What was measured

- `pytest` exercises importers, domain workflows, access control, UI routes, mocked integrations, sample loader and error handling. Coverage is a separate measure from correlation accuracy.
- Earlier local runs of v0.17 passed 136 tests, and batched pytest-cov measured 81% line coverage. Run the current suite and coverage script locally or in CI for up-to-date results; these are code execution metrics, not exploit-detection accuracy.
- `scripts.evaluate_core` benchmarks baseline/retest import idempotency and reobservations on tiny synthetic fixtures using in-memory SQLite.
- `scripts.benchmark_correlation` constructs **1,000** synthetic CSV finding instances, divided into two named assessment sources, with **500 labeled paired comparisons**. The synthetic evaluation deliberately includes identical issue/service matches, same-CVE different-service candidates, unresolved asset aliases, and unrelated findings. Timing excludes database initialization.
- `scripts.verify_sqlite_backup` demonstrates non-destructive SQLite backup and restore validation using the native online backup API and content integrity checks.

## Correlation acceptance criterion — 29 November 2026

| Criterion | Recorded result | Assessment |
|---|---|---|
| Candidate precision ≥90% | 90% (9 TP / 10 suggested pairs) | Met on enriched synthetic challenge with verified identity links |
| Candidate recall ≥90% | 90% (9 TP / 10 true pairs) | Met under the same conditions |
| Independent labeling and generalization | Developer-authored synthetic truth; no independent held-out dataset | Outstanding |
| Functional regression validation | 277 tests passed locally in 21.44 s | Passed at PR #23 implementation baseline |

The numerical acceptance thresholds are demonstrably met **conditionally**, with Review candidates included and both normalized source enrichment and analyst-confirmed identity links supplied. This is not full satisfaction of the independently labeled accuracy criterion. The unassisted enriched result is 88.89% precision and 80% recall; the original unenriched challenge remains below both thresholds. All results, denominators, checksums, timings and limitations are retained below. Freeze this functional baseline for security hardening and deployment validation; do not reinterpret the thresholds or alter ground truth.

## Historical synthetic baseline (three local runs)

| Measure | Result |
|---|---:|
| Finding instances imported | 1,000 |
| Labeled comparisons | 500 |
| True positive / false positive | 350 / 50 |
| False negative / true negative | 50 / 50 |
| Candidate precision | 0.875 |
| Candidate recall | 0.875 |
| Candidate F1 | 0.875 |
| Import elapsed (median across 3 local runs) | 2,696 ms |
| Candidate evaluation (median across 3 local runs) | 398 ms |
| Synthetic database backup restored | Yes — 27 tables, integrity check OK |

The commands above can reproduce synthetic benchmarks and backup checks. CI uploads current results as build artifacts.

## Interpretation and limitations

These ratios are **designed fixture properties**, not representative field accuracy. The historical matcher flagged same-CVE matches on distinct ports for human review; those suggestions were false positives against strict underlying-issue labels. The revised matcher excludes explicit conflicts in ports, transports, paths and nonoverlapping populated CVE lists. Missing location information is not a contradiction and can still support a Review candidate. An alternate hostname for the same underlying asset that is not explicitly reconciled becomes a false negative. **The application never auto-merges candidates.** Runtime will vary by host, Python version, storage, and background load. No production claims can be made from repeated runs on a synthetic truth set.

Before production use, complete independent validation, security review, accessibility testing and recovery exercises.

## Revised candidate matching evaluation

Run both scenarios on the unchanged 1,000-record dataset:

```bash
python -m scripts.benchmark_correlation --records 1000 --runs 3
python -m scripts.benchmark_correlation --records 1000 --runs 3 --confirm-aliases
````

Measured on the developer's local Linux system (Python 3.14.4, 29 November 2026), three runs per revised scenario. These results reproduce the expected fixture counts; they are not independently verified field results:

| Scenario | TP | FP | FN | TN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| Historical matcher | 350 | 50 | 50 | 50 | 87.5% | 87.5% |
| Revised, unresolved aliases | 350 | 0 | 50 | 100 | 100% | 87.5% |
| Revised, verified synthetic aliases | 400 | 0 | 0 | 100 | 100% | 100% |

| Timing / F1 | Historical baseline | Revised, unresolved aliases | Revised, verified synthetic aliases |
|---|---:|---:|---:|
| Median import time | 2696 ms | 1031.04 ms | 1048.26 ms |
| Median candidate evaluation | 398 ms | 203.98 ms | 202.86 ms |
| F1 | 87.5% | 93.33% | 100% |

The project acceptance target is at least 90% precision **and** recall against independently labeled finding matches. Unassisted synthetic precision exceeds the target but recall remains 87.5%. The assisted synthetic scenario exceeds both numerical thresholds conditional on verified identity links. Neither establishes achievement on an independent held-out dataset. Historical timing is provided for context, not as a controlled speedup measurement.

The assisted scenario confirms known synthetic alias pairs through the same audited review service used by the application. It assumes independent identity verification; it is not a measurement of automatic discovery or an estimate of analyst accuracy. Identity verification and review time is excluded from the candidate evaluation timer. Results are limited to the 500 labeled pairs rather than all possible pairs and should not be generalized to production environments. Candidate suggestions do not merge findings or change governance state.

## ServiceNow integration validation

The connector uses mocked HTTP responses to exercise the assignment-group directory, verified mapping selection, incident creation, incident state refresh and work-note synchronization. Group mappings are bound to the instance on which the group was verified; legacy mappings have no verified instance and must be reselected before creating new incidents. The additive SQLite migration retains existing mappings and incident links. An incident closure does not establish technical remediation or alter a governance decision.

Tests cover malformed responses, invalid identifiers, inactive/unverified groups, instance changes, HTTP 401/403/429/503, timeout handling and interruption after an acknowledged note. Successful note acknowledgements are persisted individually, so a subsequent manual sync skips already recorded items.

This is not an exactly-once remote delivery guarantee. A timeout, malformed success response or local commit failure after a remote write can leave an unknown outcome. Operators should verify the remote incident or note before retrying. Concurrent submissions and cross-database correlation-ID collisions are not resolved by this iteration; remote idempotency/reconciliation would require a separate design and live provider verification. No actual ServiceNow instance, permissions, business rules or custom fields have been validated.

## Governance workflow validation

Work-item visibility is separate from decision authority. The creator can track their own requests in the Created by me queue and open their audit history, but cannot change status unless assigned with the appropriate permission or authorized as a manager. The status form and server use the same transition policy. Risk approvers can start their assigned approval without unrelated remediation-processing permission.

The regression scenarios exercise user/role assignments, authenticated approval with a review date and responsible team, rejection without risk acceptance, escalation/remediation-review completion without technical closure, manager reassignment and cancellation, overdue queues, review deadlines, latest-decision supersession and reobservation without loss of governance state. A task approval produces a governance decision; task rejection and ordinary task completion record work events only. Linked ServiceNow notes from task approvals remain available for explicit synchronization from the finding; direct decisions retain their existing automatic sync attempt.

These are local workflow and authorization tests, not evidence of independent production security assurance. Concurrent task approval, organizational separation-of-duties policy, formal technical remediation verification and automatic expiry transitions are not established by this validation.

## Dashboard and metrics consistency

The overview uses the same logical asset grouping as the asset register. Confirmation and revocation can change the logical asset count without altering source-record, finding or observation counts. Severity distributions describe tracked finding instances, not deduplicated cross-source vulnerabilities. Historical decision events and findings with current governance outcomes are distinct metrics; the event count is not linked to a register of finding instances.

The governance outcome distribution counts current workflow states, and the review-due queue uses the latest decision per finding. Remediation requested is a governance state, not proof of remediation. Ownership and review-due counters may overlap with other categories and must not be summed as mutually exclusive totals. Dashboard and work-item queue share the same count functions: assigned-to-me is personal, while manager approval and overdue counters explicitly include all managed items. In the original implementation non-managers saw only assigned items; the later shared-queue refinement adds explicit organization-wide queue capability while retaining personal assignment counts. The tests cover empty data, imports/reobservations, identity confirmation/revocation, decision supersession, severity filters and manager/assignee drill-down consistency. No schema changes or production performance claim.

## Curated correlation challenge (v1)

The original 1,000-record benchmark is retained unchanged for comparability. The additional `sample_data/correlation_challenge.json` freezes 32 fictional finding instances (12 generic CSV references, 20 Nessus CSV candidates), 12 positive pairs and 228 negative pairs. Every cross-source pair is evaluated in the generic-to-Nessus direction using the application's default ten-candidate limit. Issue labels and case notes are authored synthetic investigation outcomes; only the scanner-shaped fields are imported. The fixture SHA-256 is reported for reproducibility. Separate verified synthetic inventory links are supplied only in the assisted scenario; a deliberately unresolved alias remains unresolved in both scenarios.

```bash
python -m scripts.evaluate_correlation_challenge --runs 3
python -m scripts.evaluate_correlation_challenge --runs 3 --confirm-aliases
```

The report separates all suggested candidates (including Review) from High-confidence candidates, reports false-positive and false-negative pair identifiers, median import and evaluation time, and whether both precision and recall reach 90%. CI publishes both reports. The normal CI check validates deterministic behavior, not attainment of the research threshold.

The initial challenge baseline was measured locally on Linux/Python 3.14.4 (29 November 2026, three runs each, fixture SHA-256 `b14f8c3da07a1e593f9b2e77fb82d429e827c6f9b96ed4d8d0236815620cb3b0`). The fixture is unchanged. Cases expose title-only ambiguity, missing transport, differing terminology, service-wide issues observed on different paths, grouped multi-CVE evidence, and identity uncertainty. The choice to label by a fictional remediation unit rather than a scanner record is explicit; the grouped multi-CVE case is an example of a granularity ambiguity requiring adjudication in field data.

This is a developer-authored diagnostic challenge, not independently labeled held-out validation or a representative sample. Its difficulty and class balance cannot be compared directly with the original benchmark. Do not adjust truth labels or case ratios to obtain a passing threshold. No automatic identity discovery or finding merging has been added. Independent analyst labeling of a separate authorized dataset remains necessary to demonstrate the stated acceptance target.


### Measured challenge baseline and subsequent refinement

| Initial measured scenario | TP | FP | FN | TN | Precision | Recall | F1 | Median import ms | Median evaluation ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Unassisted | 7 | 2 | 5 | 226 | 77.78% | 58.33% | 66.67% | 56.12 | 10.03 |
| Verified synthetic links | 8 | 2 | 4 | 226 | 80% | 66.67% | 72.73% | 56.57 | 9.60 |

Both initial high-confidence-only scenarios measured 4 TP, 1 FP, 8 FN, 227 TN (80% precision, 33.33% recall).

Subsequent refinement permits exact normalized title matches with positively overlapping service context and no explicit conflicts (e.g. same port with missing transport), at Review confidence. Multi-CVE evidence remains a candidate but is never High confidence, because grouped scanner records need remediation-unit adjudication. This does not alter the same-asset, single-CVE, exact-service High rule. The fixture hash is asserted by regression tests. The revised results were measured on the same local Linux/Python 3.14.4 environment with three runs per scenario and the identical fixture SHA-256.

| Revised measured scenario | TP | FP | FN | TN | Precision | Recall | F1 | Median import ms | Median evaluation ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Unassisted | 8 | 2 | 4 | 226 | 80% | 66.67% | 72.73% | 41.56 | 7.43 |
| Verified synthetic links | 9 | 2 | 3 | 226 | 81.82% | 75% | 78.26% | 37.38 | 7.44 |

Both revised High-confidence-only scenarios measured 3 TP, 0 FP, 9 FN and 228 TN (100% precision, 25% recall, 40% F1). This small sample does not establish reliable field precision. Timing differences between runs are descriptive, not evidence of a controlled performance improvement. Neither revised scenario meets both 90% thresholds.

Remaining ambiguity: identical generic titles can describe different issues; semantic equivalence of differently worded titles is not established; shared CVEs in grouped records cannot determine which remediation unit corresponds; different explicit URL paths remain excluded until service-wide scope can be verified; unknown aliases remain unresolved. Do not relax identity or location contradictions merely to meet a metric. The challenge now serves as a development diagnostic, not a held-out test; independent labeling on a separate dataset remains necessary. Neither all-candidate scenario is expected to meet both 90% thresholds.

## Structured correlation evidence (additional experiment)

Optional organization-normalized columns on generic CSV and Nessus CSV imports support `component_instance`, `affected_object`, `weakness_id` (CWE identifier) and `correlation_scope` (`component` or `endpoint`). These are enrichment fields, not claimed to be native Nessus export columns. Component and object identifiers must be stable, case-sensitive identifiers in a common organizational namespace; product names, generic descriptions and CVE overlap alone do not establish instance identity. Missing or invalid values provide no evidence. The original source identity and fingerprints remain unchanged. Context is retained per observation; observation deduplication distinguishes different context values. Only consistent, nonempty context across the latest imported batch is used. A new batch without context does not silently inherit old context.

The matcher excludes explicitly conflicting component/object/weakness identifiers when both sources provide normalized context. A same-location match with explicit common component, affected object, weakness and scope may be suggested at Review confidence even if titles differ. Distinct URL paths can be considered at Review only when both sources explicitly declare the same component instance and component scope, have identical known port and transport, and share one identical CVE. Conflicting CVEs, ports, transports and unverified asset identities remain excluded. No automatic merges, state changes or finding-level identity confirmation are introduced. Context is source-supplied and not independently verified; analysts must assess its correctness.

A separate developer-authored synthetic experiment (`sample_data/correlation_evidence_challenge.json`, 31 records, 228 cross-source pairs, 10 positives) models enriched assessments. The original 1,000-record benchmark and frozen 32-record challenge are unchanged. Compare the same enriched fixture with its optional columns omitted (ablation) versus included, and repeat with/without explicitly verified synthetic asset links. The ground truth, titles, CVEs, locations and pair universe stay the same across all four scenarios.

```bash
python -m scripts.evaluate_correlation_challenge --fixture sample_data/correlation_evidence_challenge.json --runs 3 --without-context
python -m scripts.evaluate_correlation_challenge --fixture sample_data/correlation_evidence_challenge.json --runs 3 --without-context --confirm-aliases
python -m scripts.evaluate_correlation_challenge --fixture sample_data/correlation_evidence_challenge.json --runs 3
python -m scripts.evaluate_correlation_challenge --fixture sample_data/correlation_evidence_challenge.json --runs 3 --confirm-aliases
```

Measured locally on Linux/Python 3.14.4 on 29 November 2026, three runs per scenario, with the same fixture SHA-256 `77dfeaf9034389536c1d19d2de494c735d42df1b38cca4011cc25307affacade`. The full regression suite passed 277 tests in 21.44 seconds before the documentation-only update.

| Context | Identity scenario | TP | FP | FN | TN | Precision | Recall | F1 | Median import ms | Median evaluation ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Omitted | Unassisted | 5 | 2 | 5 | 216 | 71.43% | 50% | 58.82% | 50.25 | 15.88 |
| Omitted | Verified links | 6 | 2 | 4 | 216 | 75% | 60% | 66.67% | 48.48 | 15.28 |
| Included | Unassisted | 8 | 1 | 2 | 217 | 88.89% | 80% | 84.21% | 49.27 | 19.16 |
| Included | Verified links | 9 | 1 | 1 | 217 | 90% | 90% | 90% | 36.61 | 13.90 |

All four High-confidence-only scenarios measured 2 TP, 0 FP, 8 FN and 218 TN (100% precision, 20% recall, 33.33% F1). The combined scenario meets both numerical thresholds on this specific enriched synthetic fixture when Review candidates are included. Compared with the same fixture without context or identity links, precision increased by 18.57 percentage points and recall by 40 points. The four trials use identical labels and pair universes, but repeated timings on a small local dataset do not establish production performance. The independent validation objective remains unfulfilled.

The intentionally unresolved alias remains a false negative, and two distinct root causes with identical coarse context remain a false-positive candidate. The measured numerical threshold pass in the assisted enriched scenario is conditional on correct supplied context and verified identity. The older challenge's missing evidence cannot be inferred reliably. This experiment is not a representative or independently labeled dataset; it demonstrates a conditional capability and its remaining failure modes, not attainment of the independent validation objective. Enrichment and identity verification effort are excluded from evaluation timing.

## CVSS and CWE normalization regression

The new source policy requires severity and base CVSS for new manual CSV, Nessus, PlexTrac and Tenable records; only Nuclei can omit them. Missing scores remain NULL, including migrated historical records. Tests exercise explicit zero, invalid and missing inputs, exact v3/v4 boundaries, version conflicts, optional Nuclei scoring, multiple Tenable versions, scoring history, SQLite additive migration, numeric sorting, CWE search and sample loading. The fictional Atlas Labs campaign and all checked-in CSV/PTRAC samples have been enriched; the Nuclei fixture intentionally mixes scored and unscored templates. A mocked Tenable sample is included. The benchmark generator now supports up to 10,000 scored records; the 10,000-record regression validates generated input via parsers, not full database throughput. The established correlation JSON truth fixtures and labels are unchanged; generated CSVs supply explicit fictional 8.1 v3.1 scores. CVSS/CWE normalization does not change matching rules. Scores in synthetic examples are designed illustrative data, not computed assessments of real assets. CI reruns prior correlation experiments and the scored core import/retest benchmark. The existing numerical correlation acceptance claim and independent validation limitation remain unchanged pending new execution evidence.

## Shared governance queue validation

The shared queue/role migration regression suite tests fresh and upgraded role catalogs, custom grant preservation, no mandatory assignee, creator-scoped tracking, denial for unauthorized viewers and assigned-only approvers, review without approval, manager decision authority independent of assignment, eligible assignment choices, returning work to the queue and competing same-item approval protection. Existing assigned-work regression cases remain in the suite, with a custom delegated approver fixture rather than a default role. The dependency audit snapshots exact resolved CI dependencies and publishes pip-audit JSON findings. Final CI results and browser verification are pending.

CI run #89 (https://github.com/quasialex/Arbitrator/actions/runs/47532680231) reported 366 passes and one failure on both Python versions: the sample work-item seeder depended on two retired default role names. The correction seeds two shared requests and one explicitly assigned administrator review, preserving the original three-item count and overdue example. The browser regression now checks queue contents and assignment state, and an additional test verifies CLI task seeding with a renamed custom catalog and repeated invocation. Corrected CI, including the dependency audit which was skipped after the earlier failure, remains pending.

The final responsibility refinement removes role options from new work-item and reassignment forms, rejects role IDs in both service and HTTP calls, and requires active individual accounts with work-item read and task-specific completion permission. Existing role-assigned records are still covered by regression tests using pre-upgrade fixture state; they are not created via the new assignment API. Additional tests cover incompatible task permissions, inactive accounts, returning a legacy assignment to the shared queue with audit history, and absence of role options. The prior successful run #90 validated the preceding baseline, not this refinement.

CI run #94 passed the individual assignment refinement on both Python versions, including the dependency audit. Subsequent manual validation exposed confusing governance register/work navigation and a personal-only dashboard link. The follow-up defaults work to All authorized items, distinguishes the finding governance register by name, and shares the same bucket predicates and four workload counters across dashboard and work page. Regression coverage includes a four-open-item example plus a terminal item and scoped accounts, matching each displayed count against its drill-down. The new UI and latest CI still require validation.

CI run #96 passed the all-visible governance navigation and counter-alignment increment. The final dashboard polish introduces a shared metric tile and read-only governance decision event drill-down. Added tests check all 17 links for an administrator, metric/event count alignment including superseded decisions, and route authorization for restricted roles. CSS visual alignment and browser interaction require manual verification; fresh campaign seeding already uses the new assignment model. Latest execution evidence pending.

### v0.20.0 release baseline

The merged governance development baseline passed all 381 tests on Python 3.11 and 3.12, SQLite restore and dependency auditing in [CI run 47542683309](https://github.com/quasialex/Arbitrator/actions/runs/47542683309). The earlier coverage script traced selected modules only; the release script enumerates all test modules in bounded batches. Report the resulting release coverage only from its actual CI artifact. Container verification is a new release gate; smoke-test JSON, installed dependency inventory, audit JSON and image inspection are retained as evidence. Docker CI does not establish rootless Podman compatibility until separately exercised. See [deployment](DEPLOYMENT.md).

#### Release-branch execution evidence (5 December 2026)

[PR #29 CI run 47555197430](https://github.com/quasialex/Arbitrator/actions/runs/47555197430) passed all jobs: 381 tests on each of Python 3.11 and 3.12, 87% application line coverage on both (3,638 measured statements, 468 missed), synthetic evaluations, SQLite restore, Python dependency audits and Docker container validation. The earlier selected-module coverage measurement of 79% is not directly comparable because the release coverage pipeline traces the full test suite. No known vulnerabilities were reported by the dependency audit at execution time; this does not establish that the image or application is vulnerability-free.

Maintainer-reported local Podman 5.7.0 results: image build successful, all 15 automated container smoke checks passed, persistent Compose service started using podman-compose 1.5.0, and `/health` returned `{"status":"ok","version":"0.20.0"}`. The bootstrap container's network cleanup produced an AppArmor signal denial involving pasta; the persistent service remained operational. See [deployment troubleshooting](DEPLOYMENT.md#rootless-podman-troubleshooting). These results describe the tested release-branch image, not the as-yet-unpublished tagged image. Preserve the local smoke JSON separately as academic evidence.

## Release coverage acceptance criterion

The [PR #32 verification run](https://github.com/quasialex/Arbitrator/actions/runs/47558716437), at commit `8299a3e3ea054197a0f43416a203cd4efe5f12e5`, passed 443 regression tests on each of Python 3.11 and 3.12. Both measured 3,395 of 3,638 application statements covered (93.32%; 243 missed; CI displays 93%). The 90% minimum line-coverage acceptance criterion is now enforced by `scripts/run_coverage.sh`. The container job and Python dependency audits also passed; no known Python dependency vulnerabilities were reported at execution time. These are pre-publication measurements, not verification of the final tagged artifact.

The preceding full-suite baseline covered 3,170 of 3,638 statements (87.14%). The test-only increment added 62 cases and exercised 225 additional existing statements without production code changes or coverage exclusions. Initial PR #32 CI failed on two new test assumptions (required form fields and mandatory contact email); corrected assertions verified the existing behavior and both Python jobs passed. Line coverage measures executed statements, not exhaustive branch coverage, correctness or security assurance.

The maintainer's final development-branch Podman retest at `5f2390d` also passed all 15 smoke checks after building in Docker-compatible format; the persistent volume survived Compose teardown and replacement. The targeted local AppArmor correction resolved the observed pasta cleanup failure. This was before the test-only increment; tagged-image verification remains separate.

## Post-release correlation experiments

The preceding figures are historical measurements of the versions identified in their respective sections. See [identifier-aware validation](IDENTIFIER_VALIDATION.md) for the frozen December 12 challenge and [service-mapping validation](SERVICE_MAPPING_VALIDATION.md) for the subsequent evidence-assisted experiment. The latter introduces a narrowly bounded advisory exception to the historical port exclusion, without changing the historical fixtures or results. The raw, ablated, assisted and stress reports are distinct experiments and must not be pooled. CI attempts all five reports even when an acceptance check fails, so diagnostic results are retained.

The [13 December service-mapping results](SERVICE_MAPPING_VALIDATION.md#measured-results--13-december-2026) show 521 passing regression tests per Python version, 93.36% line coverage, 100% precision/recall on the enriched counterpart and 92% precision / 95.83% recall on the separate stress matrix. The raw challenge and individual stress subgroups remain below at least one target; conclusions are conditional on synthetic evidence. See [CI run 49108224688](https://github.com/quasialex/Arbitrator/actions/runs/49108224688). The v0.20.0 published release evidence is unchanged.

The [300-record ingestion fidelity experiment](INGESTION_ACCURACY.md) independently reproduced 300/300 exact record matches and 16/16 integrity checks on both Python versions in [CI run 49113163255](https://github.com/quasialex/Arbitrator/actions/runs/49113163255), with 526 regression tests and 93.38% coverage. FR-01 is met on the synthetic corpus. The [consolidated acceptance protocol](ACCEPTANCE.md) maps the original requirements to quantitative reports and named regression checks.
