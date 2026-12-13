# Supplementary identifier-aware validation (post-v0.20.0)

**Purpose.** Address Unit 3 feedback on measuring false correlations and prioritization differences for findings with and without standardized vulnerability identifiers. The published v0.20.0 tag is unchanged. The production implementation remains frozen; these tests evaluate the released behavior, including limitations.

## Distinguish the evaluation objects

- A shared CVE denotes the same cataloged vulnerability, subject to correct scanner identification. A shared CWE denotes a weakness class, not necessarily the same defect.
- A finding is an affected instance, with asset, source and service/location provenance. A shared CVE does not establish that assets, ports or underlying deployed instances are identical.
- A VIP on TCP 443 forwarding to four distinct backends on TCP 8443 is a service-topology relationship, not an asset-alias relationship. Preserve five observed endpoints and their remediation evidence. Do not manufacture confirmed identity links to improve recall.
- The current correlation algorithm suggests cross-source instance matches within the same or verified equivalent asset identity. It has no topology-aware service mapping. A known translated-port equivalence is a diagnostic false negative, not evidence that the CVE differs.
- Without CVE identifiers, equal severity, port or host alone is insufficient to identify a defect. Identical coarse titles can cause ambiguous Review suggestions; no candidate is automatically merged.

## Experimental design

The separate fixture `sample_data/identifier_correlation_challenge.json` contains 18 pre-labeled controlled pairs, six in each CVE-availability stratum (both, neither, mixed). Each pair is imported using the actual generic/Nessus adapters into a disposable SQLite database. Evaluate both directions, preserve independent findings and observation history, and record confidence, rationale and all confusion-matrix cells. Report precision, recall, F1, false-positive rate and error identifiers per group and overall. Labels specify instance equivalence; vulnerability-type equivalence is not the measured endpoint. Ambiguous positives/negatives remain in the denominator. The old 228-pair fixture is unchanged.

Target: at least 90% precision and recall overall; report subgroup values separately and do not claim independent validation. Hard-safety regression assertions require explicit asset, CVE and technical-context contradictions to remain excluded, and all findings to remain individually trackable. Diagnostic errors do not fail the test solely because the research target is missed; they must remain visible in the report. Do not change labels or weaken exclusions to achieve a target.

The priority comparison uses the same source, title, asset, location, supplied CVSS score/version, evidence, and routing policy; only CVE availability varies within the pair (distinct source keys preserve separate findings). Higher/lower controls and both import orders test the actual severity/CVSS register order; equal-score ties use record ID, not CVE availability. Both findings must receive equivalent routing and authorized governance eligibility. Verify denied analyst approvals, authenticated decision attribution, rationale and review date, and unchanged technical status. Missing CVSS and explicit zero are separately tested using Nuclei imports and actual UI filtering/sorting. This measures bounded severity/ranking/workflow behavior, not a business-risk or exploitability prioritization algorithm. No KEV lookup, verified exploitability scoring or business-criticality model is implemented or claimed.

## Reproduce

From the repository checkout in its development environment:

```bash
python -m pytest -q tests/test_identifier_correlation.py tests/test_identifier_prioritization.py
python -m scripts.evaluate_identifier_validation --output docs/evidence/identifier_validation_ci.json
bash scripts/run_coverage.sh
```

CI uploads the JSON and JUnit results alongside the existing evaluation artifacts. Record the exact run, commit, measured outcomes, and remaining limitations in the coursework only after execution. These are developer-authored synthetic checks, not independently labeled field data or a formal fairness certification.

## Measured supplementary results — 12 December 2026

[PR #37 verification run 49013010538](https://github.com/quasialex/Arbitrator/actions/runs/49013010538), test commit `1fff8060d8e460688e206d12126ec22d6f8dd8b7`, passed the complete 462-case regression suite on both Python 3.11 and 3.12 (19 additional cases since the tagged release). Application coverage remained 3,395/3,638 statements (93.32%; 243 missed). The container validation and Python dependency audits passed. The two Python jobs independently produced the same identifier-aware evaluation counts. The original v0.20.0 release evidence remains unchanged.

| CVE availability | TP | FP | FN | TN | Precision | Recall | F1 | False-positive rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Both | 2 | 0 | 1 | 3 | 100% | 66.67% | 80% | 0% |
| Neither | 2 | 1 | 0 | 3 | 66.67% | 100% | 80% | 25% |
| Mixed | 3 | 1 | 0 | 2 | 75% | 100% | 85.71% | 33.33% |
| Overall | 7 | 2 | 1 | 8 | 77.78% | 87.50% | 82.35% | 20% |

The supplementary fixture **does not meet** the 90% precision and recall research target. Its results are separate from the original 228-pair enriched challenge, which achieved 90% on both metrics conditional on verified asset links. Do not pool the two deliberately different fixtures or interpret their difference as a regression between software versions: production matching code was unchanged.

- `CVE-06`: one false negative where the same installed service is accessed via translated ports. Without verified service topology, the existing conservative port constraint excludes the pair. A shared CVE establishes type-level identity, not service-instance equivalence.
- `NONE-03` and `MIX-04`: two false-positive Review suggestions from indistinguishable coarse titles and service context, with insufficient technical evidence to distinguish independent root causes. They do not automatically merge records.
- Zero explicit contradiction (hard-safety) violations were observed. The VIP/four-backend scenario passed the endpoint-preservation, cross-source suggestion, repeated-assessment and duplicate-upload checks.

Both controlled ranking/routing/governance tests passed with reversed import order: equal severity and CVSS placed the matched CVE/no-CVE records in the same ranking tier, both received the same rule-based team assignment, both unauthorized approvals were denied per run and the authorized approvals preserved actor, rationale, review date and open technical status. The missing-CVSS/explicit-zero test also passed. This is bounded evidence of identifier-independent behavior under the specified conditions, not a population-wide fairness claim or evaluation of a business-risk prediction algorithm.

**Decision:** retain the v0.20.0 application and the new diagnostic results as-is. Verified service topology is future work (issue #17). Additional distinguishing technical evidence or explicit analyst review is needed for ambiguous title matches; simply removing title-based candidates may reduce recall. No new release or changed acceptance thresholds are required to report the research result honestly. A change to matching behavior would require separately justified requirements and evaluation.

## Follow-up experiment

The December 12 validation above is a historical record of the v0.20.0 behavior. The subsequent [service-mapping validation experiment](SERVICE_MAPPING_VALIDATION.md) preserves this raw challenge and evaluates an enriched counterpart and a separate stress matrix. It does not replace the results reported here.
