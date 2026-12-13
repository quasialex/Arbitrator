# Evidence-assisted service-instance correlation — experimental increment

## Purpose and hypothesis

The original 18-pair challenge on v0.20.0 measured 77.78% precision and 87.50% recall. Its two false-positive Review suggestions were indistinguishable from true matches using coarse source metadata; its false negative lacked explicit port-translation evidence. FR-03 requires at least 90% precision and recall on labeled cases. The earlier conditional 90% result on the 228-pair benchmark does not establish generalization.

We hypothesize that additional instance-specific evidence, plus a narrowly scoped service mapping exception, can improve accuracy without weakening the distinction between vulnerability type and affected instance. Same CVE identifies a cataloged vulnerability, not an asset or deployed service. A VIP and independent backends remain different observed endpoints.

## Frozen fixtures and comparisons

The fixtures were committed before the implementation and evaluation in commit `ccb8e2d89f1451d9435aef4a37d488312f726634`. No original labels or fixtures are changed.

1. Original 18-pair challenge: retain the raw-input baseline.
2. Enriched counterpart: same 18 cases and labels, fictional technical evidence made explicit for ambiguous positive and negative cases; explicit same-host listener mapping for the translated-port case. Run with and without mapping fields to isolate the new exception.
3. Separate 48-pair synthetic stress matrix: 16 comparisons per CVE availability group, eight positive and eight negative in each. Includes documented TCP/UDP mappings, conflicting components, different hosts, mismatching CVEs and references, wrong port pair, grouped CVEs, missing mapping and indistinguishable titles. Labels follow the described fictional deployments; evidence and labels are authored together, so this is not a blinded or independent validation set. Compare with mapping fields ablated.

The mapping exception is limited to the exact same asset, transport and single shared CVE, matching explicit structured evidence, the same mapping reference, the exact observed pair of ports, and identical path (component scope can have no path). Imported fields are not an authorization or identity authority and are not independently validated against network configuration. All translated-port suggestions are Review confidence. No data migration, automatic merges, inferred relationships across a VIP/backend pool or changes to severity/ownership/governance. The original observation and finding identities remain untouched.

## Evaluation and quality gates

Report TP, FP, FN, TN, precision, recall, F1, FPR, subgroup metrics, error IDs and all case outcomes. No label changes or removal of ambiguous pairs. The enriched and stress experiments require aggregate precision and recall >=90% and zero hard-safety violations; raw/ablated results remain diagnostic, even if they fail that target. Report subgroup limitations even when the aggregate meets the criterion. The existing 90% application coverage gate remains independent.

Run from the repository with development dependencies installed:

```bash
python -m pytest -q tests/test_service_mapping_correlation.py
python -m scripts.evaluate_identifier_validation
python -m scripts.evaluate_identifier_validation --fixture sample_data/identifier_correlation_enriched.json --without-service-mapping
python -m scripts.evaluate_identifier_validation --fixture sample_data/identifier_correlation_enriched.json --require-target
python -m scripts.evaluate_identifier_validation --fixture sample_data/identifier_correlation_stress.json --without-service-mapping
python -m scripts.evaluate_identifier_validation --fixture sample_data/identifier_correlation_stress.json --require-target
bash scripts/run_coverage.sh
```

CI preserves all five JSON reports as well as regression and coverage evidence. Acceptance requires actual execution, not expectations inferred from the fixture. The v0.20.0 tag is immutable. A changed application needs a separate reviewed maintenance release if this experiment is accepted.

## Limitations

This is a developer-authored controlled test, not a representative sample of assessment data. The assisted fixture is explicitly designed to test the value of additional evidence and is not an independent performance estimate. The stress matrix balances classes by design rather than reflecting natural prevalence. A review suggestion is measured as a positive candidate, even if an analyst could subsequently reject it. Missing topology and truly indistinguishable inputs remain limitations. No general 90% accuracy, enterprise topology support, independent validation, or production readiness is claimed.


## Measured results — 13 December 2026

[PR #38 CI run 49108224688](https://github.com/quasialex/Arbitrator/actions/runs/49108224688), source commit `6620d549240d0862a96a0c923267fc1d52c5fbd8`, succeeded on Python 3.11 and 3.12 and passed container validation. Both Python jobs reported identical confusion matrices for all five experiments.

| Experiment | Pairs | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Aggregate target |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Original identifier challenge | 18 | 7 | 2 | 1 | 8 | 77.78% | 87.50% | 82.35% | 20% | Not met |
| Enriched, mapping ablated | 18 | 7 | 0 | 1 | 10 | 100% | 87.50% | 93.33% | 0% | Not met |
| Enriched, mapping enabled | 18 | 8 | 0 | 0 | 10 | 100% | 100% | 100% | 0% | Met |
| Stress, mapping ablated | 48 | 21 | 2 | 3 | 22 | 91.30% | 87.50% | 89.36% | 8.33% | Not met |
| Stress, mapping enabled | 48 | 23 | 2 | 1 | 22 | 92.00% | 95.83% | 93.88% | 8.33% | Met |

All five evaluations recorded zero hard-safety violations. The enabled stress fixture still has three classification errors. The subgroup results must not be obscured by the aggregate result:

| Stress subgroup | TP | FP | FN | TN | Precision | Recall | F1 | Both targets met? |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| Both CVEs | 7 | 0 | 1 | 8 | 100% | 87.50% | 93.33% | No |
| Neither CVE | 8 | 1 | 0 | 7 | 88.89% | 100% | 94.12% | No |
| Mixed CVE availability | 8 | 1 | 0 | 7 | 88.89% | 100% | 94.12% | No |

Enrichment resolves the original ambiguous title matches by supplying explicit affected-object evidence in the fictional deployment, rather than changing the ground-truth labels. The mapping ablation isolates the new rule: enabling it recovers CVE-06 in the enriched counterpart and B03/B04 in the stress matrix, with no additional false positives on either fixture. Stress recall increases by 8.33 percentage points. B08 remains a false negative because neither observation contains the mapping evidence. N16 and M16 remain false-positive Review suggestions because independent defects have indistinguishable coarse input. No finding is automatically merged. Each subgroup has only eight positive and eight negative pairs; individual errors therefore have a substantial effect on subgroup percentages.

The aggregate FR-03 threshold is met **conditionally on these evidence-assisted synthetic evaluations**, not on the original raw challenge or on every subgroup. The 100% enriched result is a controlled demonstration, not an independent estimate. Neither the stress matrix nor the enriched counterpart establishes field performance. Retain the original results and all subgroup failures in academic reporting. Do not pool the fixtures.

### Regression and reproducibility

| Verification | Tests | Duration | Application line coverage |
|---|---:|---:|---:|
| Python 3.11, job 151061706120 | 521 passed | 73.63 s | 93.36% |
| Python 3.12, job 151061706036 | 521 passed | 74.35 s | 93.36% |

Coverage: 3,415 of 3,658 application statements (243 missed; CI displays 93%). The 90% line-coverage gate passed. Container validation, the historical correlation evaluations, SQLite recovery and dependency audit checks passed; no known Python dependency vulnerabilities were reported at execution time. The maintainer's native Python 3.14 environment at the corrected feature commit passed 88 focused tests in 8.76 seconds and produced identical enabled enriched/stress confusion matrices and fixture digests. This is supplementary reproducibility evidence, not full Python 3.14 compatibility certification.

The initial CI run failed four historical fixture-schema checks because the evaluator shared an expanding import-field definition; the frozen version-2 schema was decoupled without modifying labels or expectations. A subsequent local CLI run exposed an argparse help-string formatting defect on Python 3.14; commit `6620d54` corrected the text and added four end-to-end CLI checks. Neither correction changed matching behavior. All checks passed on the cited final test commit.

**Disposition:** retain the conservative matching rule and document residual uncertainty. This is a pre-publication application increment, not a verification of a v0.20.1 release artifact. Promotion, version packaging, release workflow and published-image checks are separate gates.
