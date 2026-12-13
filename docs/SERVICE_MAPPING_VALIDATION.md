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
