# FR-01 synthetic ingestion fidelity evaluation

## Protocol (13 December 2026)

The original FR-01 target requires at least 95 percent valid records correctly processed across three core formats. This experiment operationalizes the target using 300 fixed synthetic valid records, 100 per generic consultant CSV, Nessus CSV and Nuclei JSONL. The corpus and normalized expected records were committed before evaluator execution in `26ee0167ce2bf8a380f35f97fc107ec6e86e6fd6`. The inputs are not genuine vendor exports. Ten scenario families are exercised across ten asset identities per source, with shared assets, repeated plugin identifiers on distinct services, host normalization, IPv4/IPv6, CSV quoting and Unicode, CVE/CWE availability, supplied CVSS versions and explicit zero, missing Nuclei scoring and service locations. Source metadata and optional CSV mapping context are included.

A record is correct only when a unique persisted observation is located by its expected asset/source-specific vulnerability key/service location and all checked fields match the independently stored expected values: title, CVE, description, remediation, severity, supplied scoring values, evidence, known detection time, specified provenance and metadata. No application parsing or normalization function constructs the expected values at execution. Missing, duplicate or mismatched records are failures; unexpected observations are separately rejected by the integrity gate. Count exact records, not individually correct fields. The threshold is at least 95 percent overall AND for each format. Each format has 100 baseline records. A 300-record retest in a distinct assessment, duplicate replay, malformed-only and mixed valid/invalid batch rejection, and combined cross-source isolation/counts are separate mandatory integrity checks, not additional accuracy denominator entries. Retest must preserve finding identity and record fidelity. Use a disposable SQLite database with foreign keys enabled.

```bash
python -m scripts.evaluate_ingestion_accuracy --output /tmp/ingestion-accuracy.json --require-target
python -m pytest -q tests/test_ingestion_accuracy.py
```

The report includes fixture digests, exact record failures and reasons, per-source and aggregate accuracy, and integrity results. CI publishes the report even if the gate fails. Do not remove difficult records or infer expected results from the importer. Correct demonstrably erroneous fixture assumptions with explicit review and documented provenance, not to improve results by relabeling actual defects. Any application fix requires regression evidence.

## Scope and limitations

This corpus provides a reproducible synthetic proxy for representative format coverage; it cannot establish a statistically representative real-world ingestion accuracy rate. Repeated scenario families are intentionally stratified and not independent samples. Genuine authorized vendor exports, additional formats, scale/load and independent field validation remain outside this experiment. No claim is made for independent validation or operational security assurance. The results below are measured on the cited source commit, not a released container.


## Measured result (13 December 2026)

[PR #38 verification run 49113163255](https://github.com/quasialex/Arbitrator/actions/runs/49113163255), commit `f37733cc8ef6690c7ecd178e0176ab39f2fd2f27`, passed both Python jobs (3.11 and 3.12) and the container job. Each Python job independently reproduced the maintainer's native local result:

| Format | Required | Valid records | Correct | Incorrect | Accuracy | Result |
|---|---:|---:|---:|---:|---:|---|
| Generic CSV | ≥95% | 100 | 100 | 0 | 100% | Pass |
| Nessus CSV | ≥95% | 100 | 100 | 0 | 100% | Pass |
| Nuclei JSONL | ≥95% | 100 | 100 | 0 | 100% | Pass |
| Overall | ≥95% | 300 | 300 | 0 | 100% | Pass |

Manifest SHA-256: `5364aef40b3cf62568f62ed9a5f5beef136f994cc4e642c46a298dfa390a9126`. All 16 integrity checks passed; no unexpected observations or retest mismatches occurred. Final database counts: 10 assets, 27 source-scoped vulnerability definitions, 300 tracked findings, six batches, 600 observations and 600 observation metadata records. Duplicate replay did not increment counts; invalid-only and mixed valid/invalid uploads were rejected without persistent writes. The 300 retest observations are not part of the baseline accuracy denominator.

Both Python jobs passed 526 regression tests and covered 3,416 of 3,658 application statements (93.38%; 242 missed). No application fix was needed for this corpus. FR-01 is met on the controlled synthetic corpus, not established on independently sourced operational data. No production accuracy or statistical generalization is claimed.
