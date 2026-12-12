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
