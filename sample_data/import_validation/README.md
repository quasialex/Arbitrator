# Synthetic file import validation

These fictional files use reserved documentation IPs and .test names. They are not original vendor exports, real vulnerabilities, or evidence of live scanner compatibility. The layouts are informed by the reference importers and existing Arbitrator adapters. All CVE references are illustrative.

Create three assessments in a new disposable database and import each file once:

| File | UI format | Rows / findings / observations | Distinct assets in file |
| --- | --- | ---: | ---: |
| plextrac_validation.ptrac | PlexTrac PTRAC | 10 / 10 / 10 | 5 |
| nessus_validation.csv | Nessus CSV | 7 / 7 / 7 | 5 |
| pentest_validation.csv | Generic penetration-test CSV | 5 / 5 / 5 | 3 |

Combined expected totals: 7 assets, 22 findings, 22 observations, 3 import batches. Exact repeated uploads to the same assessment should add no records.

Inspect the PlexTrac TLS finding on 443 and 8443, merged-assets inventory on 22 and 80, two API paths, and the retained descriptions and remediation. The Nessus sample includes quoted multiline plugin output, CVSS metadata, a repeated plugin on different services, and all severity levels. The pentest sample includes multiline remediation, quoted evidence, two distinct paths, and untrusted imported owner labels. The shared fictional CVE on 192.0.2.10:443 should produce advisory cross-source candidates, not merged findings. Exhibit metadata is retained, but the sample has no actual attachment.

Run `python -m pytest tests/test_file_import_validation.py -v` and the full suite before accepting the feature.

All required-scoring CSV/PTRAC samples now supply fictional CVSS scores. `tenable_validation.json` is a separate three-record mocked export example covering multiple score versions, an explicit zero and a severity discrepancy; it is not included in the original combined three-file count. Nuclei remains optional. No genuine vendor export or live connector was used.
