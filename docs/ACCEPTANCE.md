# Capstone acceptance verification

Traceability to the original Unit 3 architecture and version control report, Tables 2–3. This matrix consolidates **existing** requirements, not new acceptance criteria or retroactive changes to them. Results identify a tested source commit, not a published release unless explicitly stated.

Run the complete local automated acceptance verification from a clean checkout with development dependencies installed:

```bash
python -m scripts.verify_acceptance --with-coverage --output ~/Arbitrator-Evidence/acceptance-matrix.json --require-target
```

The script executes the regression suite, 300-record ingestion fidelity evaluation, original and assisted correlation challenges, three 1,000-record benchmark runs, synthetic populated database recovery, and optionally the full coverage pipeline. It emits explicit requirement IDs, thresholds, measured results, pass/fail states, linked test names and limitations. CI reuses current-run JUnit, coverage and JSON artifacts and performs the 1,000-instance benchmark; the CI timing result is informative because the original five-second target is defined for local hardware. The separate scale test imports 1,000 findings and checks actual first, middle and last pages and filtered register results.

| Requirement | Verification |
|---|---|
| FR-01 | Three core formats; at least 95 percent exact record fidelity; malformed-input integrity checks |
| FR-02 | Reimport, retest, separate instances and observation preservation |
| FR-03 | At least 90 percent aggregate precision and recall on labeled cases; conditional assisted synthetic results; retain raw/subgroup failures |
| FR-04 | Ownership cardinality, rule precedence, override and triage |
| FR-05 | Authorized/denied governance, authenticated actor, decision chronology and history |
| FR-06 | Counts, filtering, pagination and access |
| NFR-01 | 1,000 instances; median import and matching time measured separately against proposed local 5-second thresholds |
| NFR-02 | Automated import, assignment and decision/feedback checks as walkthrough proxy; human usability remains unverified |
| NFR-03 | Idempotency and SQLite backup integrity, foreign keys and content match |
| NFR-04 | 1,000 instances and paginated results, no enterprise concurrency claim |
| NFR-05 | Developer-led authorization, sessions, CSRF, parsing, audit and credential-protection checks |
| QA coverage | At least 90 percent application line coverage (separate project criterion) |
| QA regression | All collected automated tests pass |

The automated gate is not a declaration of independent security or field validation. The synthetic ingestion corpus and stress fixtures are developer-authored. The earlier conditional correlation results, remaining subgroup failures and the original raw challenge remain visible. Manual usability assessment, genuine operational exports, live provider integrations and independent security review are explicit future work. No additional application features are required by this consolidation.

The console prints each requirement's threshold, measured result, scope and status. JSON retains the detailed test names and individual outcomes. A missing coverage measurement is explicitly marked NOT MEASURED; use the documented --with-coverage command for a complete local run.

## Maintainer-reported local acceptance run — 13 December 2026

Source commit `52a4094a2ee4272b2b402904c4064f411f20a927`, native Linux/Python 3.14 virtual environment. The full automated acceptance verifier returned PASS on all 13 rows, including 527/527 regression tests (41.56 s for the initial full suite) and 93.38% application line coverage (3,416/3,658 statements; 242 missed).

| Requirement | Measured result | Status |
|---|---|---|
| FR-01 | 300/300 exact records, 100/100 per format; 16/16 integrity checks | Pass on synthetic corpus |
| FR-02 | 3/3 named checks | Pass |
| FR-03 | Enriched 100% precision/recall; stress 92.00% precision, 95.83% recall | Conditional aggregate pass; raw and subgroup failures retained |
| FR-04 | 5/5 named checks | Pass |
| FR-05 | 4/4 named checks | Pass |
| FR-06 | 5/5 named checks | Pass |
| NFR-01 | 1,000 instances; median import 1,082.30 ms; median candidate evaluation 411.20 ms (three runs) | Both below proposed 5,000 ms local targets |
| NFR-02 | 3/3 automated workflow checks | Automated proxy pass; human usability not assessed |
| NFR-03 | Backup restored; zero foreign-key violations; idempotency checks passed | Pass on synthetic data |
| NFR-04 | 1/1 1,000-instance pagination test | Pass |
| NFR-05 | 9/9 named security checks | Developer-led automated pass, not independent review |
| QA-COVERAGE | 93.38% | Pass |
| QA-REGRESSION | 527/527 | Pass |

The local coverage run emitted one Python ResourceWarning for an unclosed SQLite connection, reported during a governance test. Inspection identified an existing backup regression test using the SQLite connection transaction context manager without explicit closure. That test now uses contextlib.closing in addition to transaction management. The allocation source of the reported warning has not yet been confirmed by a traced rerun. No production code change or warning suppression is involved. Exact hardware and Python patch version should be retained with the maintainer's local report if making hardware-specific timing claims. These are source-checkout results, not published-image verification.


## Final warning-free source verification — 13 December 2026

At commit `db0f92a5749e2801aeb7900a140fa595821cb67d`, the maintainer's focused traced retest passed 27 tests without warnings. The subsequent complete local run passed 527/527 regression tests (41.37 s), all 13 automated acceptance gates and 93.38% application line coverage (3,416/3,658), with no reported warnings. All ingestion and correlation counts reproduced the prior run. The three-run median for the 1,000-instance benchmark was 1,237.67 ms import and 450.30 ms matching, both below the proposed 5,000 ms thresholds.

[PR #38 CI run 49114243455](https://github.com/quasialex/Arbitrator/actions/runs/49114243455) also passed. Python 3.11: 527 tests in 81.62 s, median import 2,378.88 ms, matching 883.66 ms. Python 3.12: 527 tests in 66.87 s, median import 1,686.17 ms, matching 663.18 ms. Both measured the same application coverage, passed the consolidated acceptance gate and reported no known Python dependency vulnerabilities at execution time. All 15 container smoke checks passed against the pinned runtime dependencies. CI timing is informative; the local measurements are the relevant evidence for the proposed local performance thresholds.

PR #38 was merged into development at `e8906a84b4cc3ee948e470fb78a6c89100c73949`. The subsequent v0.20.1 packaging candidate changes version metadata and documentation, not the verified matching, ingestion, authorization or governance logic. Repeat local acceptance, CI and packaged-image smoke testing before publication. Retain the conditional synthetic scope and independent-validation limitations in all final coursework.
