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
