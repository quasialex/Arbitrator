"""Consolidate capstone acceptance requirements into an explicit evidence matrix.

Use fresh evidence from the current checkout. No production database is accessed.
"""
from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from tempfile import TemporaryDirectory

# Each requirement uses named, existing integration/regression cases; a missing,
# skipped or failed required case cannot silently become a pass.
CASES = {
    "FR-02": [
        "test_services.test_same_file_reimport_is_idempotent",
        "test_services.test_second_import_preserves_finding_history",
        "test_identifier_correlation.test_vip_and_backend_pool_preserve_five_affected_endpoints",
    ],
    "FR-04": [
        "test_v06_domain.test_finding_single_responsible_team",
        "test_v06_domain.test_vulnerability_specific_routing_overrides_generic_asset_mapping",
        "test_v06_domain.test_conflicting_equally_specific_rules_fail_closed",
        "test_v06_domain.test_manual_routing_is_preserved",
        "test_v015_workflows.test_scoped_routing_targets_one_finding_and_preserves_manual",
    ],
    "FR-05": [
        "test_governance_validation.test_creator_tracks_request_but_cannot_approve",
        "test_governance_validation.test_approval_creates_one_authenticated_decision_and_keeps_technical_status",
        "test_governance_validation.test_latest_decision_supersedes_review_deadline_without_erasing_history",
        "test_v06_auth.test_governance_decision_records_authenticated_actor",
    ],
    "FR-06": [
        "test_dashboard_metrics.test_logical_assets_change_without_changing_finding_or_observation_counts",
        "test_dashboard_metrics.test_governance_history_permission_and_tile_link",
        "test_v08_features.test_profile_settings_and_sorting_filters",
        "test_v06_auth.test_login_and_read_only_denies_import_and_approval",
        "test_acceptance_scale.test_thousand_findings_paginated_register",
    ],
    "NFR-02": [
        "test_release_coverage.test_assessment_and_import_http_validation",
        "test_v015_workflows.test_scoped_routing_targets_one_finding_and_preserves_manual",
        "test_v06_auth.test_governance_decision_records_authenticated_actor",
    ],
    "NFR-04": ["test_acceptance_scale.test_thousand_findings_paginated_register"],
    "NFR-05": [
        "test_security_hardening.test_every_registered_route_has_explicit_access_policy_and_mutation_csrf",
        "test_security_hardening.test_unlisted_route_is_denied_even_to_administrator",
        "test_v06_auth.test_login_and_read_only_denies_import_and_approval",
        "test_v06_auth.test_missing_csrf_blocks_mutation",
        "test_v06_auth.test_assigning_user_roles_revokes_sessions",
        "test_release_coverage.test_csv_rejects_bad_inputs_atomically",
        "test_v013_integrations.test_servicenow_instance_restriction_and_encryption",
        "test_v015_workflows.test_shared_tenable_credential_is_locked_and_visible_only_to_manager",
        "test_dashboard_metrics.test_governance_history_permission_and_tile_link",
    ],
}
ROOT = Path(__file__).resolve().parents[1]


def evidence(directory, name):
    return json.loads((directory / name).read_text())


def test_results(path):
    tests = []
    for case in ET.parse(path).getroot().iter("testcase"):
        module = case.get("classname", "").split(".")[-1]
        name = case.get("name", "").split("[", 1)[0]
        passed = not any(case.find(tag) is not None for tag in ("failure", "error", "skipped"))
        tests.append((module + "." + name, passed))
    return tests


def named_checks(tests, requirement):
    checks = []
    for name in CASES[requirement]:
        matches = [passed for key, passed in tests if key == name]
        checks.append({"test": name, "executions": len(matches),
                       "passed": bool(matches) and all(matches)})
    return checks


def matrix(directory, junit, coverage, environment):
    ingestion = evidence(directory, "ingestion_accuracy_ci.json")
    raw = evidence(directory, "identifier_validation_ci.json")
    enriched = evidence(directory, "identifier_enriched_ci.json")
    stress = evidence(directory, "identifier_stress_ci.json")
    performance = evidence(directory, "acceptance_performance_ci.json")
    backup = evidence(directory, "backup_ci.json")
    tests = test_results(junit)
    rows = []

    def add(id, target, actual, passed, scope, *, informational=False):
        rows.append({"requirement": id, "target": target, "actual": actual,
                     "status": "NOT MEASURED" if passed is None else "PASS" if passed else "FAIL",
                     "scope": scope, "gating": not informational})

    def named(id, target, scope, extra=True):
        checks = named_checks(tests, id)
        add(id, target, checks, all(c["passed"] for c in checks) and extra, scope)

    add("FR-01", "Three core formats; at least 95 percent exact valid-record fidelity",
        {"aggregate": ingestion["aggregate"], "formats": [
            {k: r[k] for k in ("source", "valid_records", "correct_records", "accuracy")}
            for r in ingestion["sources"]], "integrity": ingestion["integrity_checks"]},
        ingestion["aggregate"]["meets_target"],
        "Controlled 300-record synthetic corpus; not independently sourced field data.")
    named("FR-02", "Separate affected instances, idempotent reimport and retained retest history",
          "Automated persisted-domain and VIP/backend checks.",
          extra=all(c["passed"] for c in ingestion["integrity_checks"]))
    add("FR-03", "At least 90 percent precision and recall on labeled cases; advisory only",
        {"raw": raw["aggregate"], "enriched": enriched["aggregate"], "stress": stress["aggregate"],
         "stress_subgroups": stress["groups"], "hard_safety_violations": stress["hard_safety_violations"]},
        all(r["aggregate"]["meets_90_percent_precision_and_recall"] and not r["hard_safety_violations"]
            for r in (enriched, stress)),
        "Conditional synthetic aggregate pass; raw and subgroup limitations remain.")
    named("FR-04", "Zero or one remediation team; rule, override and triage verification",
          "Automated ownership and routing checks.")
    named("FR-05", "Authorized and denied decisions; actor, time and history",
          "Automated governance and authenticated attribution checks.")
    named("FR-06", "Correct register counts, filters, pagination and permissions",
          "Automated dashboard/register and access checks.")
    add("NFR-01", "1,000 instances; median import and matching each at most 5,000 ms locally",
        {"records": performance["records"], "runs": performance["runs"],
         "import_ms": performance["median_import_ms"], "matching_ms": performance["median_candidate_eval_ms"],
         "environment": environment},
        performance["records"] == 1000 and performance["median_import_ms"] <= 5000
        and performance["median_candidate_eval_ms"] <= 5000,
        "Timing is environment-dependent; CI is a reference measurement, not a local-hardware guarantee.",
        informational=environment != "local")
    checks = named_checks(tests, "NFR-02")
    add("NFR-02", "Import, assignment and decision walkthrough with clear feedback",
        checks, all(c["passed"] for c in checks),
        "Automated workflow/feedback proxy only; human usability and satisfaction not assessed.")
    add("NFR-03", "Idempotency and backup/restore integrity",
        {"duplicate_checks": [c for c in ingestion["integrity_checks"] if c["check"] == "exact_replay_idempotency"],
         "backup": backup},
        all(c["passed"] for c in ingestion["integrity_checks"] if c["check"] == "exact_replay_idempotency")
        and backup["restored"] and backup["integrity_check"] == "ok" and backup["foreign_key_violations"] == 0,
        "Synthetic database restore; no production recovery guarantee.")
    named("NFR-04", "1,000 stored instances and paginated register results",
          "Automated HTTP pagination across first, middle and last page; no concurrency claim.")
    named("NFR-05", "Authorization, sessions, CSRF, safe parsing, audit and credential protection",
          "Developer-led automated security checks; independent security assessment not performed.")
    covered = total = None
    if coverage is not None:
        root = ET.parse(coverage).getroot()
        covered, total = int(root.attrib["lines-covered"]), int(root.attrib["lines-valid"])
    add("QA-COVERAGE", "At least 90 percent application line coverage",
        {"covered": covered, "total": total, "ratio": covered / total if total else None},
        covered / total >= .9 if total else None,
        "Complete coverage pipeline; line execution is not correctness or security assurance.",
        informational=coverage is None)
    add("QA-REGRESSION", "All collected regression tests pass",
        {"executed": len(tests), "passed": sum(p for _, p in tests)},
        bool(tests) and all(p for _, p in tests), "Current JUnit report.")
    return {"environment": {"kind": environment, "python": platform.python_version(),
                            "platform": platform.platform(), "machine": platform.machine()},
            "requirements": rows,
            "automated_gate_passed": all(r["status"] == "PASS" for r in rows if r["gating"]),
            "limitations": ["Synthetic data are not an independent field sample.",
                            "Subgroup correlation thresholds are not universally met.",
                            "Human usability, independent security and live field validation remain outside automated gates."]}


def run_local(directory, coverage):
    from scripts.evaluate_ingestion_accuracy import evaluate as ingest
    from scripts.evaluate_identifier_validation import evaluate as correlate, FIXTURE
    from scripts.benchmark_correlation import evaluate as benchmark
    from scripts.verify_sqlite_backup import verify
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from app.models import Base
    from app.services import create_assessment, import_findings
    def write(name, result):
        (directory / name).write_text(json.dumps(result, indent=2) + "\n")
    junit = directory / "pytest-results.xml"
    subprocess.run([sys.executable, "-m", "pytest", "-q", "--junitxml=" + str(junit)],
                   cwd=ROOT, check=False)
    write("ingestion_accuracy_ci.json", ingest())
    write("identifier_validation_ci.json", correlate())
    write("identifier_enriched_ci.json", correlate(FIXTURE.with_name("identifier_correlation_enriched.json")))
    write("identifier_stress_ci.json", correlate(FIXTURE.with_name("identifier_correlation_stress.json")))
    write("acceptance_performance_ci.json", benchmark(1000, 3))
    # Restore a populated synthetic DB, not the user's running application.
    database = directory / "backup-fixture.sqlite3"
    engine = create_engine("sqlite:///" + str(database))
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as db:
            assessment = create_assessment(db, "Acceptance backup", "Baseline")
            raw = (ROOT / "sample_data/ingestion_accuracy/generic.csv").read_bytes()
            import_findings(db, raw, "generic.csv", "generic_csv", assessment.id)
    finally:
        engine.dispose()
    write("backup_ci.json", verify(database))
    if coverage:
        subprocess.run(["bash", "scripts/run_coverage.sh"], cwd=ROOT, check=True)
    return junit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path, help="Use explicit current-run CI evidence instead of executing locally")
    parser.add_argument("--junit", type=Path)
    parser.add_argument("--coverage", type=Path, help="Current CI coverage XML")
    parser.add_argument("--with-coverage", action="store_true", help="Run the full coverage pipeline locally")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--require-target", action="store_true")
    args = parser.parse_args()
    if args.evidence_dir:
        if not args.junit or not args.coverage:
            parser.error("CI evidence requires --junit and --coverage")
        report = matrix(args.evidence_dir, args.junit, args.coverage, "ci")
    else:
        with TemporaryDirectory(prefix="arbitrator-acceptance-") as tmp:
            directory = Path(tmp)
            junit = run_local(directory, args.with_coverage)
            report = matrix(directory, junit, ROOT / "coverage.xml" if args.with_coverage else None, "local")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    for row in report["requirements"]:
        ident, actual = row["requirement"], row["actual"]
        if ident == "FR-01":
            a = actual["aggregate"]
            detail = f'{a["correct_records"]}/{a["valid_records"]} records ({a["accuracy"]:.2%}); ' + ", ".join(
                f'{f["source"]}: {f["accuracy"]:.2%}' for f in actual["formats"])
        elif ident == "FR-03":
            detail = "; ".join(f'{name}: precision {actual[name]["precision"]:.2%}, recall {actual[name]["recall"]:.2%}'
                               for name in ("raw", "enriched", "stress"))
        elif ident == "NFR-01":
            detail = f'{actual["records"]} records; import {actual["import_ms"]:.2f} ms; matching {actual["matching_ms"]:.2f} ms'
        elif ident == "NFR-03":
            detail = f'Backup restored: {actual["backup"]["restored"]}; foreign-key violations: {actual["backup"]["foreign_key_violations"]}'
        elif ident == "QA-COVERAGE":
            detail = f'{actual["ratio"]:.2%} ({actual["covered"]}/{actual["total"]})' if actual["ratio"] is not None else "Not measured"
        elif ident == "QA-REGRESSION":
            detail = f'{actual["passed"]}/{actual["executed"]} tests passed'
        else:
            detail = f'{sum(c["passed"] for c in actual)}/{len(actual)} named checks passed'
        print(f'{ident:14} {row["status"]:13} {row["target"]}')
        print(f'  Actual: {detail}')
        print(f'  Scope: {row["scope"]}')
    print("Automated gate:", "PASS" if report["automated_gate_passed"] else "FAIL")
    print("Full report:", args.output)
    if args.require_target and not report["automated_gate_passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
