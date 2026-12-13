"""Acceptance gates and fail-closed boundaries for explicit service mappings."""
import copy
import json

import pytest
from sqlalchemy import select

from app.correlation import find_candidates
from app.correlation_context import normalize_context
from app.models import Finding
from app.services import import_findings
from scripts.evaluate_identifier_validation import FIXTURE, csv_payload, evaluate, evaluate_pair

ENRICHED = FIXTURE.with_name("identifier_correlation_enriched.json")
STRESS = FIXTURE.with_name("identifier_correlation_stress.json")
BASE = json.loads(FIXTURE.read_text())["cases"]
ASSISTED = json.loads(ENRICHED.read_text())["cases"]
TRANSLATED = next(c for c in ASSISTED if c["id"] == "CVE-06")
STRESS_CASES = json.loads(STRESS.read_text())["cases"]


def test_original_fixture_and_labels_retained():
    original = evaluate()
    assert original["fixture_sha256"] == "5103355b8453c82381cf4e1dfcbbedab71c6f6716aadc6eac3f17c7fcc973a23"
    assert original["aggregate"]["confusion"] == {"tp": 7, "fp": 2, "fn": 1, "tn": 8}
    assert [(c["id"], c["expected_same_instance"], c["hard_safety"]) for c in BASE] == [
        (c["id"], c["expected_same_instance"], c["hard_safety"]) for c in ASSISTED]
    for base, assisted in zip(BASE, ASSISTED):
        for side in ("left", "right"):
            for key in ("asset", "title", "port", "protocol", "path", "cve"):
                assert base[side][key] == assisted[side][key]


def test_assisted_experiment_and_mapping_ablation():
    report = evaluate(ENRICHED)
    ablated = evaluate(ENRICHED, without_service_mapping=True)
    assert report["aggregate"]["comparisons"] == 18
    assert report["aggregate"]["meets_90_percent_precision_and_recall"]
    assert not report["hard_safety_violations"]
    assert ablated["aggregate"]["false_negatives"] == ["CVE-06"]
    assert ablated["aggregate"]["confusion"] == {"tp": 7, "fp": 0, "fn": 1, "tn": 10}
    assert all(c["distinct_findings_preserved"] for c in report["cases"])
    assert report["fixture_sha256"] == ablated["fixture_sha256"]


def test_balanced_stress_acceptance():
    report = evaluate(STRESS)
    assert report["aggregate"]["comparisons"] == 48
    for group in report["groups"].values():
        assert group["comparisons"] == 16
        confusion = group["confusion"]
        assert confusion["tp"] + confusion["fn"] == 8
        assert confusion["fp"] + confusion["tn"] == 8
    assert report["aggregate"]["meets_90_percent_precision_and_recall"]
    assert not report["hard_safety_violations"]
    assert all(c["distinct_findings_preserved"] for c in report["cases"])


@pytest.mark.parametrize("case", [c for c in STRESS_CASES if c["hard_safety"]],
                         ids=lambda c: c["id"])
def test_stress_explicit_conflicts_excluded(case):
    assert not evaluate_pair(case)["candidate"]


@pytest.mark.parametrize("raw,expected", [
    ("443,8443", "443,8443"), ("8443, 00443", "443,8443"),
    ("1,65535", "1,65535"), ("0,443", None), ("443,65536", None),
    ("443,443", None), ("443,8443,9443", None), ("443-8443", None),
    ("443/tcp,8443/tcp", None), ("443,\n8443", None), ("any", None),
])
def test_mapping_port_pair_normalization(raw, expected):
    assert normalize_context({"service_port_pair": raw}).get("service_port_pair") == expected


@pytest.mark.parametrize("patch", [
    {"service_mapping_ref": ""}, {"service_mapping_ref": "config:wrong"},
    {"service_port_pair": ""}, {"service_port_pair": "443,9443"},
    {"service_port_pair": "443,443"}, {"component_instance": "other-component"},
    {"affected_object": "POST records:id"}, {"weakness_id": "CWE-89"},
    {"correlation_scope": "component"}, {"protocol": "udp"}, {"protocol": ""},
    {"path": "/other"}, {"path": ""}, {"cve": ""}, {"cve": "CVE-2026-99999"},
    {"cve": "CVE-2026-91001, CVE-2026-99999"}, {"asset": "another.example.test"},
])
def test_missing_or_conflicting_evidence_does_not_authorize_port_exception(patch):
    case = copy.deepcopy(TRANSLATED)
    case["right"].update(patch)
    assert not evaluate_pair(case)["candidate"]


def test_valid_mapping_yields_review_without_merging():
    result = evaluate_pair(TRANSLATED)
    assert result["candidate"] and result["confidence"] == "Review"
    assert "organization-supplied service mapping" in result["reason"]
    assert result["distinct_findings_preserved"]


def test_reimport_without_mapping_removes_advisory_exception(db_session):
    def row(side):
        return dict(TRANSLATED[side], plugin_id=side, severity="High",
                    cvss_score=8.1, cvss_version="3.1", evidence="Fictional evidence")
    left, right = row("left"), row("right")
    import_findings(db_session, csv_payload([left]), "a.csv", "generic_csv")
    import_findings(db_session, csv_payload([right]), "b.csv", "nessus_csv")
    findings = db_session.scalars(select(Finding).order_by(Finding.id)).all()
    assert len(find_candidates(db_session, findings[0].id)) == 1
    fingerprints = [f.fingerprint for f in findings]
    # The latest batch is the authority for source context. Older evidence
    # remains in history, but must not silently authorize matching.
    left["service_mapping_ref"] = ""
    left["service_port_pair"] = ""
    stats = import_findings(db_session, csv_payload([left]), "a-retest.csv", "generic_csv")
    assert stats.reobserved == 1 and stats.findings_created == 0
    assert not find_candidates(db_session, findings[0].id)
    assert not find_candidates(db_session, findings[1].id)
    assert [f.fingerprint for f in findings] == fingerprints
    assert len(findings[0].observations) == 2


def test_conflicting_mapping_claims_in_latest_batch_fail_closed(db_session):
    def row(side):
        return dict(TRANSLATED[side], plugin_id=side, severity="High",
                    cvss_score=8.1, cvss_version="3.1", evidence="Fictional evidence")
    left, right = row("left"), row("right")
    conflict = dict(left, service_mapping_ref="config:conflicting")
    stats = import_findings(db_session, csv_payload([left, conflict]), "a.csv", "generic_csv")
    assert stats.findings_created == 1 and stats.observations_created == 2
    import_findings(db_session, csv_payload([right]), "b.csv", "nessus_csv")
    findings = db_session.scalars(select(Finding)).all()
    assert all(not find_candidates(db_session, f.id) for f in findings)


def test_asset_identity_link_does_not_authorize_cross_asset_port_exception(db_session):
    from app.asset_identity import review_identity
    from app.auth import create_user, seed_roles
    seed_roles(db_session)
    reviewer = create_user(db_session, "mapping-reviewer", "Mapping Reviewer",
                           "reviewer@example.test", "synthetic-review-password-123", [],
                           superuser=True)
    def row(side):
        return dict(TRANSLATED[side], plugin_id=side, severity="High",
                    cvss_score=8.1, cvss_version="3.1", evidence="Fictional evidence")
    left, right = row("left"), row("right")
    right["asset"] = "different-address.example.test"
    import_findings(db_session, csv_payload([left]), "a.csv", "generic_csv")
    import_findings(db_session, csv_payload([right]), "b.csv", "nessus_csv")
    findings = db_session.scalars(select(Finding).order_by(Finding.id)).all()
    review_identity(db_session, findings[0].asset_id, findings[1].asset_id,
                    reviewer.id, "confirm", "Synthetic approved asset identity link.")
    assert all(not find_candidates(db_session, f.id) for f in findings)


def test_evaluation_cli_help():
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, "-m", "scripts.evaluate_identifier_validation", "--help"],
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert "--require-target" in result.stdout
    assert "90 percent" in " ".join(result.stdout.split())


@pytest.mark.parametrize("fixture,expected_exit", [(FIXTURE, 1), (ENRICHED, 0), (STRESS, 0)],
                         ids=["raw", "enriched", "stress"])
def test_evaluation_cli_reports_before_enforcing_target(fixture, expected_exit, tmp_path):
    import subprocess
    import sys

    output = tmp_path / "report.json"
    result = subprocess.run(
        [sys.executable, "-m", "scripts.evaluate_identifier_validation",
         "--fixture", str(fixture), "--output", str(output), "--require-target"],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == expected_exit, result.stderr
    report = json.loads(output.read_text())
    assert json.loads(result.stdout) == report
    assert report["aggregate"]["meets_90_percent_precision_and_recall"] == (expected_exit == 0)
    assert not report["hard_safety_violations"]
