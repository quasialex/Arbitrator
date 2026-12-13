"""Identifier-aware correlation and topology boundary acceptance checks."""
import json

import pytest
from sqlalchemy import select

from app.correlation import find_candidates
from app.models import Asset, Finding, Observation
from app.services import create_assessment, import_findings
from scripts.evaluate_identifier_validation import FIXTURE, csv_payload, evaluate, evaluate_pair

CASES = json.loads(FIXTURE.read_text())["cases"]


@pytest.mark.parametrize("case", [c for c in CASES if c["hard_safety"]], ids=lambda c: c["id"])
def test_explicit_instance_contradictions_are_excluded(case):
    result = evaluate_pair(case)
    assert not result["candidate"]
    assert result["distinct_findings_preserved"]


@pytest.mark.parametrize("case", [c for c in CASES if c["id"] in
                                  {"CVE-01", "CVE-05", "NONE-01", "NONE-05", "MIX-01", "MIX-03", "MIX-06"}],
                         ids=lambda c: c["id"])
def test_supported_matching_evidence_yields_reviewable_candidate(case):
    result = evaluate_pair(case)
    assert result["candidate"]
    assert result["confidence"] in {"High", "Review"}
    if result["group"] != "both_cve":
        assert result["confidence"] == "Review"
    assert result["distinct_findings_preserved"]


def test_evaluation_reports_all_labels_and_does_not_hide_errors():
    result = evaluate()
    assert result["aggregate"]["comparisons"] == len(CASES)
    assert set(result["groups"]) == {"both_cve", "neither_cve", "mixed_cve"}
    assert sum(g["comparisons"] for g in result["groups"].values()) == len(CASES)
    assert sum(result["aggregate"]["confusion"].values()) == len(CASES)
    assert not result["hard_safety_violations"]
    assert all(r["distinct_findings_preserved"] for r in result["cases"])
    for row in result["cases"]:
        group = result["groups"][row["group"]]
        if row["candidate"] and not row["expected_same_instance"]:
            assert row["id"] in group["false_positives"]
        elif not row["candidate"] and row["expected_same_instance"]:
            assert row["id"] in group["false_negatives"]


def test_vip_and_backend_pool_preserve_five_affected_endpoints(db_session):
    # External topology: VIP:443 forwards to four distinct backends:8443.
    # This is NOT a set of asset aliases. The same CVE identifies the
    # vulnerability type but cannot establish endpoint equivalence.
    row = dict(CASES[0]["left"], plugin_id="shared-plugin", severity="High",
               cvss_score=8.1, cvss_version="3.1", evidence="Fictional affected version")
    assets = ["vip.example.test"] + [f"backend-{i}.example.test" for i in range(1, 5)]
    rows = [dict(row, asset=asset, port="443" if i == 0 else "8443")
            for i, asset in enumerate(assets)]
    first = create_assessment(db_session, "Synthetic pool", "Baseline")
    stats = import_findings(db_session, csv_payload(rows), "pool.csv", "generic_csv", first.id)
    assert (stats.assets_created, stats.findings_created, stats.observations_created) == (5, 5, 5)
    findings = db_session.scalars(select(Finding)).all()
    assert len({f.vulnerability.cve for f in findings}) == 1
    assert len({f.asset_id for f in findings}) == 5
    assert len({f.fingerprint for f in findings}) == 5
    assert len({f.vulnerability_id for f in findings}) == 1
    assert {f.location for f in findings} == {"443/tcp | /records", "8443/tcp | /records"}
    # A second scanner on the VIP provides one candidate, not four inferred aliases.
    followup = create_assessment(db_session, "Synthetic pool", "Retest")
    peer = dict(rows[0], plugin_id="scanner-two")
    import_findings(db_session, csv_payload([peer]), "vip.csv", "nessus_csv", followup.id)
    vip = next(f for f in findings if f.asset.identity_key == assets[0])
    candidates = find_candidates(db_session, vip.id)
    assert len(candidates) == 1
    assert candidates[0].finding.asset_id == vip.asset_id
    assert all(not find_candidates(db_session, f.id) for f in findings if f.id != vip.id)
    # Re-observation within the original source preserves fingerprints and history.
    again = import_findings(db_session, csv_payload(rows), "pool-retest.csv", "generic_csv", followup.id)
    assert again.reobserved == 5 and again.findings_created == 0
    duplicate = import_findings(db_session, csv_payload(rows), "pool-retest.csv", "generic_csv", followup.id)
    assert duplicate.previously_imported
    assert len(db_session.scalars(select(Asset)).all()) == 5
    assert len(db_session.scalars(select(Finding)).all()) == 6
    assert len(db_session.scalars(select(Observation)).all()) == 11
    assert all(len(f.observations) == 2 for f in findings)
