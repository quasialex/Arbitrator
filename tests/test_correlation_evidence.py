"""Structured source evidence improves advisory correlation without changing identity."""
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from app.correlation import find_candidates
from app.correlation_context import latest_contexts, normalize_context
from app.models import Finding, ObservationSourceMetadata
from app.services import import_findings
from scripts.evaluate_correlation_challenge import evaluate

FIXTURE = Path(__file__).resolve().parents[1] / "sample_data/correlation_evidence_challenge.json"
HEADER = b"CVSS Score,CVSS Version,asset,title,severity,plugin_id,cve,port,protocol,path,component_instance,affected_object,weakness_id,correlation_scope\n"
REFERENCE = b"8.1,3.1,app.example.test,First access flaw,High,a,,443,tcp,/record,app-01,GET record:id,CWE-639,endpoint\n"
PEER = b"8.1,3.1,app.example.test,Second access flaw,High,b,,443,tcp,/record,app-01,GET record:id,CWE-639,endpoint\n"


@pytest.mark.parametrize("assisted,without_context,expected", [
    (False, True, {"tp": 5, "fp": 2, "fn": 5, "tn": 216}),
    (True, True, {"tp": 6, "fp": 2, "fn": 4, "tn": 216}),
    (False, False, {"tp": 8, "fp": 1, "fn": 2, "tn": 217}),
    (True, False, {"tp": 9, "fp": 1, "fn": 1, "tn": 217}),
])
def test_evidence_challenge_ablation(assisted, without_context, expected):
    report = evaluate(FIXTURE, confirm_aliases=assisted, without_context=without_context)
    assert report["records"] == 31
    assert report["labeled_pairs"] == 228
    assert report["positive_pairs"] == 10
    assert report["all_candidates"]["confusion"] == expected
    assert ["g06", "n11"] in report["false_negatives"]
    if not without_context:
        assert report["false_positives"] == [["g11", "n18"]]


def test_context_is_preserved_and_never_changes_finding_identity(db_session):
    import_findings(db_session, HEADER + REFERENCE, "a.csv", "generic_csv")
    import_findings(db_session, HEADER + PEER, "b.csv", "nessus_csv")
    findings = {f.vulnerability.source: f for f in db_session.scalars(select(Finding))}
    a, b = findings["generic_csv"], findings["nessus_csv"]
    fingerprint = a.fingerprint
    assert latest_contexts(db_session, [a.id])[a.id]["weakness_id"] == "CWE-639"
    metadata = db_session.get(ObservationSourceMetadata, a.observations[0].id)
    assert json.loads(metadata.source_data)["correlation_context"]["component_instance"] == "app-01"
    [candidate] = find_candidates(db_session, a.id)
    assert (candidate.finding.id, candidate.confidence) == (b.id, "Review")
    assert "Matching explicit component" in candidate.reason
    [reverse] = find_candidates(db_session, b.id)
    assert reverse.finding.id == a.id
    # A later ordinary import must not inherit stale enrichment.
    plain = b"CVSS Score,CVSS Version,asset,title,severity,plugin_id,cve,port,protocol,path\n8.1,3.1,app.example.test,First access flaw,High,a,,443,tcp,/record\n"
    import_findings(db_session, plain, "a-retest.csv", "generic_csv")
    assert latest_contexts(db_session, [a.id]) == {}
    assert find_candidates(db_session, a.id) == []
    assert db_session.get(Finding, a.id).fingerprint == fingerprint


def test_conflicting_context_in_one_batch_is_not_silently_deduplicated(db_session):
    conflict = REFERENCE.replace(b"GET record:id", b"POST record:id")
    stats = import_findings(db_session, HEADER + REFERENCE + conflict, "conflict.csv", "generic_csv")
    assert stats.findings_created == 1
    assert stats.observations_created == 2
    [finding] = db_session.scalars(select(Finding)).all()
    assert latest_contexts(db_session, [finding.id]) == {}
    import_findings(db_session, HEADER + PEER, "b.csv", "nessus_csv")
    assert find_candidates(db_session, finding.id) == []


@pytest.mark.parametrize("raw,expected", [
    ({"weakness_id": "cwe-89", "correlation_scope": " COMPONENT ", "component_instance": "App-A"},
     {"weakness_id": "CWE-89", "correlation_scope": "component", "component_instance": "App-A"}),
    ({"weakness_id": "CWE-0", "correlation_scope": "global", "affected_object": "bad\nvalue"}, {}),
    ({"component_instance": "x" * 161, "weakness_id": 89}, {}),
    (["not", "a", "mapping"], {}),
])
def test_context_normalization_is_bounded_and_explicit(raw, expected):
    assert normalize_context(raw) == expected
