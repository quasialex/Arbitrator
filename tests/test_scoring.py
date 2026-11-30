"""Scoring policy, source mappings, history, migration and synthetic regression inputs."""
import json
from pathlib import Path

import pytest
from bs4 import BeautifulSoup
from sqlalchemy import create_engine, func, inspect, select
from sqlalchemy.orm import Session

from app.importers import ImportValidationError, parse_source
from app.models import Base, Finding, Observation, ObservationSourceMetadata, ImportBatch
from app.scoring import derived_severity, normalize_rating
from app.services import import_findings
from scripts.benchmark_correlation import generate_fixtures
from test_v06_auth import web, login_as

ROOT = Path(__file__).resolve().parents[1]
HEADER = b"Asset,Finding,Severity,Plugin ID,CVSS Score,CVSS Version,CWE\n"


def payload(source, *, severity="High", score=8.1):
    if source in {"generic_csv", "nessus_csv"}:
        return HEADER + f"app.example.test,Synthetic issue,{severity or ''},p01,{'' if score is None else score},3.1,CWE-89\n".encode()
    if source == "plextrac_json":
        row = {"title": "Synthetic issue", "affected_assets": [{"asset": "app.example.test"}]}
        if severity is not None:
            row["severity"] = severity
        if score is not None:
            row["fields"] = {"scores": {"cvss3": {"value": score, "calculation": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"}}}
        return json.dumps({"findings": [row]}).encode()
    if source == "tenable_json":
        plugin = {"id": 90001, "name": "Synthetic issue"}
        if severity is not None:
            plugin["risk_factor"] = severity
        if score is not None:
            plugin["cvss3_base_score"] = score
        return json.dumps([{"asset": {"ipv4": "192.0.2.10"}, "plugin": plugin}]).encode()
    raise AssertionError(source)


@pytest.mark.parametrize("source", ["generic_csv", "nessus_csv", "plextrac_json", "tenable_json"])
def test_required_severity_and_score(source):
    with pytest.raises(ImportValidationError, match="CVSS base score is required"):
        parse_source(payload(source, score=None), source)
    with pytest.raises(ImportValidationError, match="Severity is required"):
        parse_source(payload(source, severity=None), source)
    [record] = parse_source(payload(source, severity="Informational", score=0), source)
    assert record.scoring.score == 0.0
    assert record.reported_severity == "Informational"


@pytest.mark.parametrize("value", [-0.1, 10.1, 7.25, True, float("nan"), float("inf"), "not a score", "High"])
def test_invalid_scores_are_not_silently_coerced(value):
    with pytest.raises(ImportValidationError, match="CVSS base score"):
        normalize_rating(value, "3.1")


@pytest.mark.parametrize("score,category", [
    (0, "Informational"), (0.1, "Low"), (3.9, "Low"),
    (4.0, "Medium"), (6.9, "Medium"), (7.0, "High"),
    (8.9, "High"), (9.0, "Critical"), (10.0, "Critical"),
])
def test_first_severity_boundaries(score, category):
    assert derived_severity(score, "3.1") == category
    assert derived_severity(score, "4.0") == category
    assert derived_severity(score, "Unspecified") is None


def test_vector_version_conflict_and_unversioned_scores():
    with pytest.raises(ImportValidationError, match="version conflicts"):
        normalize_rating(8.1, "4.0", "CVSS:3.1/AV:N")
    assert normalize_rating(8.1, None, "3.1/AV:N")["version"] == "3.1"
    assert normalize_rating(8.1)["version"] == "Unspecified"


def test_nuclei_optional_fields_and_derived_severity():
    event = {"template-id": "fictional", "host": "https://app.example.test", "info": {"name": "Check"}}
    [record] = parse_source(json.dumps(event).encode(), "nuclei_jsonl")
    assert record.severity == "Unknown" and record.reported_severity is None
    assert record.scoring.score is None
    event["info"]["severity"] = "medium"
    [record] = parse_source(json.dumps(event).encode(), "nuclei_jsonl")
    assert record.severity == "Medium" and record.scoring.score is None
    del event["info"]["severity"]
    event["info"]["classification"] = {"cvss-score": 8.1, "cvss-metrics": "3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                                       "cwe-id": ["CWE-89", "cwe-89", 79]}
    [record] = parse_source(json.dumps(event).encode(), "nuclei_jsonl")
    assert record.scoring.score == 8.1 and record.scoring.version == "3.1"
    assert record.severity == "High" and record.reported_severity is None
    assert record.scoring.cwe == "CWE-89, CWE-79"


def test_tenable_multi_version_score_and_source_history(db_session):
    raw = (ROOT / "sample_data/import_validation/tenable_validation.json").read_bytes()
    records = parse_source(raw, "tenable_json")
    assert [(r.scoring.score, r.scoring.version) for r in records] == [(8.1, "3.1"), (6.9, "4.0"), (0.0, "3.1")]
    assert len(records[0].scoring.ratings) == len(records[1].scoring.ratings) == 2
    assert records[0].scoring.cwe == "CWE-326"
    import_findings(db_session, raw, "fixture.json", "tenable_json")
    findings = db_session.scalars(select(Finding).order_by(Finding.id)).all()
    assert findings[1].severity == "High" and findings[1].cvss_severity == "Medium"
    assert findings[1].scoring_discrepancy
    assert findings[2].cvss_score == 0.0
    metadata = db_session.get(ObservationSourceMetadata, findings[1].observations[0].id)
    assert len(json.loads(metadata.source_data)["cvss_base_ratings"]) == 2


def test_score_revision_preserves_observation_and_finding_identity(db_session):
    first = payload("generic_csv", score=8.1)
    second = payload("generic_csv", severity="Medium", score=5.3)
    one = import_findings(db_session, first, "first.csv", "generic_csv")
    finding = db_session.scalar(select(Finding))
    original = finding.fingerprint
    two = import_findings(db_session, second, "second.csv", "generic_csv")
    assert one.findings_created == 1 and two.reobserved == 1
    assert finding.fingerprint == original
    assert finding.cvss_score == 5.3 and finding.severity == "Medium"
    observations = db_session.scalars(select(Observation).order_by(Observation.id)).all()
    assert [(o.cvss_score, o.reported_severity) for o in observations] == [(8.1, "High"), (5.3, "Medium")]
    assert finding.status == "open" and finding.workflow_state == "pending_triage"


def test_missing_score_rejects_complete_batch_before_writes(db_session):
    raw = HEADER + b"app.example.test,Synthetic issue,High,p01,8.1,3.1,\nsecond.example.test,Missing score,Low,p02,,3.1,\n"
    with pytest.raises(ImportValidationError, match="Row 3: CVSS base score is required"):
        import_findings(db_session, raw, "invalid.csv", "generic_csv")
    for model in (Finding, Observation, ImportBatch):
        assert db_session.scalar(select(func.count()).select_from(model)) == 0


def test_existing_sqlite_migrates_without_fabricated_ratings(tmp_path, monkeypatch):
    from app import database
    engine = create_engine("sqlite:///" + str(tmp_path / "legacy.sqlite3"))
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        import_findings(db, payload("generic_csv"), "legacy.csv", "generic_csv")
        before = db.scalar(select(Finding)).fingerprint
    # Recreate the prior schema by removing only the newly added fields.
    with engine.begin() as conn:
        conn.exec_driver_sql("DROP INDEX ix_findings_cvss_score")
        for table in ("findings", "observations"):
            for column in ("cvss_score", "cvss_version", "cvss_vector", "cwe", "reported_severity"):
                conn.exec_driver_sql(f"ALTER TABLE {table} DROP COLUMN {column}")
    monkeypatch.setattr(database, "engine", engine)
    database.init_db()
    database.init_db()  # repeatable migration
    assert "ix_findings_cvss_score" in {i["name"] for i in inspect(engine).get_indexes("findings")}
    with Session(engine) as db:
        [finding] = db.scalars(select(Finding)).all()
        [observation] = db.scalars(select(Observation)).all()
        assert finding.fingerprint == before and finding.severity == "High"
        assert finding.cvss_score is None and observation.cvss_score is None
    engine.dispose()


def test_generated_ten_thousand_records_have_scores():
    first, second, truth = generate_fixtures(10_000)
    assert len(truth) == 5_000
    for data, source in ((first, "generic_csv"), (second, "nessus_csv")):
        records = parse_source(data, source)
        assert len(records) == 5_000
        assert all(r.scoring.score == 8.1 and r.scoring.version == "3.1" for r in records)


def test_scoring_ui_sort_filter_and_discrepancy(web):
    client, factory = web
    with factory() as db:
        import_findings(db, HEADER + b"app.example.test,High scored,High,p1,9.8,3.1,CWE-89\napp.example.test,Zero scored,Informational,p2,0,3.1,\n", "scored.csv", "generic_csv")
        import_findings(db, b'{"template-id":"no-score","host":"https://app.example.test","info":{"name":"Unscored example","severity":"info"}}', "nuclei.jsonl", "nuclei_jsonl")
        finding_id = db.scalar(select(Finding.id).where(Finding.cvss_score == 9.8))
    login_as(client, "admin")
    html = client.get("/findings?cvss=present&sort=cvss&direction=desc")
    assert html.status_code == 200
    rows = BeautifulSoup(html.text, "html.parser").select("tbody a.table-primary")
    assert [r.get_text(strip=True) for r in rows] == ["High scored", "Zero scored"]
    assert "0.0" in html.text
    missing = client.get("/findings?cvss=missing")
    assert "Unscored example" in missing.text and "High scored" not in missing.text
    cwe_result = client.get("/findings?q=CWE-89")
    assert "High scored" in cwe_result.text and "Zero scored" not in cwe_result.text
    detail = client.get(f"/findings/{finding_id}")
    assert detail.status_code == 200
    assert "CWE-89" in detail.text and "Severity discrepancy" in detail.text


def test_static_benchmark_matches_scored_generator_without_changing_labels():
    first, second, truth = generate_fixtures(1000)
    folder = ROOT / "sample_data/benchmark_1000"
    assert first == (folder / "baseline_generic.csv").read_bytes()
    assert second == (folder / "followup_nessus.csv").read_bytes()
    assert truth == json.loads((folder / "ground_truth.json").read_text())


def test_plextrac_explicit_versioned_risk_score_and_optional_cwe():
    event = {"findings": [{"title": "Synthetic finding", "severity": "High",
                           "affected_assets": [{"asset": "app.example.test"}],
                           "risk_score": {"cvss_v3_1": {"baseScore": 8.1, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"}},
                           "common_identifiers": {"CWE": [{"id": 639, "name": "CWE-639"}]}}]}
    [row] = parse_source(json.dumps(event).encode(), "plextrac_json")
    assert row.scoring.score == 8.1 and row.scoring.version == "3.1" and row.scoring.cwe == "CWE-639"
    event["findings"][0]["cvss_score"] = 7.5
    event["findings"][0]["cvss_version"] = "3.1"
    with pytest.raises(ImportValidationError, match="Conflicting CVSS"):
        parse_source(json.dumps(event).encode(), "plextrac_json")


def test_headerless_consultant_scoring_and_missing_score():
    raw = b"SQL injection,x,x,High,x,web01.example.test,desc,rec,verify,img,8.1,3.1\n"
    [record] = parse_source(raw, "generic_csv")
    assert record.asset == "web01.example.test"
    assert record.scoring.score == 8.1
    assert record.scoring.version == "3.1"
    with pytest.raises(ImportValidationError, match="CVSS base score is required"):
        parse_source(raw.replace(b",8.1,3.1", b""), "generic_csv")


def test_named_duplicate_header_cannot_fall_back_to_positional_parser():
    raw = (b"Asset,Title,Asset,High,Unused,example.test,Description,Recommendation,Verification,Evidence,CVSS Score,CVSS Version\n"
           b"SQL injection,x,x,High,x,web01.example.test,desc,rec,verify,img,8.1,3.1\n")
    with pytest.raises(ImportValidationError, match="ambiguous or duplicate column names"):
        parse_source(raw, "generic_csv")
