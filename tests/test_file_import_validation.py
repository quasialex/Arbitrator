"""Reference-informed synthetic file fixtures; no original customer exports."""
from pathlib import Path
from datetime import datetime
import json

import pytest
from sqlalchemy import select, func

from app.correlation import find_candidates
from app.importers import parse_source, ImportValidationError
from app.models import Asset, Finding, Observation, ObservationSourceMetadata
from app.services import create_assessment, import_findings

ROOT = Path(__file__).resolve().parents[1] / "sample_data" / "import_validation"
FORMATS = [
    ("plextrac_validation.ptrac", "plextrac_json", 10, 5),
    ("nessus_validation.csv", "nessus_csv", 7, 5),
    ("pentest_validation.csv", "generic_csv", 5, 3),
]


@pytest.mark.parametrize("filename,source,count,assets", FORMATS)
def test_validation_fixture(filename, source, count, assets):
    rows = parse_source((ROOT / filename).read_bytes(), source)
    assert len(rows) == count
    assert len({row.asset for row in rows}) == assets
    assert {"Low", "Informational"} <= {row.severity for row in rows}
    assert all(row.evidence for row in rows)


def test_plextrac_service_locations_and_context():
    rows = parse_source((ROOT / FORMATS[0][0]).read_bytes(), "plextrac_json")
    assert {(row.asset, row.location) for row in rows[:4]} == {
        ("192.0.2.10", "443/tcp"), ("192.0.2.10", "8443/tcp"),
        ("192.0.2.11", "443/tcp"), ("192.0.2.11", "8443/tcp"),
    }
    assert {row.location for row in rows[4:6]} == {
        "443/tcp | /v1/records", "443/tcp | /v1/orders"
    }
    assert {row.location for row in rows[6:8]} == {"22/tcp", "80/tcp"}
    assert rows[0].detected_at == datetime(2026, 11, 1, 8)
    assert rows[4].detected_at == datetime(2026, 11, 1, 9, 30)
    assert "<p>" not in rows[0].description
    assert "retest each service" in rows[0].remediation
    assert rows[0].source_metadata["exhibits"][0]["exhibitID"] == "synthetic-proof.txt"


def test_nessus_and_pentest_multiline_fields():
    nessus = parse_source((ROOT / FORMATS[1][0]).read_bytes(), "nessus_csv")
    manual = parse_source((ROOT / FORMATS[2][0]).read_bytes(), "generic_csv")
    assert "\n" in nessus[0].evidence
    assert nessus[0].source_metadata["csv_columns"]["CVSS"] == "7.5"
    assert nessus[3].severity == "Informational"
    assert "\n" in manual[0].remediation
    assert manual[0].evidence == "Fictional request A, response B"
    assert manual[0].owner == "API Team"


@pytest.mark.parametrize("ports", [
    [{"number": 65536, "protocol": "tcp"}],
    [{"number": "bad", "protocol": "tcp"}],
    [{"number": 443, "protocol": "unknown"}],
])
def test_plextrac_invalid_service(ports):
    raw = {"flaws_array": [{"title": "Synthetic check", "severity": "Low", "cvss_score": 3.1,
           "affected_assets": [[1, {"asset": "192.0.2.10", "ports": ports}]]}]}
    with pytest.raises(ImportValidationError):
        parse_source(json.dumps(raw).encode(), "plextrac_json")


def test_plextrac_duplicate_services_and_explicit_endpoint():
    raw = {"flaws_array": [{"title": "Synthetic check", "severity": "Low", "cvss_score": 3.1,
           "affected_assets": [
               [1, {"asset": "192.0.2.10 (tcp 443; 443)",
                    "ports": [[1, {"number": 443, "protocol": "TCP"}]]}],
               [2, {"asset": "https://api.example.test:8443/test",
                    "ports": [[1, {"number": 443, "protocol": "tcp"}]]}],
           ]}]}
    rows = parse_source(json.dumps(raw).encode(), "plextrac_json")
    assert [row.location for row in rows] == ["443/tcp", "8443/tcp | /test"]


def test_persist_all_three_formats_and_reject_duplicate_uploads(db_session):
    for filename, source, count, _ in FORMATS:
        assessment = create_assessment(db_session, "Synthetic validation", source)
        raw = (ROOT / filename).read_bytes()
        stats = import_findings(db_session, raw, filename, source, assessment.id)
        assert stats.findings_created == count
        assert stats.observations_created == count
        assert import_findings(db_session, raw, filename, source, assessment.id).previously_imported

    assert db_session.scalar(select(func.count()).select_from(Asset)) == 7
    assert db_session.scalar(select(func.count()).select_from(Finding)) == 22
    assert db_session.scalar(select(func.count()).select_from(Observation)) == 22
    findings = db_session.scalars(select(Finding)).all()
    assert all(f.assigned_owner_id is None for f in findings)
    reference = next(f for f in findings if f.vulnerability.source == "plextrac_json"
                     and f.asset.identity_key == "192.0.2.10" and f.location == "443/tcp")
    matches = find_candidates(db_session, reference.id)
    expected_sources = {"nessus_csv", "generic_csv"}
    relevant = [m for m in matches if m.finding.vulnerability.source in expected_sources
                and m.finding.location == reference.location]
    assert {m.finding.vulnerability.source for m in relevant} == expected_sources
    assert all(m.confidence == "Review" for m in relevant)
    assert all("grouped CVE evidence" in m.reason for m in relevant)
    assert not any(m.confidence == "High" for m in matches)
    metadata = db_session.get(ObservationSourceMetadata, reference.observations[0].id)
    assert json.loads(metadata.source_data)["exhibits"]
