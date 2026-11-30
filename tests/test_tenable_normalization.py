"""Synthetic Tenable export regression cases; no external calls or production data."""
import json

from sqlalchemy import select

from app.correlation import find_candidates
from app.importers import parse_source
from app.models import Finding, Vulnerability
from app.services import import_findings


def test_tenable_numeric_zero_risk_factor_is_not_discarded():
    data = [{
        "plugin": {"id": 10001, "name": "Synthetic inventory check", "risk_factor": 0, "cvss3_base_score": 0.0},
        "asset": {"ipv4": "192.0.2.10"},
    }]
    [row] = parse_source(json.dumps(data).encode(), "tenable_json")
    assert row.severity == "Informational"


def test_tenable_cves_are_available_for_cross_source_review(db_session):
    data = [{
        "plugin": {
            "id": 10002,
            "name": "Synthetic TLS weakness",
            "risk_factor": "High", "cvss3_base_score": 8.1,
            "cve": ["CVE-2026-12345", "CVE-2026-12346"],
        },
        "asset": {"ipv4": "192.0.2.10"},
        "port": {"port": 443, "protocol": "TCP"},
        "output": "Fictional test evidence",
    }]
    raw = json.dumps(data).encode()
    [row] = parse_source(raw, "tenable_json")
    assert row.cve == "CVE-2026-12345, CVE-2026-12346"
    assert row.source_metadata["cve"] == data[0]["plugin"]["cve"]

    import_findings(db_session, raw, "synthetic-tenable.json", "tenable_json")
    import_findings(
        db_session,
        b"Host,Plugin ID,Name,Risk,CVE,Port,Protocol,CVSS Score\n"
        b"192.0.2.10,90001,Independent synthetic check,High,CVE-2026-12346,443,tcp,8.1\n",
        "synthetic-nessus.csv",
        "nessus_csv",
    )
    findings = {
        f.vulnerability.source: f
        for f in db_session.scalars(select(Finding)).all()
    }
    matches = find_candidates(db_session, findings["tenable_json"].id)
    assert [(m.finding.id, m.confidence) for m in matches] == [
        (findings["nessus_csv"].id, "Review")
    ]
    assert "CVE-2026-12346" in matches[0].reason
    assert "grouped CVE evidence" in matches[0].reason
    assert len(findings) == 2  # candidates never merge findings
    assert len(db_session.scalars(select(Vulnerability)).all()) == 2


def test_tenable_cves_preserved_beyond_old_summary_limit():
    cves = [f"CVE-2026-{12345+i}" for i in range(8)]
    data = [{
        "plugin": {"id": 10003, "name": "Synthetic check", "risk_factor": "Low", "cvss3_base_score": 3.1, "cve": cves},
        "asset": {"ipv4": "192.0.2.11"},
    }]
    [row] = parse_source(json.dumps(data).encode(), "tenable_json")
    assert row.source_metadata["cve"] == cves
    assert len(row.cve) > 64
    assert row.cve.split(", ") == cves
