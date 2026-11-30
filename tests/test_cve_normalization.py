"""Synthetic CVE normalization and correlation regression tests."""
import csv
import io
import json

import pytest
from sqlalchemy import select

from app.correlation import find_candidates
from app.importers import normalize_cves, parse_source
from app.models import Finding
from app.services import import_findings


CVES = [f"CVE-2026-{12000 + i}" for i in range(8)]
RAW = CVES + [CVES[0].lower(), "not a CVE", "CVE-2026-123"]


def csv_data(cves, plugin="90001", name="Synthetic scanner finding"):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["Host", "Name", "Risk", "Plugin ID", "CVE", "Port", "Protocol", "CVSS Score", "CVSS Version"])
    writer.writerow(["192.0.2.10", name, "High", plugin, "; ".join(cves), "443", "tcp", "8.1", "3.1"])
    return buffer.getvalue().encode()


def nuclei_data(cves):
    return json.dumps({
        "template-id": "synthetic-check", "type": "http",
        "host": "192.0.2.10",
        "matched-at": "https://192.0.2.10/",
        "info": {"name": "Synthetic template", "severity": "high",
                 "classification": {"cve-id": cves}},
    }).encode()


def plextrac_data(cves):
    return json.dumps({"flaws_array": [{
        "title": "Synthetic report finding", "severity": "High", "cvss_score": 8.1, "cvss_version": "3.1",
        "affected_assets": [["asset-1", {"asset": "192.0.2.10"}]],
        "common_identifiers": {"CVE": [{"name": cve} for cve in cves]},
    }]}).encode()


def tenable_data(cves):
    return json.dumps([{
        "plugin": {"id": 10001, "name": "Synthetic API finding",
                   "risk_factor": "High", "cvss3_base_score": 8.1, "cve": cves},
        "asset": {"ipv4": "192.0.2.10"},
        "port": {"port": 443, "protocol": "tcp"},
    }]).encode()


@pytest.mark.parametrize("source,make_data", [
    ("generic_csv", csv_data),
    ("nessus_csv", csv_data),
    ("nuclei_jsonl", nuclei_data),
    ("plextrac_json", plextrac_data),
    ("tenable_json", tenable_data),
])
def test_complete_cves_across_importers(source, make_data):
    [row] = parse_source(make_data(RAW), source)
    assert row.cve.split(", ") == CVES
    assert len(row.cve) > 64
    assert row.source_metadata


@pytest.mark.parametrize("raw,expected", [
    (None, ""),
    ("N/A", ""),
    ("cve-2026-12345; CVE-2026-12345", "CVE-2026-12345"),
    ("CVE-2026-123 CVE-2026-12345suffix", ""),
    ("CVE-2026-123456789", "CVE-2026-123456789"),
])
def test_cve_extraction(raw, expected):
    assert normalize_cves(raw) == expected


def test_correlation_uses_cve_after_old_limit(db_session):
    import_findings(db_session, tenable_data(CVES), "synthetic.json", "tenable_json")
    import_findings(db_session, csv_data([CVES[-1]]), "synthetic.csv", "nessus_csv")
    findings = {f.vulnerability.source: f for f in db_session.scalars(select(Finding))}
    assert findings["tenable_json"].vulnerability.cve.split(", ") == CVES
    matches = find_candidates(db_session, findings["tenable_json"].id)
    assert [(m.finding.id, m.confidence) for m in matches] == [
        (findings["nessus_csv"].id, "Review")
    ]
    assert CVES[-1] in matches[0].reason
    assert "grouped CVE evidence" in matches[0].reason
    assert len(findings) == 2
