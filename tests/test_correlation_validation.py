"""Correlation candidates must not contradict explicit service or CVE context."""
import pytest

from app.correlation import find_candidates
from app.models import Asset, Finding, Vulnerability
from scripts.benchmark_correlation import evaluate


@pytest.mark.parametrize("left,right,left_cve,right_cve,expected", [
    ("443/tcp", "443/tcp", "CVE-2026-12345", "CVE-2026-12345", "High"),
    ("443/tcp", "8443/tcp", "CVE-2026-12345", "CVE-2026-12345", None),
    ("443/tcp", "443/udp", "CVE-2026-12345", "CVE-2026-12345", None),
    ("443/tcp | /admin", "443/tcp | /login", "CVE-2026-12345", "CVE-2026-12345", None),
    ("443/tcp | /admin", "443/tcp | /admin", "CVE-2026-12345", "CVE-2026-12345", "High"),
    ("443/tcp", "443/tcp | /admin", "CVE-2026-12345", "CVE-2026-12345", "Review"),
    ("443/tcp", "", "CVE-2026-12345", "CVE-2026-12345", "Review"),
    ("443", "443", "CVE-2026-12345", "CVE-2026-12345", "Review"),
    ("443", "8443/tcp", "CVE-2026-12345", "CVE-2026-12345", None),
    ("/admin", "/login", "CVE-2026-12345", "CVE-2026-12345", None),
    ("443/tcp", "443/tcp", "CVE-2026-12345", "CVE-2026-67890", None),
    ("443/tcp", "443/tcp", "", "", "Review"),
    ("443/tcp", "443/tcp", "CVE-2026-12345", "", "Review"),
    ("443/tcp", "8443/tcp", "", "", None),
    ("443/tcp", "443", "", "", "Review"),
    ("443/tcp | /admin", "/admin", "", "", "Review"),
    ("443", "tcp", "", "", None),
    ("443/tcp", "443/tcp", "CVE-2026-12345, CVE-2026-67890", "CVE-2026-12345", "Review"),
    ("443/tcp", "443/tcp", "CVE-2026-12345, CVE-2026-67890", "CVE-2026-12345, CVE-2026-67890", "Review"),
])
def test_service_and_cve_constraints(db_session, left, right, left_cve, right_cve, expected):
    asset = Asset(identity_key="web.example.test", display_name="Example")
    db_session.add(asset)
    db_session.flush()
    findings = []
    for i, (source, location, cve) in enumerate([
        ("nessus_csv", left, left_cve), ("nuclei_jsonl", right, right_cve)
    ]):
        vuln = Vulnerability(source=source, external_key=str(i),
                             title="Synthetic service security issue", cve=cve)
        db_session.add(vuln)
        db_session.flush()
        finding = Finding(asset_id=asset.id, vulnerability_id=vuln.id,
                          fingerprint=str(i + 1) * 64, severity="High", location=location)
        db_session.add(finding)
        findings.append(finding)
    db_session.commit()
    for reference, peer in (findings, findings[::-1]):
        candidates = find_candidates(db_session, reference.id)
        assert [(candidate.finding.id, candidate.confidence) for candidate in candidates] == (
            [(peer.id, expected)] if expected else []
        )


@pytest.mark.parametrize("confirmed,expected", [
    (False, {"tp": 35, "fp": 0, "fn": 5, "tn": 10}),
    (True, {"tp": 40, "fp": 0, "fn": 0, "tn": 10}),
])
def test_benchmark_separates_assisted_identity_from_unresolved_aliases(confirmed, expected):
    report = evaluate(100, confirm_aliases=confirmed)
    assert report["confusion"] == expected
    assert report["precision"] == 1.0
    assert report["recall"] == (1.0 if confirmed else 0.875)
