import json

import pytest
from sqlalchemy import select

from app.importers import ImportValidationError, finding_fingerprint, parse_source
from app.models import Finding
from app.services import import_findings


def nuclei_record(scan_type, matched_at, port):
    return {
        "template-id": "test-service",
        "type": scan_type,
        "host": "web.example.test",
        "matched-at": matched_at,
        "port": port,
        "info": {
            "name": "Synthetic service finding",
            "severity": "info",
        },
    }


def parse_record(record):
    return parse_source(json.dumps(record).encode(), "nuclei_jsonl")[0]


@pytest.mark.parametrize(
    "scan_type,matched_at,port,location",
    [
        ("http", "https://web.example.test/login", "443", "443/tcp | /login"),
        ("ssl", "web.example.test:443", "443", "443/tcp"),
        ("javascript", "web.example.test:22", "22", "22"),
    ],
)
def test_service_location(scan_type, matched_at, port, location):
    row = parse_record(nuclei_record(scan_type, matched_at, port))
    assert row.asset == "web.example.test"
    assert row.port == port
    assert row.location == location
    assert row.severity == "Informational"


def test_different_ports_have_different_fingerprints():
    first = parse_record(nuclei_record("ssl", "web.example.test:443", "443"))
    second = parse_record(nuclei_record("ssl", "web.example.test:8443", "8443"))
    assert finding_fingerprint("nuclei_jsonl", first) != finding_fingerprint(
        "nuclei_jsonl", second
    )


def test_implicit_and_explicit_https_port():
    first = nuclei_record("http", "https://web.example.test/login", "443")
    second = nuclei_record("http", "https://web.example.test:443/login", "443")
    first.pop("port")
    assert finding_fingerprint("nuclei_jsonl", parse_record(first)) == (
        finding_fingerprint("nuclei_jsonl", parse_record(second))
    )


@pytest.mark.parametrize("port", ["0", "65536", "invalid"])
def test_invalid_port(port):
    with pytest.raises(ImportValidationError, match="Nuclei line 1"):
        parse_record(nuclei_record("ssl", "web.example.test:443", port))


def test_conflicting_ports():
    with pytest.raises(ImportValidationError, match="Conflicting service ports"):
        parse_record(nuclei_record("ssl", "web.example.test:443", "8443"))


def test_ipv6_target():
    record = nuclei_record("ssl", "[2001:db8::1]:443", 443)
    record["host"] = "2001:0db8::1"
    row = parse_record(record)
    assert row.asset == "2001:db8::1"
    assert row.location == "443/tcp"


def test_distinct_service_findings_persist(db_session):
    records = [
        nuclei_record("ssl", "web.example.test:443", "443"),
        nuclei_record("ssl", "web.example.test:8443", "8443"),
    ]
    data = "\n".join(json.dumps(record) for record in records).encode()
    stats = import_findings(db_session, data, "synthetic.jsonl", "nuclei_jsonl")
    assert stats.findings_created == 2
    assert stats.observations_created == 2
    assert {f.location for f in db_session.scalars(select(Finding))} == {
        "443/tcp", "8443/tcp"
    }
    assert import_findings(
        db_session, data, "synthetic.jsonl", "nuclei_jsonl"
    ).previously_imported


def test_http_path_and_query():
    row = parse_record(nuclei_record(
        "http", "https://web.example.test:8443/login?test=1", 8443
    ))
    assert row.location == "8443/tcp | /login?test=1"


def test_mismatched_host():
    with pytest.raises(ImportValidationError, match="hostname differs"):
        parse_record(nuclei_record("ssl", "other.example.test:443", "443"))


def test_missing_port_on_non_http_record():
    record = nuclei_record("dns", "web.example.test", "")
    row = parse_record(record)
    assert row.asset == "web.example.test"
    assert row.location == ""
