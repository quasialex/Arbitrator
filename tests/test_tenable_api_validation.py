"""Tenable export contract tests using only simulated HTTP responses."""
import json
from datetime import datetime, timezone

import httpx
import pytest
from sqlalchemy import select, func

from app.connectors import (
    ConnectorError, build_tenable_filters, export_tenable_vulnerabilities,
    save_tenable_credentials,
)
from app.models import Finding, Observation
from app.services import import_findings
from test_v013_integrations import demo_account


def export(db_session, demo_account, handler, **kwargs):
    save_tenable_credentials(db_session, demo_account.id,
                             "fictional_access", "fictional_secret")
    with httpx.Client(base_url="https://cloud.tenable.com",
                      transport=httpx.MockTransport(handler)) as client:
        return export_tenable_vulnerabilities(db_session, demo_account.id,
                                             client=client, **kwargs)


def record(port, timestamp):
    return {
        "asset": {"ipv4": "192.0.2.10"},
        "plugin": {"id": 90001, "name": "Synthetic TLS check", "risk_factor": "High", "cvss3_base_score": 8.1},
        "port": {"port": port, "protocol": "TCP"},
        "last_found": timestamp,
        "output": f"Fictional evidence for port {port}",
    }


def test_combined_request_and_persistence(db_session, demo_account, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _: None)
    calls = []
    def handler(request):
        calls.append(request.url.path)
        if request.method == "POST":
            body = json.loads(request.content)
            filters = body["filters"]
            assert body["num_assets"] == 500
            assert filters["last_found"] == int(datetime(2026, 11, 1, tzinfo=timezone.utc).timestamp())
            assert "last_seen" not in filters
            assert filters["severity"] == ["info", "high"]
            assert filters["state"] == ["OPEN", "REOPENED"]
            assert filters["severity_modification_type"] == ["NONE", "RECASTED"]
            assert filters["plugin_id"] == [90001, 90002]
            assert filters["plugin_family"] == ["Web Servers"]
            assert filters["cidr_range"] == "192.0.2.0/24"
            assert filters["vpr_score"] == {"gte": 5.5}
            assert filters["tag.Environment"] == ["Production", "Staging"]
            assert filters["tag.Region"] == ["Europe"]
            return httpx.Response(200, json={"export_uuid": "synthetic-job"})
        if request.url.path.endswith("/status"):
            if calls.count(request.url.path) == 1:
                return httpx.Response(200, json={"status": "PROCESSING"})
            return httpx.Response(200, json={
                "status": "FINISHED", "chunks_available": [8, 2, 8], "total_chunks": 2
            })
        if request.url.path.endswith("/8"):
            return httpx.Response(200, json=[record(443, "2026-11-15T23:59:59Z")])
        assert request.url.path.endswith("/2")
        return httpx.Response(200, json=[
            record(8443, "2026-11-15T12:00:00Z"),
            record(9443, "2026-11-16T00:00:00Z"),
        ])

    raw = export(db_session, demo_account, handler,
                 severities=["informational", "high"], start_date="2026-11-01",
                 end_date="2026-11-15", plugin_ids="90001,90002,90001",
                 plugin_family="Web Servers", cidr_range="192.0.2.10/24",
                 vpr_min="5.5", tag_filters="Environment=Production|Staging\nRegion=Europe")
    assert len(json.loads(raw)) == 2
    assert calls[-2:] == ["/vulns/export/synthetic-job/chunks/8",
                          "/vulns/export/synthetic-job/chunks/2"]
    stats = import_findings(db_session, raw, "synthetic-api.json", "tenable_json")
    assert stats.findings_created == 2
    assert stats.observations_created == 2
    assert {f.location for f in db_session.scalars(select(Finding))} == {"443/tcp", "8443/tcp"}


@pytest.mark.parametrize("status,message", [
    ({"status": "CANCELLED"}, "did not complete"),
    ({"status": "ERROR"}, "did not complete"),
    ({"status": "FINISHED", "chunks_failed": [3]}, "failed/cancelled"),
    ({"status": "FINISHED", "chunks_available": [1], "total_chunks": 2}, "Incomplete"),
    ({"status": "FINISHED", "chunks_available": [True]}, "Invalid Tenable chunk ID"),
    ({"status": "FINISHED", "chunks_available": "1"}, "chunk list"),
    ([], "Unexpected Tenable export status"),
])
def test_failed_export_never_returns_partial_results(db_session, demo_account, status, message):
    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, json={"export_uuid": "synthetic-job"})
        assert request.url.path.endswith("/status")
        return httpx.Response(200, json=status)
    with pytest.raises(ConnectorError, match=message):
        export(db_session, demo_account, handler)
    assert db_session.scalar(select(func.count()).select_from(Observation)) == 0


@pytest.mark.parametrize("value", [None, "not-a-date"])
def test_end_date_cannot_be_verified(db_session, demo_account, value):
    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, json={"export_uuid": "synthetic-job"})
        if request.url.path.endswith("/status"):
            return httpx.Response(200, json={"status": "FINISHED", "chunks_available": [4]})
        return httpx.Response(200, json=[record(443, value)])
    with pytest.raises(ConnectorError, match="Cannot verify Tenable export end date"):
        export(db_session, demo_account, handler, start_date="2026-11-01", end_date="2026-11-15")


@pytest.mark.parametrize("code", [401, 403, 429, 503])
def test_http_failure_reports_status_without_secrets(db_session, demo_account, code):
    def handler(request):
        return httpx.Response(code, text="fictional_secret")
    with pytest.raises(ConnectorError, match=f"HTTP {code}") as error:
        export(db_session, demo_account, handler)
    assert "fictional_secret" not in str(error.value)


def test_polling_is_bounded(db_session, demo_account, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _: None)
    calls = []
    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, json={"export_uuid": "synthetic-job"})
        calls.append(request.url.path)
        return httpx.Response(200, json={"status": "PROCESSING"})
    with pytest.raises(ConnectorError, match="still running"):
        export(db_session, demo_account, handler)
    assert len(calls) == 10


def test_indexed_at_end_date_accepts_indexed_response_field(db_session, demo_account):
    def handler(request):
        if request.method == "POST":
            assert "indexed_at" in json.loads(request.content)["filters"]
            return httpx.Response(200, json={"export_uuid": "synthetic-job"})
        if request.url.path.endswith("/status"):
            return httpx.Response(200, json={"status": "FINISHED", "chunks_available": [2]})
        row = record(443, "2026-11-15T00:00:00Z")
        row["indexed"] = int(datetime(2026, 11, 15, tzinfo=timezone.utc).timestamp())
        return httpx.Response(200, json=[row])
    raw = export(db_session, demo_account, handler, time_field="indexed_at",
                 start_date="2026-11-01", end_date="2026-11-15")
    assert len(json.loads(raw)) == 1


def test_first_found_filter():
    filters, (field, _) = build_tenable_filters(time_field="first_found")
    assert field == "first_found"
    assert "first_found" in filters
