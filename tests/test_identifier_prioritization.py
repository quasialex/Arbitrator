"""Controlled CVE/no-CVE comparison through actual persisted and HTTP workflows."""
import json
from datetime import date, timedelta

import pytest
from bs4 import BeautifulSoup
from sqlalchemy import select

from app.models import Finding, GovernanceDecision, UserAccount, Vulnerability
from app.routing import create_routing_rule
from app.services import import_findings
from app.workflows import create_team, edit_asset
from scripts.evaluate_identifier_validation import csv_payload
from test_v06_auth import web, login_as


@pytest.mark.parametrize("reverse", [False, True])
def test_cve_availability_does_not_change_severity_rank_routing_or_governance(web, reverse):
    client, factory = web
    base = dict(asset="portal.example.test", title="Synthetic authorization defect",
                port="443", protocol="tcp", path="/record", component_instance="app",
                affected_object="GET record:id", weakness_id="CWE-639", correlation_scope="endpoint",
                evidence="Identical fictional exploitability evidence", cvss_version="3.1")
    rows = [
        dict(base, plugin_id="pair-cve", cve="CVE-2026-91001", severity="High", cvss_score=8.1),
        dict(base, plugin_id="pair-none", cve="", severity="High", cvss_score=8.1),
        dict(base, title="Higher control", plugin_id="high", cve="", severity="Critical", cvss_score=9.8),
        dict(base, title="Lower control", plugin_id="low", cve="", severity="Low", cvss_score=3.1),
    ]
    if reverse:
        rows.reverse()
    with factory() as db:
        team = create_team(db, "Application Security")
        create_routing_rule(db, team.id, "hostname_suffix", "example.test", "none", "")
        result = import_findings(db, csv_payload(rows), "controlled.csv", "generic_csv")
        assert result.findings_created == result.observations_created == 4
        by_key = {f.vulnerability.external_key: f for f in db.scalars(select(Finding))}
        pair = [by_key["plugin:pair-cve"], by_key["plugin:pair-none"]]
        edit_asset(db, pair[0].asset_id, "Portal", "External", [], service_code="PORTAL")
        assert pair[0].vulnerability.cve == "CVE-2026-91001"
        assert not pair[1].vulnerability.cve
        assert {(f.severity, f.cvss_score, f.cvss_version, f.assigned_owner_id, f.assignment_source)
                for f in pair} == {("High", 8.1, "3.1", team.id, "rule")}
        assert pair[0].asset_id == pair[1].asset_id
        assert {f.asset.exposure for f in pair} == {"External"}
        assert all(f.observations[0].evidence == base["evidence"] for f in pair)
        ids = [f.id for f in pair]
        high, low = by_key["plugin:high"].id, by_key["plugin:low"].id
        approver = db.scalar(select(UserAccount).where(UserAccount.username == "approver")).id
    login_as(client, "admin")
    for sort in ("severity", "cvss"):
        for direction in ("asc", "desc"):
            response = client.get(f"/findings?sort={sort}&direction={direction}")
            assert response.status_code == 200
            links = BeautifulSoup(response.text, "html.parser").select("tbody a.table-primary")
            order = [int(a["href"].rstrip("/").rsplit("/", 1)[-1]) for a in links]
            assert len(order) == 4
            assert set(order[1:3]) == set(ids)
            assert (order[0], order[-1]) == ((high, low) if direction == "desc" else (low, high))
    data = {"action": "accept_risk", "rationale": "Equivalent synthetic risk decision.",
            "review_date": (date.today() + timedelta(days=7)).isoformat()}
    token = login_as(client, "analyst")
    for ident in ids:
        denied = client.post(f"/findings/{ident}/decisions", data=dict(data, csrf_token=token), follow_redirects=False)
        assert denied.status_code == 403
    with factory() as db:
        assert not db.scalars(select(GovernanceDecision)).all()
    token = login_as(client, "approver")
    for ident in ids:
        accepted = client.post(f"/findings/{ident}/decisions", data=dict(data, csrf_token=token), follow_redirects=False)
        assert accepted.status_code == 303
    with factory() as db:
        decisions = db.scalars(select(GovernanceDecision)).all()
        assert {d.finding_id for d in decisions} == set(ids)
        assert len(decisions) == 2
        assert all(d.actor_user_id == approver and d.rationale == data["rationale"] and
                   d.review_date == data["review_date"] and d.created_at is not None for d in decisions)
        assert all(db.get(Finding, ident).status == "open" and
                   db.get(Finding, ident).workflow_state == "risk_accepted" for ident in ids)


def test_missing_cvss_and_explicit_zero_remain_distinguishable(web):
    client, factory = web
    event = {"host": "https://portal.example.test", "type": "http"}
    records = [
        dict(event, **{"template-id": "unknown", "info": {"name": "Unscored issue"}}),
        dict(event, **{"template-id": "zero", "info": {"name": "Explicit zero issue", "severity": "info",
             "classification": {"cvss-score": 0.0, "cvss-metrics": "CVSS:3.1/AV:N"}}}),
    ]
    with factory() as db:
        import_findings(db, "\n".join(json.dumps(r) for r in records).encode(), "scores.jsonl", "nuclei_jsonl")
        by_title = {f.vulnerability.title: f for f in db.scalars(select(Finding))}
        assert by_title["Unscored issue"].cvss_score is None
        assert by_title["Unscored issue"].severity == "Unknown"
        assert by_title["Explicit zero issue"].cvss_score == 0.0
        assert by_title["Explicit zero issue"].severity == "Informational"
    login_as(client, "admin")
    for mode, expected, excluded in (("missing", "Unscored issue", "Explicit zero issue"),
                                      ("present", "Explicit zero issue", "Unscored issue")):
        result = client.get("/findings?cvss=" + mode)
        assert result.status_code == 200 and expected in result.text and excluded not in result.text
    for direction in ("asc", "desc"):
        response = client.get("/findings?sort=cvss&direction=" + direction)
        assert response.status_code == 200
        assert [a.get_text(strip=True) for a in BeautifulSoup(response.text, "html.parser").select("tbody a.table-primary")] == [
            "Explicit zero issue", "Unscored issue"]
