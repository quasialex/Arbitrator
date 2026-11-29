"""Mocked ServiceNow integration validation; no external instance required."""
import json

import httpx
import pytest
from sqlalchemy import select

from app.connectors import ConnectorError, save_servicenow_credentials, servicenow_request
from app.models import GovernanceDecision, ServiceNowGroupMapping, ServiceNowIncidentLink, ServiceNowSyncRecord
from app.servicenow import configure_group, create_incident, refresh_incident, select_group, sync_finding_notes
from test_v013_integrations import demo_account, demo_finding

INSTANCE = "https://demo.service-now.com"


@pytest.fixture
def configured(db_session, demo_account, demo_finding):
    finding, team = demo_finding
    save_servicenow_credentials(db_session, demo_account.id, INSTANCE, "robot", "fictional-password")
    configure_group(db_session, team.id, "a"*32, instance_url=INSTANCE)
    return finding, team


def mock(handler):
    return httpx.Client(base_url=INSTANCE, transport=httpx.MockTransport(handler))


def incident_response(request):
    return httpx.Response(201, json={"result": {"sys_id": "b"*32, "number": "INC00123", "state": "1"}})


@pytest.mark.parametrize("response", [
    {"result": {"sys_id": "invalid", "number": "INC00123"}},
    {"result": {"sys_id": "b"*32, "number": "invalid number!"}},
    {"result": []},
])
def test_malformed_incident_not_linked(db_session, demo_account, configured, response):
    finding, _ = configured
    with mock(lambda req: httpx.Response(201, json=response)) as client:
        with pytest.raises(ConnectorError):
            create_incident(db_session, finding.id, demo_account.id, client=client)
    assert db_session.get(ServiceNowIncidentLink, finding.id) is None


def test_malformed_json_is_connector_error(db_session, demo_account, configured):
    with mock(lambda req: httpx.Response(200, text="<html>fictional-password</html>")) as client:
        with pytest.raises(ConnectorError, match="malformed JSON") as error:
            servicenow_request(db_session, demo_account.id, "GET", "/api/now/table/incident/"+"b"*32, client=client)
    assert "fictional-password" not in str(error.value)


@pytest.mark.parametrize("code", [401, 403, 429, 503])
def test_http_failures_are_safe(db_session, demo_account, configured, code):
    finding, _ = configured
    with mock(lambda req: httpx.Response(code, text="fictional-password")) as client:
        with pytest.raises(ConnectorError, match=f"HTTP {code}") as error:
            create_incident(db_session, finding.id, demo_account.id, client=client)
    assert "fictional-password" not in str(error.value)
    assert db_session.get(ServiceNowIncidentLink, finding.id) is None


def test_timeout_does_not_claim_remote_write_failed(db_session, demo_account, configured):
    finding, _ = configured
    def timeout(req):
        raise httpx.ReadTimeout("fictional-password", request=req)
    with mock(timeout) as client:
        with pytest.raises(ConnectorError, match="outcome may be unknown"):
            create_incident(db_session, finding.id, demo_account.id, client=client)
    assert db_session.get(ServiceNowIncidentLink, finding.id) is None


@pytest.mark.parametrize("active", [False, "false", None])
def test_unverified_group_is_not_saved(db_session, demo_account, configured, active):
    _, team = configured
    with mock(lambda req: httpx.Response(200, json={"result": {
        "sys_id": "c"*32, "name": "Other group", "active": active
    }})) as client:
        with pytest.raises(ConnectorError, match="inactive or unverified"):
            select_group(db_session, demo_account.id, team.id, "c"*32, client=client)
    assert db_session.get(ServiceNowGroupMapping, team.id).group_sys_id == "a"*32


def test_mapping_must_belong_to_current_instance(db_session, demo_account, configured):
    finding, team = configured
    save_servicenow_credentials(db_session, demo_account.id, "https://other.service-now.com", "robot", "fictional-password")
    def unexpected(req):
        pytest.fail("Stale mapping must be blocked before network request")
    with mock(unexpected) as client:
        with pytest.raises(ConnectorError, match="Verify this remediation team"):
            create_incident(db_session, finding.id, demo_account.id, client=client)
    assert db_session.get(ServiceNowGroupMapping, team.id).instance_url == INSTANCE


def test_closed_incident_does_not_close_finding_and_wrong_id_rejected(db_session, demo_account, configured):
    finding, _ = configured
    with mock(incident_response) as client:
        link = create_incident(db_session, finding.id, demo_account.id, client=client)
    before = (finding.status, finding.workflow_state)
    with mock(lambda req: httpx.Response(200, json={"result": {"sys_id": "c"*32, "state": "7"}})) as client:
        with pytest.raises(ConnectorError, match="different incident"):
            refresh_incident(db_session, finding.id, demo_account.id, client=client)
    assert link.state == "New"
    with mock(lambda req: httpx.Response(200, json={"result": {"sys_id": "b"*32, "state": "7"}})) as client:
        assert refresh_incident(db_session, finding.id, demo_account.id, client=client).state == "Closed"
    assert (finding.status, finding.workflow_state) == before


def test_interrupted_notes_retry_only_unacknowledged_items(db_session, demo_account, configured):
    finding, _ = configured
    for i in range(2):
        db_session.add(GovernanceDecision(finding_id=finding.id, action="request_remediation",
            decided_by="Synthetic reviewer", rationale=f"Fictional rationale {i}", actor_user_id=demo_account.id))
    db_session.commit()
    def create(req):
        body = json.loads(req.content)
        assert "\nAsset:" in body["description"]
        assert "\\n" not in body["description"]
        return incident_response(req)
    with mock(create) as client:
        create_incident(db_session, finding.id, demo_account.id, client=client)
    sent = []
    def partial(req):
        note = json.loads(req.content)["work_notes"]
        assert "\nRationale:" in note
        sent.append(note)
        if len(sent) == 2:
            return httpx.Response(403)
        return httpx.Response(200, json={"result": {"sys_id": "b"*32}})
    with mock(partial) as client:
        with pytest.raises(ConnectorError, match="403"):
            sync_finding_notes(db_session, finding.id, demo_account.id, client=client)
    assert len(db_session.scalars(select(ServiceNowSyncRecord)).all()) == 1
    retried = []
    def retry(req):
        retried.append(json.loads(req.content)["work_notes"])
        return httpx.Response(200, json={"result": {"sys_id": "b"*32}})
    with mock(retry) as client:
        assert sync_finding_notes(db_session, finding.id, demo_account.id, client=client) == 1
        assert sync_finding_notes(db_session, finding.id, demo_account.id, client=client) == 0
    assert retried == [sent[1]]
    assert len(db_session.scalars(select(ServiceNowSyncRecord)).all()) == 2
