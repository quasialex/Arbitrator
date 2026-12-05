"""End-to-end validation of human governance decisions and work items."""
from datetime import date, timedelta

import pytest
from sqlalchemy import select
from bs4 import BeautifulSoup

from app.models import Finding, GovernanceDecision, GovernanceWorkItem, GovernanceWorkEvent, UserAccount, AccessRole
from app.services import import_findings, create_assessment
from app.workflows import create_team, assign_finding
from test_v06_auth import web, login_as


@pytest.fixture
def scenario(web):
    client, factory = web
    with factory() as db:
        assessment = create_assessment(db, "Governance lab", "Synthetic baseline")
        import_findings(db, b"CVSS Score,CVSS Version,asset,title,severity\n8.1,3.1,web.example.test,Synthetic weak TLS,High\n",
                        "baseline.csv", "generic_csv", assessment.id)
        finding = db.scalar(select(Finding))
        team = create_team(db, "Platform Operations")
        assign_finding(db, finding.id, str(team.id))
        ids = {user.username: user.id for user in db.scalars(select(UserAccount))}
        ids["finding"] = finding.id
        ids["approval_role"] = db.scalar(select(AccessRole).where(AccessRole.name == "Governance Approver")).id
    return client, factory, ids


def future(days=7):
    return (date.today() + timedelta(days=days)).isoformat()


def create_task(client, token, ids, kind="risk_approval", assignee=None, due=None):
    response = client.post("/work-items/create", data={
        "csrf_token": token, "finding_id": ids["finding"], "kind": kind,
        "title": "Synthetic " + kind, "description": "Independent review requested.",
        "assignee": assignee or f"user:{ids['approver']}", "due_date": due or future(),
    }, follow_redirects=False)
    assert response.status_code == 303
    return response.headers["location"]


def transition(client, token, path, status, review="", rationale="Documented synthetic rationale."):
    return client.post(path + "/action", data={"csrf_token": token, "status": status,
        "rationale": rationale, "review_date": review}, follow_redirects=False)


def test_creator_tracks_request_but_cannot_approve(scenario):
    client, factory, ids = scenario
    token = login_as(client, "analyst")
    path = create_task(client, token, ids)
    assert path.startswith("/work-items/") and path.split("/")[-1].isdigit()
    page = client.get(path)
    assert page.status_code == 200
    assert "No status changes are available to you" in page.text
    assert path in client.get("/work-items?bucket=created").text
    assert transition(client, token, path, "approved", future()).status_code == 403
    with factory() as db:
        assert db.scalar(select(GovernanceWorkItem)).status == "pending"
        assert db.scalar(select(GovernanceDecision)) is None
    login_as(client, "viewer")
    assert client.get(path).status_code == 403


@pytest.mark.parametrize("role_assignment", [False, True])
def test_approval_creates_one_authenticated_decision_and_keeps_technical_status(scenario, role_assignment):
    client, factory, ids = scenario
    token = login_as(client, "analyst")
    path = create_task(client, token, ids)
    if role_assignment:
        # Simulate a persisted assignment from a pre-upgrade database.
        # The new creation endpoint itself never accepts role assignments.
        with factory() as db:
            item = db.get(GovernanceWorkItem, int(path.rsplit("/", 1)[-1]))
            item.assignee_user_id = None
            item.assignee_role_id = ids["approval_role"]
            db.commit()
    token = login_as(client, "approver")
    assert path in client.get("/work-items?bucket=mine").text
    page = BeautifulSoup(client.get(path).text, "html.parser")
    assert page.select_one('option[value="in_progress"]')
    assert transition(client, token, path, "in_progress").status_code == 303
    assert transition(client, token, path, "approved").status_code == 303
    with factory() as db:
        assert db.scalar(select(GovernanceWorkItem)).status == "in_progress"
        assert db.scalar(select(GovernanceDecision)) is None
    assert transition(client, token, path, "approved", future()).status_code == 303
    assert transition(client, token, path, "approved", future()).status_code == 303
    with factory() as db:
        item = db.scalar(select(GovernanceWorkItem))
        [decision] = db.scalars(select(GovernanceDecision)).all()
        finding = db.get(Finding, ids["finding"])
        assert item.status == "approved"
        assert decision.actor_user_id == ids["approver"]
        assert decision.decided_by == "Approver User"
        assert decision.review_date == future()
        assert finding.workflow_state == "risk_accepted"
        assert finding.status == "open"
        assert [e.to_status for e in item.events] == ["pending", "in_progress", "approved"]


def test_rejection_is_not_risk_acceptance(scenario):
    client, factory, ids = scenario
    path = create_task(client, login_as(client, "analyst"), ids)
    token = login_as(client, "approver")
    assert transition(client, token, path, "rejected").status_code == 303
    with factory() as db:
        assert db.scalar(select(GovernanceWorkItem)).status == "rejected"
        assert db.scalar(select(GovernanceDecision)) is None
        assert db.get(Finding, ids["finding"]).workflow_state == "pending_triage"


@pytest.mark.parametrize("kind", ["remediation_review", "escalation"])
def test_task_completion_is_not_technical_remediation(scenario, kind):
    client, factory, ids = scenario
    token = login_as(client, "admin")
    path = create_task(client, token, ids, kind=kind, assignee=f"user:{ids['analyst']}")
    token = login_as(client, "analyst")
    assert transition(client, token, path, "completed").status_code == 303
    with factory() as db:
        assert db.scalar(select(GovernanceWorkItem)).status == "completed"
        finding = db.get(Finding, ids["finding"])
        assert finding.status == "open"
        assert finding.workflow_state == "pending_triage"
        assert db.scalar(select(GovernanceDecision)) is None


def test_manager_reassignment_cancellation_and_audit(scenario):
    client, factory, ids = scenario
    token = login_as(client, "admin")
    path = create_task(client, token, ids)
    result = client.post(path + "/reassign", data={"csrf_token": token,
        "assignee": "queue", "due_date": future(14),
        "note": "Return to shared queue for coverage."}, follow_redirects=False)
    assert result.status_code == 303
    assert transition(client, token, path, "cancelled").status_code == 303
    with factory() as db:
        item = db.scalar(select(GovernanceWorkItem))
        assert item.status == "cancelled"
        assert item.assignee_user_id is None and item.assignee_role_id is None
        assert item.due_at.date().isoformat() == future(14)
        assert [event.event for event in item.events] == ["created", "reassigned", "status_changed"]
        assert all(event.actor_user_id == ids["admin"] for event in item.events)


def test_overdue_work_queue_excludes_terminal_items(scenario):
    client, factory, ids = scenario
    token = login_as(client, "admin")
    path = create_task(client, token, ids, due=future(-1))
    assert path in client.get("/work-items?bucket=overdue").text
    assert transition(client, token, path, "cancelled").status_code == 303
    assert path not in client.get("/work-items?bucket=overdue").text


@pytest.mark.parametrize("action", ["accept_risk", "defer"])
def test_direct_decision_requires_current_review_date(scenario, action):
    client, factory, ids = scenario
    token = login_as(client, "approver")
    path = f"/findings/{ids['finding']}/decisions"
    data = {"csrf_token": token, "action": action, "rationale": "Documented risk treatment rationale."}
    for review in ("", future(-1)):
        assert client.post(path, data={**data, "review_date": review}, follow_redirects=False).status_code == 303
    with factory() as db:
        assert db.scalar(select(GovernanceDecision)) is None
    assert client.post(path, data={**data, "review_date": date.today().isoformat()}, follow_redirects=False).status_code == 303
    with factory() as db:
        assert db.scalar(select(GovernanceDecision)).action == action
        assert db.get(Finding, ids["finding"]).status == "open"
    assert f'/findings/{ids["finding"]}' in client.get("/governance?bucket=review_due").text

def test_latest_decision_supersedes_review_deadline_without_erasing_history(scenario):
    client, factory, ids = scenario
    token = login_as(client, "approver")
    path = f"/findings/{ids['finding']}/decisions"
    for action, review in [("accept_risk", date.today().isoformat()), ("escalate", ""), ("request_remediation", "")]:
        response = client.post(path, data={"csrf_token": token, "action": action,
            "rationale": "Documented risk treatment decision.", "review_date": review},
            follow_redirects=False)
        assert response.status_code == 303
    with factory() as db:
        finding = db.get(Finding, ids["finding"])
        decisions = db.scalars(select(GovernanceDecision).order_by(GovernanceDecision.id)).all()
        assert [d.action for d in decisions] == ["accept_risk", "escalate", "request_remediation"]
        assert finding.workflow_state == "remediation_requested"
        assert finding.status == "open"
        assert all(d.actor_user_id == ids["approver"] for d in decisions)
        followup = create_assessment(db, "Governance lab", "Synthetic retest")
        result = import_findings(db, b"CVSS Score,CVSS Version,asset,title,severity\n8.1,3.1,web.example.test,Synthetic weak TLS,High\n",
                                 "retest.csv", "generic_csv", followup.id)
        assert result.reobserved == 1
        assert finding.workflow_state == "remediation_requested"
        assert finding.status == "open"
    assert f'/findings/{ids["finding"]}' not in client.get("/governance?bucket=review_due").text


def test_risk_approval_requires_remediation_owner(scenario):
    client, factory, ids = scenario
    with factory() as db:
        assign_finding(db, ids["finding"], "unassigned")
    path = create_task(client, login_as(client, "analyst"), ids)
    token = login_as(client, "approver")
    response = transition(client, token, path, "approved", future())
    assert response.status_code == 303
    with factory() as db:
        assert db.scalar(select(GovernanceWorkItem)).status == "pending"
        assert db.scalar(select(GovernanceDecision)) is None
        assert len(db.scalars(select(GovernanceWorkEvent)).all()) == 1
