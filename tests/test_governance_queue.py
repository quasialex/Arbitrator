"""Shared governance queue access, default role migration and atomic task decisions."""
from datetime import date, timedelta

import pytest
from bs4 import BeautifulSoup
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.auth import DEFAULT_ROLES, LEGACY_ROLES, PERMISSIONS, create_user, seed_roles
from app.governance_tasks import create_work_item, update_work_item, reassign_work_item
from app.models import (Base, AccessRole, RolePermission, UserAccount, UserRole, Finding,
                        GovernanceWorkItem, GovernanceDecision, GovernanceWorkEvent)
from app.services import create_assessment, import_findings
from app.workflows import assign_finding, create_team
from test_governance_validation import scenario, transition, future
from test_v06_auth import web, login_as


def _role(db, name):
    return db.scalar(select(AccessRole).where(AccessRole.name == name))


def _permissions(role):
    return {p.permission for p in role.permissions}


def _legacy_catalog(db):
    for name, permissions in LEGACY_ROLES.items():
        role = AccessRole(name=name, description=f"Initial {name} role")
        role.permissions = [RolePermission(permission=p) for p in sorted(permissions)]
        db.add(role)
    db.commit()


def test_fresh_catalog_has_seven_capability_based_defaults(db_session):
    seed_roles(db_session)
    roles = {r.name: _permissions(r) for r in db_session.scalars(select(AccessRole))}
    assert roles == DEFAULT_ROLES
    assert len(roles) == 7
    assert "governance.tasks.queue" in roles["Governance Analyst"]
    assert "governance.tasks.approve" not in roles["Governance Analyst"]
    assert "governance.tasks.approve" in roles["Governance Manager"]
    assert "governance.tasks.queue" not in roles["Security Analyst"]
    assert "governance.tasks.queue" not in roles["Business Representative"]
    assert roles["Administrator"] == set(PERMISSIONS)


def test_unused_untouched_legacy_catalog_migrates_idempotently(db_session):
    _legacy_catalog(db_session)
    analyst_id = _role(db_session, "Offensive Security Analyst").id
    manager_id = _role(db_session, "Offensive Security Manager").id
    seed_roles(db_session)
    seed_roles(db_session)
    roles = {r.name: _permissions(r) for r in db_session.scalars(select(AccessRole))}
    assert roles == DEFAULT_ROLES
    assert _role(db_session, "Security Analyst").id == analyst_id
    assert _role(db_session, "Security Manager").id == manager_id


def test_referenced_and_customized_roles_survive_upgrade(db_session):
    _legacy_catalog(db_session)
    manager = _role(db_session, "Offensive Security Manager")
    old_manager_permissions = _permissions(manager)
    manager_id = manager.id
    approval = _role(db_session, "Governance Approver")
    approval_id = approval.id
    specialist = _role(db_session, "Security Specialist")
    specialist.description = "Organization-specific role"
    custom = AccessRole(name="Custom Reviewer", description="Explicit grant")
    custom.permissions = [RolePermission(permission="governance.tasks.read")]
    db_session.add(custom)
    db_session.commit()
    user = create_user(db_session, "legacyuser", "Legacy User", "legacy@example.test",
                       "legacy-test-password", [manager_id, approval_id])
    user_id = user.id
    seed_roles(db_session)
    seed_roles(db_session)
    assert db_session.get(AccessRole, manager_id).name == "Security Manager"
    assert _permissions(db_session.get(AccessRole, manager_id)) == old_manager_permissions
    assert _permissions(db_session.get(AccessRole, approval_id)) == LEGACY_ROLES["Governance Approver"] | {"governance.tasks.queue"}
    assert _role(db_session, "Security Specialist").description == "Organization-specific role"
    assert _permissions(_role(db_session, "Custom Reviewer")) == {"governance.tasks.read"}
    assert {link.role_id for link in db_session.get(UserAccount, user_id).roles} == {manager_id, approval_id}
    # A subsequent administrative removal of shared-queue access is permanent.
    role = db_session.get(AccessRole, approval_id)
    role.permissions = [p for p in role.permissions if p.permission != "governance.tasks.queue"]
    db_session.commit()
    seed_roles(db_session)
    assert "governance.tasks.queue" not in _permissions(role)


def _new_queue_request(client, ids, kind="risk_approval", assignee=None):
    token = login_as(client, "analyst")
    data = {"csrf_token": token, "finding_id": ids["finding"], "kind": kind,
            "title": "Shared governance request", "description": "Review this finding.",
            "due_date": future()}
    if assignee is not None:
        data["assignee"] = assignee
    result = client.post("/work-items/create", data=data, follow_redirects=False)
    assert result.status_code == 303
    path = result.headers["location"]
    assert path.split("/")[-1].isdigit(), path
    return path, token


def _login_role(client, factory, name, username):
    password = "test-governance-account-password"
    with factory() as db:
        role = _role(db, name)
        user = create_user(db, username, username, username + "@example.test", password, [role.id])
        user_id = user.id
    response = client.post("/login", data={"username": username, "password": password}, follow_redirects=False)
    assert response.status_code == 303
    token = client.get("/account/password").text.split('name="csrf_token" value="')[1].split('"')[0]
    return token, user_id


@pytest.mark.parametrize("assignee", [None, "queue"])
def test_unassigned_risk_request_visibility_review_and_approval(scenario, assignee):
    client, factory, ids = scenario
    path, token = _new_queue_request(client, ids, assignee=assignee)
    assert path in client.get("/work-items?bucket=created").text
    assert "Shared governance queue" in client.get(path).text
    assert transition(client, token, path, "approved", future()).status_code == 403
    login_as(client, "viewer")
    assert client.get(path).status_code == 403
    assert path not in client.get("/work-items?bucket=all").text
    # Assigned-only custom approver cannot access an unassigned request.
    login_as(client, "approver")
    assert client.get(path).status_code == 403
    token, reviewer_id = _login_role(client, factory, "Governance Analyst", "govreviewer")
    assert path in client.get("/work-items").text
    html = BeautifulSoup(client.get(path).text, "html.parser")
    assert html.select_one('option[value="in_progress"]')
    assert not html.select_one('option[value="approved"]')
    assert transition(client, token, path, "approved", future()).status_code == 403
    assert transition(client, token, path, "in_progress").status_code == 303
    token, manager_id = _login_role(client, factory, "Governance Manager", "govmanager")
    assert path in client.get("/work-items?bucket=approvals").text
    assert transition(client, token, path, "approved", future()).status_code == 303
    assert transition(client, token, path, "approved", future()).status_code == 303
    with factory() as db:
        item = db.scalar(select(GovernanceWorkItem))
        assert item.assignee_user_id is None and item.assignee_role_id is None
        assert item.status == "approved"
        [decision] = db.scalars(select(GovernanceDecision)).all()
        assert decision.actor_user_id == manager_id
        assert [e.actor_user_id for e in item.events] == [ids["analyst"], reviewer_id, manager_id]
        assert db.get(Finding, ids["finding"]).status == "open"


def test_shared_authority_is_independent_of_optional_assignment(scenario):
    client, factory, ids = scenario
    path, _ = _new_queue_request(client, ids, assignee=f"user:{ids['approver']}")
    token, reviewer_id = _login_role(client, factory, "Governance Analyst", "reviewer")
    assert path in client.get("/work-items?bucket=pending").text
    assert transition(client, token, path, "in_progress").status_code == 303
    assert transition(client, token, path, "approved", future()).status_code == 403
    token, manager_id = _login_role(client, factory, "Governance Manager", "manager")
    assert transition(client, token, path, "rejected").status_code == 303
    with factory() as db:
        item = db.scalar(select(GovernanceWorkItem))
        assert item.assignee_user_id == ids["approver"]
        assert item.status == "rejected"
        assert db.scalar(select(GovernanceDecision)) is None


def test_queue_return_and_task_specific_assignee_filter(scenario):
    client, factory, ids = scenario
    token = login_as(client, "admin")
    html = BeautifulSoup(client.get("/work-items/new").text, "html.parser")
    assert html.select_one('select[name="assignee"] option[selected]')["value"] == "queue"
    assert not html.select_one(f'option[value="user:{ids["viewer"]}"]')
    assert not html.select('select[name="assignee"] option[value^="role:"]')
    assert "risk_approval" not in html.select_one(f'option[value="user:{ids["analyst"]}"]')["data-kinds"].split()
    approval = html.select_one(f'option[value="user:{ids["approver"]}"]')
    assert approval["data-kinds"] == "risk_approval"
    path, _ = _new_queue_request(client, ids, assignee=f"user:{ids['approver']}")
    token = login_as(client, "admin")
    result = client.post(path + "/reassign", data={"csrf_token": token, "assignee": "queue",
                         "due_date": future(), "note": "Return to shared queue"}, follow_redirects=False)
    assert result.status_code == 303
    with factory() as db:
        item = db.scalar(select(GovernanceWorkItem))
        assert item.assignee_user_id is None and item.assignee_role_id is None
        assert "shared queue" in item.events[-1].note


def test_stale_competing_approval_cannot_create_second_decision(tmp_path):
    engine = create_engine("sqlite:///" + str(tmp_path / "concurrent.sqlite"))
    Base.metadata.create_all(engine)
    try:
        with Session(engine, expire_on_commit=False) as setup:
            seed_roles(setup)
            creator = create_user(setup, "requester", "Requester", "requester@example.test",
                                  "test-requester-password", [], superuser=True)
            a = create_assessment(setup, "Queue race", "Synthetic")
            import_findings(setup, b"asset,title,severity,cvss_score\nhost.test,Test weakness,High,8.1\n",
                            "scored.csv", "generic_csv", a.id)
            finding = setup.scalar(select(Finding))
            team = create_team(setup, "Test team")
            assign_finding(setup, finding.id, str(team.id))
            item = create_work_item(setup, finding_id=finding.id, kind="risk_approval",
                                    title="Concurrent review", description="Fictional request",
                                    assignee_user_id=None, assignee_role_id=None,
                                    due_date=future(), created_by_id=creator.id)
            item_id, user_id = item.id, creator.id
        with Session(engine, expire_on_commit=False) as first, Session(engine, expire_on_commit=False) as second:
            stale = second.get(GovernanceWorkItem, item_id)
            assert stale.status == "pending"
            args = dict(item_id=item_id, actor_id=user_id, permissions=set(PERMISSIONS),
                        status="approved", rationale="Documented risk review.", review_date=future())
            update_work_item(first, **args)
            with pytest.raises(ValueError, match="Work item changed"):
                update_work_item(second, **args)
        with Session(engine) as verify:
            assert len(verify.scalars(select(GovernanceDecision)).all()) == 1
            assert len(verify.scalars(select(GovernanceWorkEvent)).all()) == 2
            assert verify.get(GovernanceWorkItem, item_id).status == "approved"
    finally:
        engine.dispose()


def test_role_assignment_rejected_at_http_and_service_boundaries(scenario):
    client, factory, ids = scenario
    token = login_as(client, "admin")
    role_target = f"role:{ids['approval_role']}"
    data = {"csrf_token": token, "finding_id": ids["finding"], "kind": "risk_approval",
            "title": "Invalid role assignment", "description": "Synthetic request",
            "due_date": future(), "assignee": role_target}
    result = client.post("/work-items/create", data=data)
    assert "role assignments are no longer supported" in result.text
    with factory() as db:
        assert db.scalar(select(GovernanceWorkItem)) is None
        with pytest.raises(ValueError, match="role assignments are no longer supported"):
            create_work_item(db, finding_id=ids["finding"], kind="risk_approval",
                             title="Invalid role assignment", description="Synthetic request",
                             due_date=future(), created_by_id=ids["admin"],
                             assignee_user_id=None, assignee_role_id=ids["approval_role"])
    path, _ = _new_queue_request(client, ids)
    token = login_as(client, "admin")
    page = BeautifulSoup(client.get(path).text, "html.parser")
    assert not page.select('select[name="assignee"] option[value^="role:"]')
    response = client.post(path + "/reassign", data={"csrf_token": token, "assignee": role_target,
                           "due_date": future(), "note": "Attempt to assign a role"})
    assert "role assignments are no longer supported" in response.text
    with factory() as db:
        item = db.scalar(select(GovernanceWorkItem))
        with pytest.raises(ValueError, match="role assignments are no longer supported"):
            reassign_work_item(db, item_id=item.id, actor_id=ids["admin"],
                               assignee_user_id=None, assignee_role_id=ids["approval_role"],
                               due_date=future(), note="Attempt to assign a role")
        assert item.assignee_user_id is None and item.assignee_role_id is None
        assert len(item.events) == 1


@pytest.mark.parametrize("kind,username", [
    ("risk_approval", "analyst"),
    ("risk_approval", "viewer"),
    ("escalation", "approver"),
    ("remediation_review", "viewer"),
])
def test_direct_assignment_requires_task_specific_completion_authority(scenario, kind, username):
    client, factory, ids = scenario
    token = login_as(client, "admin")
    response = client.post("/work-items/create", data={
        "csrf_token": token, "finding_id": ids["finding"], "kind": kind,
        "title": "Ineligible assignment", "description": "Synthetic request",
        "due_date": future(), "assignee": f"user:{ids[username]}"})
    assert "Selected user lacks the permission required for this task type" in response.text
    with factory() as db:
        assert db.scalar(select(GovernanceWorkItem)) is None


def test_inactive_account_cannot_be_assigned(scenario):
    client, factory, ids = scenario
    with factory() as db:
        db.get(UserAccount, ids["approver"]).is_active = False
        db.commit()
    token = login_as(client, "admin")
    page = BeautifulSoup(client.get("/work-items/new").text, "html.parser")
    assert not page.select_one(f'option[value="user:{ids["approver"]}"]')
    response = client.post("/work-items/create", data={
        "csrf_token": token, "finding_id": ids["finding"], "kind": "risk_approval",
        "title": "Inactive account assignment", "description": "Synthetic request",
        "due_date": future(), "assignee": f"user:{ids['approver']}"})
    assert "Choose an active user" in response.text
    with factory() as db:
        assert db.scalar(select(GovernanceWorkItem)) is None


def test_legacy_role_assignment_can_be_explicitly_returned_to_shared_queue(scenario):
    client, factory, ids = scenario
    path, _ = _new_queue_request(client, ids)
    # Represent a pre-upgrade record, not a new permitted assignment.
    with factory() as db:
        item = db.scalar(select(GovernanceWorkItem))
        item.assignee_role_id = ids["approval_role"]
        db.commit()
    login_as(client, "approver")
    assert client.get(path).status_code == 200
    token = login_as(client, "admin")
    page = BeautifulSoup(client.get(path).text, "html.parser")
    assert "Legacy role assignment" in page.get_text()
    assert page.select_one('select[name="assignee"] option[selected][disabled]')
    assert not page.select('select[name="assignee"] option[value^="role:"]')
    response = client.post(path + "/reassign", data={"csrf_token": token, "assignee": "queue",
                           "due_date": future(), "note": "Migrate legacy role responsibility"},
                           follow_redirects=False)
    assert response.status_code == 303
    with factory() as db:
        item = db.scalar(select(GovernanceWorkItem))
        assert item.assignee_role_id is None and item.assignee_user_id is None
        assert f"role:{ids['approval_role']}" in item.events[-1].note
        assert "shared queue" in item.events[-1].note
    login_as(client, "approver")
    assert client.get(path).status_code == 403
