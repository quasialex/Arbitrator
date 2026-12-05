"""v0.16.2: self-contained demo loading, no destructive migration, and account editor UX."""
from datetime import date
from sqlalchemy import func, select
from test_v06_auth import web, login_as
from app.models import Assessment, Asset, Finding, Observation, GovernanceWorkItem, UserAccount, AccessRole, GovernanceDecision, DecisionMaker
from app.services import create_assessment


def test_sample_campaign_can_be_loaded_from_browser_once(web):
    client, factory = web
    csrf = login_as(client, 'admin')
    initial = client.get('/admin/sample-data')
    assert initial.status_code == 200
    assert 'Load sample campaign' in initial.text
    assert 'Load sample campaign' in client.get('/').text
    r = client.post('/admin/sample-data', data={'csrf_token': csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert '/admin/sample-data?notice=' in r.headers['location']
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(Assessment)) == 6
        assert db.scalar(select(func.count()).select_from(Asset)) == 14
        assert db.scalar(select(func.count()).select_from(Finding)) == 27
        assert db.scalar(select(func.count()).select_from(Observation)) == 39
        findings = db.scalars(select(Finding)).all()
        assert all(f.cvss_score is not None for f in findings if f.vulnerability.source != 'nuclei_jsonl')
        assert any(f.cvss_score is None for f in findings if f.vulnerability.source == 'nuclei_jsonl')
        assert any(f.cvss_score is not None for f in findings if f.vulnerability.source == 'nuclei_jsonl')
        assert db.scalar(select(func.count()).select_from(GovernanceWorkItem)) == 3
        tasks = {item.kind: item for item in db.scalars(select(GovernanceWorkItem))}
        assert set(tasks) == {"risk_approval", "escalation", "remediation_review"}
        for kind in ("risk_approval", "escalation"):
            assert tasks[kind].assignee_user_id is None
            assert tasks[kind].assignee_role_id is None
        admin = db.scalar(select(UserAccount).where(UserAccount.username == "admin"))
        assert tasks["remediation_review"].assignee_user_id == admin.id
        assert tasks["remediation_review"].assignee_role_id is None
        assert tasks["escalation"].due_at.date() < date.today()
        assert "Security Specialist" not in set(db.scalars(select(AccessRole.name)))

        # Four existing accounts plus three explicit fictional users; no new legacy rows.
        assert db.scalar(select(func.count()).select_from(UserAccount)) == 7
        assert db.scalar(select(func.count()).select_from(DecisionMaker)) == 0
        synthetic = {u.name: u for u in db.scalars(select(UserAccount)) if not u.login_provisioned}
        assert set(synthetic) == {'Avery Morgan', 'Jordan Reid', 'Sam Taylor'}
        assert all(u.is_active and not u.is_superuser for u in synthetic.values())
        assert {u.name: {r.role.name for r in u.roles} for u in synthetic.values()} == {
            'Avery Morgan': {'Security lead'}, 'Jordan Reid': {'Risk approver'},
            'Sam Taylor': {'Business service representative'}}
        decisions = db.scalars(select(GovernanceDecision)).all()
        assert len(decisions) == 2
        assert all(d.actor_user_id is None and d.decision_maker_id is None for d in decisions)
        assert {d.attributed_user_id for d in decisions} == {synthetic['Avery Morgan'].id, synthetic['Jordan Reid'].id}
    accounts = client.get('/admin/users').text
    assert all(name in accounts for name in ('Avery Morgan', 'Jordan Reid', 'Sam Taylor'))
    assert 'Assignment only' in accounts
    assert 'Jordan Reid' in client.get('/work-items/new').text
    queue = client.get('/work-items?bucket=pending')
    assert queue.status_code == 200
    assert 'Review temporary risk exception' in queue.text
    assert 'Investigate overdue remediation escalation' in queue.text
    assert 'Verify remediation evidence' in queue.text
    assert 'Shared governance queue' in queue.text
    assert 'Atlas Labs' in client.get('/assessments').text
    assert 'Weak security headers' in client.get('/findings').text
    assert 'Load sample campaign' not in client.get('/admin/sample-data').text
    r2 = client.post('/admin/sample-data', data={'csrf_token': csrf}, follow_redirects=False)
    assert r2.status_code == 303
    assert 'error=' in r2.headers['location']
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(Finding)) == 27


def test_sample_loader_rejects_existing_data_without_modifying_it(web):
    client, factory = web
    with factory() as db:
        create_assessment(db, 'Existing', 'Critical client assessment')
    csrf = login_as(client, 'admin')
    view = client.get('/admin/sample-data')
    assert 'Load sample campaign' not in view.text
    assert 'existing data' in view.text
    r = client.post('/admin/sample-data', data={'csrf_token': csrf}, follow_redirects=False)
    assert 'error=' in r.headers['location']
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(Assessment)) == 1
        assert db.scalar(select(func.count()).select_from(Finding)) == 0


def test_sample_loader_needs_admin_and_csrf(web):
    client, factory = web
    login_as(client, 'viewer')
    assert client.get('/admin/sample-data').status_code == 403
    assert client.post('/admin/sample-data', data={}).status_code == 403
    csrf = login_as(client, 'admin')
    assert client.post('/admin/sample-data', data={'csrf_token': 'invalid'}).status_code == 403
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(Assessment)) == 0
    assert 'Manage sample data' in client.get('/imports').text


def test_user_editor_has_compact_password_input_and_balanced_panels(web):
    client, factory = web
    login_as(client, 'admin')
    with factory() as db:
        uid = db.scalar(select(UserAccount.id).where(UserAccount.username == 'admin'))
    html = client.get(f'/admin/users/{uid}/edit').text
    assert 'admin-user-editor' in html
    assert 'admin-password-form' in html
    assert 'admin-password-field' in html
    assert 'admin-reset-password' in html
    assert 'Reset password and revoke sessions' in html
    assert 'type="password"' in html
    assert 'admin-password-form' in ( __import__('pathlib').Path(__file__).resolve().parents[1]/'app/static/site.css').read_text()


def test_demo_task_seeding_does_not_depend_on_role_names(web):
    """The CLI and browser loader must work with a customized role catalog."""
    from scripts.seed_demo import seed_campaign
    from scripts.seed_tasks import seed_work_items

    _, factory = web
    with factory() as db:
        seed_campaign(db)
        for role in db.scalars(select(AccessRole)).all():
            role.name = "Custom " + role.name
        db.commit()
        seed_work_items(db)
        seed_work_items(db)
        tasks = db.scalars(select(GovernanceWorkItem)).all()
        assert len(tasks) == 3
        assert sum(t.assignee_user_id is None and t.assignee_role_id is None for t in tasks) == 2
        assert sum(t.assignee_user_id is not None for t in tasks) == 1
        assert all(t.assignee_role_id is None for t in tasks)
