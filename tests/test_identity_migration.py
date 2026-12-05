"""Unified identity catalog and additive historical attribution migration."""
from datetime import date, timedelta
import hashlib
import secrets

import pytest
from sqlalchemy import create_engine, inspect, select
from app import database
from app.auth import create_user, hash_password, login, resolve_session, seed_roles
from app.governance_tasks import assignment_options, create_work_item
from app.identity_migration import migrate_legacy_contacts
from app.models import (AccessRole, DecisionMaker, Finding, GovernanceDecision, LoginSession,
                        RolePermission, UserAccount, utcnow)
from app.services import create_assessment, import_findings
from app.workflows import assign_finding, create_team, record_authenticated_decision


def test_contacts_migrate_once_without_fabricating_authenticated_history(db_session):
    db = db_session
    seed_roles(db)
    admin = create_user(db, 'avery-morgan', 'Avery Morgan', 'existing@example.test',
                        'existing-test-password', [], superuser=True)
    # A same-name privileged access role is not modified or silently reused.
    collision = AccessRole(name='Risk approver', description='Existing organization role')
    collision.permissions = [RolePermission(permission='accounts.manage')]
    db.add(collision)
    create_assessment(db, 'Atlas Labs — 2026 Research', 'Fictional baseline')
    contacts = [
        DecisionMaker(name='Avery Morgan', role='Security lead'),
        DecisionMaker(name='Jordan Reid', role='Risk approver'),
        DecisionMaker(name='Sam Taylor', role='Business service representative'),
        DecisionMaker(name='External Contact', role='Administrator', email='existing@example.test'),
    ]
    db.add_all(contacts)
    db.commit()
    import_findings(db, b'Host,Name,Severity,CVSS Score\nweb.test,Test finding,High,8.1\n',
                    'test.csv', 'generic_csv')
    finding = db.scalar(select(Finding))
    team = create_team(db, 'Web team')
    assign_finding(db, finding.id, str(team.id))
    prior = GovernanceDecision(finding_id=finding.id, action='defer',
                               decision_maker_id=contacts[1].id, decided_by='Original name snapshot',
                               rationale='Historical reason retained', review_date='2028-01-15')
    db.add(prior)
    db.commit()
    prior_id = prior.id
    migrate_legacy_contacts(db)
    migrate_legacy_contacts(db)
    accounts = {u.name: u for u in db.scalars(select(UserAccount)) if u.legacy_contact_id is not None}
    assert set(accounts) == {c.name for c in contacts}
    assert len(list(db.scalars(select(UserAccount)))) == 5
    assert accounts['Avery Morgan'].id != admin.id
    assert accounts['Avery Morgan'].username != admin.username
    assert accounts['External Contact'].email != admin.email
    external = accounts['External Contact']
    assert not external.is_active and not external.is_superuser
    assert not {p.permission for link in external.roles for p in link.role.permissions}
    assert {p.permission for p in collision.permissions} == {'accounts.manage'}
    jordan = accounts['Jordan Reid']
    assert jordan.is_active and not jordan.login_provisioned
    assert {u.name: kinds for u, kinds in assignment_options(db) if not u.login_provisioned} == {
        'Avery Morgan': ['escalation', 'remediation_review'], 'Jordan Reid': ['risk_approval'],
        'Sam Taylor': ['escalation', 'remediation_review']}
    event = db.get(GovernanceDecision, prior_id)
    assert event.actor_user_id is None and event.attributed_user_id == jordan.id
    assert event.decision_maker_id == contacts[1].id
    assert event.decided_by == 'Original name snapshot' and event.rationale == 'Historical reason retained'
    assert event.review_date == '2028-01-15'
    assert login(db, jordan.username, 'arbitrary-test-password') is None
    raw = secrets.token_urlsafe(32)
    db.add(LoginSession(user_id=jordan.id, token_hash=hashlib.sha256(raw.encode()).hexdigest(),
                        csrf_token=secrets.token_hex(32), expires_at=utcnow()+timedelta(hours=1)))
    db.commit()
    assert resolve_session(db, raw) is None
    with pytest.raises(ValueError, match='active signed-in'):
        record_authenticated_decision(db, finding.id, 'request_remediation', jordan.id, 'Not an authenticated actor')
    values = dict(finding_id=finding.id, kind='risk_approval', title='Review exception',
                  description='Fictional workflow', assignee_user_id=jordan.id,
                  assignee_role_id=None, due_date=(date.today()+timedelta(days=10)).isoformat())
    with pytest.raises(ValueError, match='provisioned'):
        create_work_item(db, **values, created_by_id=jordan.id)
    item = create_work_item(db, **values, created_by_id=admin.id)
    assert item.assignee_user_id == jordan.id and item.created_by_id == admin.id
    # Explicit provisioning is required and does not change older attribution.
    jordan.password_hash = hash_password('explicitly-provisioned-test-password')
    db.commit()
    assert login(db, jordan.username, 'explicitly-provisioned-test-password')
    current = record_authenticated_decision(db, finding.id, 'request_remediation', jordan.id,
                                            'Actual provisioned account action')
    assert current.actor_user_id == jordan.id and current.attributed_user_id is None
    assert event.actor_user_id is None


def test_sqlite_upgrade_adds_columns_without_rebuilding_existing_tables(tmp_path, monkeypatch):
    engine = create_engine('sqlite:///' + str(tmp_path / 'old.sqlite3'))
    with engine.begin() as conn:
        conn.exec_driver_sql("""CREATE TABLE user_accounts (
            id INTEGER PRIMARY KEY, username VARCHAR(80) NOT NULL UNIQUE,
            name VARCHAR(160) NOT NULL, email VARCHAR(254) NOT NULL UNIQUE,
            password_hash VARCHAR(250) NOT NULL, is_active BOOLEAN NOT NULL,
            is_superuser BOOLEAN NOT NULL, failed_logins INTEGER NOT NULL,
            locked_until DATETIME)""")
        conn.exec_driver_sql("""CREATE TABLE governance_decisions (
            id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL, action VARCHAR(40) NOT NULL,
            decision_maker_id INTEGER, decided_by VARCHAR(160) NOT NULL, actor_user_id INTEGER,
            rationale TEXT NOT NULL, review_date VARCHAR(10), created_at DATETIME NOT NULL)""")
        conn.exec_driver_sql("INSERT INTO user_accounts VALUES (1, 'existing', 'Existing User', 'existing@example.test', 'unchanged', 1, 0, 0, NULL)")
    monkeypatch.setattr(database, 'engine', engine)
    database.init_db()
    database.init_db()
    assert 'legacy_contact_id' in {c['name'] for c in inspect(engine).get_columns('user_accounts')}
    assert 'attributed_user_id' in {c['name'] for c in inspect(engine).get_columns('governance_decisions')}
    with engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT username, password_hash FROM user_accounts WHERE id=1").one() == ('existing', 'unchanged')
    engine.dispose()
