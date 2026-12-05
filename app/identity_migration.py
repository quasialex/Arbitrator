"""Retire the descriptive contact directory without rewriting audit history.

Only the opt-in fictional campaign gets assignment-ready users with narrow roles.
Other contacts are imported as disabled, unprovisioned accounts for admin review.
A contact label never grants permissions to an existing account.
"""
import re
from sqlalchemy import func, select
from app.auth import READ
from app.models import (AccessRole, DecisionMaker, Engagement, GovernanceDecision,
                        RolePermission, UNPROVISIONED_PASSWORD, UserAccount, UserRole)

DEMO_IDENTITIES = {
    'Avery Morgan': ('Security lead', READ | {'governance.tasks.resolve'}),
    'Jordan Reid': ('Risk approver', READ | {'governance.tasks.approve', 'governance.approve'}),
    'Sam Taylor': ('Business service representative', READ | {'governance.tasks.resolve'}),
}


def _role(session, label, permissions, *, demo):
    # Reuse only an equivalent role; never alter an existing organization's
    # access role or attach an arbitrary label to a privileged role.
    label = label.strip() or 'Contact'
    base = label[:100] if demo else ('Imported: ' + label)[:100]
    name = base
    number = 1
    while True:
        role = session.scalar(select(AccessRole).where(func.lower(AccessRole.name) == name.lower()))
        if role is None:
            role = AccessRole(name=name, description=(
                'Fictional campaign responsibility' if demo else
                'Imported contact label; no permissions granted pending administrator review'))
            role.permissions = [RolePermission(permission=p) for p in sorted(permissions)]
            session.add(role)
            session.flush()
            return role
        if {p.permission for p in role.permissions} == permissions:
            return role
        number += 1
        suffix = f' ({number})'
        name = base[:100-len(suffix)] + suffix


def _account(session, name, label, *, demo=False, email=None, contact_id=None, active=True):
    base = re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')[:65] or 'contact'
    if len(base) < 3:
        base = 'contact-' + base
    username = base
    number = 1
    while session.scalar(select(UserAccount.id).where(func.lower(UserAccount.username) == username.lower())):
        number += 1
        username = f'{base}-{number}'
    # Preserve a usable unique source email where present. Otherwise use a
    # reserved non-deliverable domain; no invitation or default password.
    address = (email or '').strip().lower()
    if not address or len(address) > 254 or '@' not in address or address.endswith('@') or session.scalar(
        select(UserAccount.id).where(func.lower(UserAccount.email) == address.lower())
    ):
        address = f'{username}@accounts.invalid'
        number = 1
        while session.scalar(select(UserAccount.id).where(func.lower(UserAccount.email) == address.lower())):
            number += 1
            address = f'{username}-{number}@accounts.invalid'
    permissions = DEMO_IDENTITIES[name][1] if demo else set()
    role = _role(session, label, permissions, demo=demo)
    account = UserAccount(username=username, name=name, email=address,
                          password_hash=UNPROVISIONED_PASSWORD, is_active=demo and active,
                          is_superuser=False, legacy_contact_id=contact_id)
    account.roles = [UserRole(role_id=role.id)]
    session.add(account)
    session.flush()
    return account


def migrate_legacy_contacts(session):
    """Idempotent additive migration; do not infer authenticated authorship.

    Original contacts and immutable decided_by snapshots remain in the database
    as archival evidence. No legacy contact is merged into a real account
    by a matching name or email.
    """
    fictional = bool(session.scalar(select(Engagement.id).where(
        Engagement.name == 'Atlas Labs — 2026 Research')))
    contacts = session.scalars(select(DecisionMaker).order_by(DecisionMaker.id)).all()
    for contact in contacts:
        account = session.scalar(select(UserAccount).where(UserAccount.legacy_contact_id == contact.id))
        if account is None:
            demo = (fictional and contact.name in DEMO_IDENTITIES
                    and contact.role == DEMO_IDENTITIES[contact.name][0]
                    and not contact.email)
            account = _account(session, contact.name, contact.role, demo=demo,
                               email=contact.email, contact_id=contact.id, active=contact.active)
        decisions = session.scalars(select(GovernanceDecision).where(
            GovernanceDecision.decision_maker_id == contact.id,
            GovernanceDecision.actor_user_id.is_(None),
            GovernanceDecision.attributed_user_id.is_(None))).all()
        for decision in decisions:
            decision.attributed_user_id = account.id
    session.commit()


def create_demo_accounts(session):
    """Called only by the explicit fictional campaign loader."""
    accounts = {name: _account(session, name, label, demo=True)
                for name, (label, _) in DEMO_IDENTITIES.items()}
    session.commit()
    return accounts
