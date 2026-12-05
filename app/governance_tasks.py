"""Governance work-item state machine and assignment policy.

All task mutations are server-side permission checked. A task is not itself a
risk decision; final risk acceptance uses the pre-existing governance decision
workflow, with the authenticated actor and normal remediation prerequisites.
"""
from __future__ import annotations
from datetime import date, datetime
from sqlalchemy import select, update
from sqlalchemy.orm import Session
from app.models import (Finding, GovernanceWorkItem, GovernanceWorkEvent, UserAccount,
                        AccessRole, UserRole, RolePermission, utcnow)
from app.workflows import record_authenticated_decision

KINDS = {"escalation": "Escalation", "risk_approval": "Risk approval", "remediation_review": "Remediation review"}
STATUSES = ("pending", "in_progress", "approved", "rejected", "completed", "cancelled")
OPEN_STATUSES = ("pending", "in_progress")
TRANSITIONS = {
    "pending": {"in_progress", "approved", "rejected", "completed", "cancelled"},
    "in_progress": {"approved", "rejected", "completed", "cancelled"},
    "approved": set(), "rejected": set(), "completed": set(), "cancelled": set(),
}


def task_assigned(session: Session, task: GovernanceWorkItem, user_id: int) -> bool:
    if task.assignee_user_id is not None:
        return task.assignee_user_id == user_id
    if task.assignee_role_id is not None:
        return session.scalar(select(UserRole.id).where(UserRole.user_id == user_id,
                                                        UserRole.role_id == task.assignee_role_id).limit(1)) is not None
    return False


def shared_queue_access(permissions: set[str]) -> bool:
    return 'governance.tasks.read' in permissions and bool(
        {'governance.tasks.queue', 'governance.tasks.manage'} & permissions)


def can_view_work_item(session, item, actor_id, permissions):
    return ('governance.tasks.read' in permissions and
            (shared_queue_access(permissions) or item.created_by_id == actor_id
             or task_assigned(session, item, actor_id)))


def account_permissions(account):
    from app.auth import PERMISSIONS
    return set(PERMISSIONS) if account.is_superuser else {
        p.permission for link in account.roles for p in link.role.permissions
    }


def eligible_task_kinds(permissions):
    if 'governance.tasks.read' not in permissions:
        return []
    return [kind for kind in KINDS if
            ('governance.tasks.approve' if kind == 'risk_approval' else 'governance.tasks.resolve') in permissions]


def assignment_options(session):
    """Eligible users and roles, including task kinds for the form filter."""
    users = session.scalars(select(UserAccount).where(UserAccount.is_active.is_(True))
                            .order_by(UserAccount.name)).all()
    roles = session.scalars(select(AccessRole).order_by(AccessRole.name)).all()
    return (
        [(u, kinds) for u in users if (kinds := eligible_task_kinds(account_permissions(u)))],
        [(r, kinds) for r in roles if (kinds := eligible_task_kinds({p.permission for p in r.permissions}))],
    )


def validate_assignment(session, kind, user_id, role_id):
    if user_id is not None and role_id is not None:
        raise ValueError('Choose at most one user or access role')
    if user_id is not None:
        account = session.get(UserAccount, user_id)
        if not account or not account.is_active:
            raise ValueError('Choose an active user')
        if kind not in eligible_task_kinds(account_permissions(account)):
            raise ValueError('Selected user lacks the permission required for this task type')
    if role_id is not None:
        role = session.get(AccessRole, role_id)
        if not role:
            raise ValueError('Choose a registered role')
        if kind not in eligible_task_kinds({p.permission for p in role.permissions}):
            raise ValueError('Selected role lacks the permission required for this task type')


def parse_assignee(value):
    """The shared queue is the default, with optional specific responsibility."""
    if value in {'', 'queue'}:
        return None, None
    typ, number = value.split(':', 1)
    if typ not in {'user', 'role'} or not number.isascii() or not number.isdecimal() or len(number) > 18 or int(number) <= 0:
        raise ValueError('Choose a valid assignee')
    return (int(number), None) if typ == 'user' else (None, int(number))


def allowed_work_statuses(session: Session, item: GovernanceWorkItem, actor_id: int,
                          permissions: set[str]) -> set[str]:
    """Single policy for the status form and the actual state transition."""
    actor = session.get(UserAccount, actor_id)
    if not actor or not actor.is_active:
        return set()
    permissions = permissions & account_permissions(actor)
    manager = 'governance.tasks.manage' in permissions
    if 'governance.tasks.read' not in permissions or not (shared_queue_access(permissions) or task_assigned(session, item, actor_id)):
        return set()
    allowed = set()
    if item.kind == 'risk_approval':
        if 'governance.tasks.approve' in permissions:
            allowed.update({'in_progress', 'approved', 'rejected'})
        elif manager or (shared_queue_access(permissions) and 'governance.tasks.resolve' in permissions):
            allowed.add('in_progress')
    elif manager or 'governance.tasks.resolve' in permissions:
        allowed.update({'in_progress', 'completed'})
    if manager:
        allowed.add('cancelled')
    return allowed & TRANSITIONS.get(item.status, set())


def create_work_item(session: Session, *, finding_id: int, kind: str, title: str,
                     description: str, assignee_user_id: int | None, assignee_role_id: int | None,
                     due_date: str, created_by_id: int) -> GovernanceWorkItem:
    if kind not in KINDS: raise ValueError("Select a valid work item type")
    if assignee_user_id is not None and assignee_role_id is not None:
        raise ValueError("Choose at most one user or access role")
    if not session.get(Finding, finding_id): raise ValueError("Finding not found")
    creator = session.get(UserAccount, created_by_id)
    if not creator or not creator.is_active: raise ValueError("Active creator required")
    if not {"governance.tasks.read", "governance.tasks.create"} <= account_permissions(creator):
        raise PermissionError("Cannot create work items")
    validate_assignment(session, kind, assignee_user_id, assignee_role_id)
    title = title.strip(); description = description.strip()
    if not 4 <= len(title) <= 240: raise ValueError("Title must contain 4–240 characters")
    if len(description) > 5000: raise ValueError("Description too long")
    try: due = datetime.strptime(due_date, "%Y-%m-%d")
    except ValueError: raise ValueError("Due date must use YYYY-MM-DD") from None
    item = GovernanceWorkItem(finding_id=finding_id,kind=kind,title=title,description=description,
                              assignee_user_id=assignee_user_id,assignee_role_id=assignee_role_id,
                              created_by_id=created_by_id,due_at=due)
    session.add(item); session.flush()
    session.add(GovernanceWorkEvent(work_item_id=item.id,actor_user_id=created_by_id,event="created",
                                    to_status="pending",note="Submitted to shared governance queue" if assignee_user_id is None and assignee_role_id is None else "Work item created with explicit assignment"))
    session.commit(); return item


def update_work_item(session: Session, *, item_id: int, actor_id: int, permissions: set[str],
                     status: str, rationale: str, review_date: str = "") -> GovernanceWorkItem:
    item = session.get(GovernanceWorkItem,item_id)
    if not item: raise ValueError("Work item not found")
    if not can_view_work_item(session, item, actor_id, permissions):
        raise PermissionError("Work item not available to you")
    if status not in TRANSITIONS.get(item.status, set()):
        raise ValueError("Invalid work item transition")
    if item.kind == 'risk_approval' and status == 'completed':
        raise ValueError('Risk approvals must be approved or rejected, not completed')
    if item.kind != 'risk_approval' and status in {'approved', 'rejected'}:
        raise ValueError("Approval applies only to risk-approval items")
    if status not in allowed_work_statuses(session, item, actor_id, permissions):
        raise PermissionError("You are not authorized to perform this work item transition")
    rationale = rationale.strip()
    if len(rationale)<10 or len(rationale)>5000: raise ValueError("Provide 10–5000 characters of rationale")
    # A task approval is a real governance outcome only when the existing decision
    # workflow can record a signed-in, justified risk acceptance.
    old = item.status
    # Compare-and-set before recording a decision, in the same transaction.
    # A competing terminal transition cannot create a second decision for this item.
    try:
        changed = session.execute(update(GovernanceWorkItem).where(
            GovernanceWorkItem.id == item_id, GovernanceWorkItem.status == old,
            GovernanceWorkItem.updated_at == item.updated_at
        ).values(status=status, updated_at=utcnow()).execution_options(synchronize_session=False))
        if changed.rowcount != 1:
            raise ValueError('Work item changed; reload before taking another action')
        if status == 'approved':
            record_authenticated_decision(session,item.finding_id,'accept_risk',actor_id,rationale,review_date,commit=False)
        session.add(GovernanceWorkEvent(work_item_id=item.id,actor_user_id=actor_id,event='status_changed',
                                        from_status=old,to_status=status,note=rationale))
        session.commit()
    except Exception:
        session.rollback()
        raise
    session.refresh(item)
    return item


def reassign_work_item(session:Session,*,item_id:int,actor_id:int,assignee_user_id:int|None,
                       assignee_role_id:int|None,due_date:str,note:str) -> GovernanceWorkItem:
    """Reassignment requires a current active manager and an unchanged open item."""
    item=session.get(GovernanceWorkItem,item_id)
    if not item: raise ValueError('Work item not found')
    if item.status not in OPEN_STATUSES: raise ValueError('Only open work items can be reassigned')
    actor = session.get(UserAccount, actor_id)
    if not actor or not actor.is_active or 'governance.tasks.manage' not in account_permissions(actor):
        raise PermissionError('Manager permission required')
    validate_assignment(session, item.kind, assignee_user_id, assignee_role_id)
    try: due=datetime.strptime(due_date,'%Y-%m-%d')
    except ValueError: raise ValueError('Due date must use YYYY-MM-DD') from None
    if not 8<=len(note.strip())<=5000: raise ValueError('Provide a reason for reassignment')
    old_assignee = (f'user:{item.assignee_user_id}' if item.assignee_user_id else f'role:{item.assignee_role_id}' if item.assignee_role_id else 'shared queue')
    new_assignee = (f'user:{assignee_user_id}' if assignee_user_id else f'role:{assignee_role_id}' if assignee_role_id else 'shared queue')
    old_due = item.due_at.date().isoformat()
    history_note = f'{old_assignee} → {new_assignee}; due {old_due} → {due.date().isoformat()}. {note.strip()}'
    try:
        changed = session.execute(update(GovernanceWorkItem).where(
            GovernanceWorkItem.id == item_id, GovernanceWorkItem.status == item.status,
            GovernanceWorkItem.updated_at == item.updated_at
        ).values(assignee_user_id=assignee_user_id, assignee_role_id=assignee_role_id,
                 due_at=due, updated_at=utcnow()).execution_options(synchronize_session=False))
        if changed.rowcount != 1:
            raise ValueError('Work item changed; reload before reassigning')
        session.add(GovernanceWorkEvent(work_item_id=item.id,actor_user_id=actor_id,event='reassigned',
                                        from_status=item.status,to_status=item.status,note=history_note))
        session.commit()
    except Exception:
        session.rollback()
        raise
    session.refresh(item)
    return item
