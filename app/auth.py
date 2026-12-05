"""Local accounts: scrypt passwords, opaque DB-backed cookie sessions, granular RBAC.

This is not enterprise SSO and must be deployed only behind HTTPS when exposed.
"""
from __future__ import annotations
import hashlib
import hmac
import secrets
from datetime import timedelta
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload
from app.models import AccessRole, RolePermission, UserAccount, UserRole, LoginSession, GovernanceWorkItem, GovernanceWorkEvent, utcnow

PERMISSIONS = {
  'dashboard.read': 'View overview and summary metrics',
  'assessments.read': 'View assessments and scope',
  'assessments.write': 'Create and edit assessments',
  'imports.read': 'View import history',
  'imports.write': 'Upload and normalize assessment results',
  'observations.read': 'View technical evidence',
  'findings.read': 'View findings',
  'findings.assign': 'Assign responsible remediation team',
  'assets.read': 'View global asset inventory',
  'assets.write': 'Edit asset identity and classification',
  'teams.read': 'View remediation team directory',
  'teams.write': 'Manage remediation teams',
  'routing.read': 'View responsibility mapping rules',
  'routing.write': 'Create, edit and apply mapping rules',
  'governance.read': 'View governance queue and outcomes',
  'governance.approve': 'Record governance decisions',
  'governance.tasks.read': 'View own requests and assigned work items',
  'governance.tasks.queue': 'Access the shared governance work queue',
  'governance.tasks.create': 'Create and route governance work items',
  'governance.tasks.resolve': 'Review governance work items and complete escalation/remediation reviews',
  'governance.tasks.approve': 'Approve or reject risk requests',
  'governance.tasks.manage': 'Manage and cancel governance work items',
  'accounts.manage': 'Create accounts, set roles and manage role permissions',
  'integrations.manage': 'Configure and test organization-wide external connectors',
}
READ = {'dashboard.read','assessments.read','imports.read','observations.read','findings.read',
        'assets.read','teams.read','routing.read','governance.read','governance.tasks.read'}
LEGACY_ROLES = {
 'Read-only Viewer': READ,
 'Offensive Security Analyst': READ | {'assessments.write','imports.write','governance.tasks.create','governance.tasks.resolve'},
 'Offensive Security Manager': READ | {'assessments.write','imports.write','findings.assign','governance.tasks.resolve','integrations.manage'},
 'Security Specialist': READ | {'assessments.write','imports.write','findings.assign','assets.write','governance.tasks.create','governance.tasks.resolve'},
 'Governance Analyst': READ | {'findings.assign','assets.write','governance.tasks.create','governance.tasks.resolve'},
 'Governance Approver': READ | {'governance.approve','governance.tasks.approve'},
 'Governance Manager': READ | {'governance.approve','findings.assign','teams.write','routing.write','governance.directory','governance.tasks.create','governance.tasks.manage','governance.tasks.resolve','governance.tasks.approve','integrations.manage'},
 'Business Representative': READ | {'governance.tasks.resolve'},
 'Administrator': (set(PERMISSIONS) - {'governance.tasks.queue'}) | {'governance.directory'},
}
# New installations have a smaller default catalog; custom roles remain editable.
DEFAULT_ROLES = {
    'Read-only Viewer': READ,
    'Security Analyst': READ | {'assessments.write', 'imports.write', 'governance.tasks.create', 'governance.tasks.resolve'},
    'Security Manager': READ | {'assessments.write', 'imports.write', 'findings.assign', 'assets.write',
                                'governance.tasks.create', 'governance.tasks.resolve', 'integrations.manage'},
    'Governance Analyst': READ | {'governance.tasks.queue', 'governance.tasks.create', 'governance.tasks.resolve'},
    'Governance Manager': (LEGACY_ROLES['Governance Manager'] - {'governance.directory'}) | {'governance.tasks.queue'},
    'Business Representative': READ | {'governance.tasks.resolve'},
    'Administrator': set(PERMISSIONS),
}
ROLE_DESCRIPTIONS = {
    'Read-only Viewer': 'Read-only access to authorized information',
    'Security Analyst': 'Import assessments, investigate findings and submit requests',
    'Security Manager': 'Oversee security assessments, assets and remediation ownership',
    'Governance Analyst': 'Review and triage requests in the shared governance queue',
    'Governance Manager': 'Manage governance workflow and authorize risk decisions',
    'Business Representative': 'Provide business context and complete assigned reviews',
    'Administrator': 'Manage platform configuration, accounts and permissions',
}

COOKIE_NAME = 'agp_session'
SESSION_HOURS = 8

def seed_roles(session: Session) -> None:
    """Seed new installations; upgrade only recognizable untouched defaults.

    Preserve customized roles, all assigned role IDs and existing permission
    grants. An existing organization's changed roles require explicit review.
    """
    roles = {r.name: r for r in session.scalars(select(AccessRole).options(
        selectinload(AccessRole.permissions))).all()}
    if not roles:
        for name, permissions in DEFAULT_ROLES.items():
            role = AccessRole(name=name, description=ROLE_DESCRIPTIONS[name])
            role.permissions = [RolePermission(permission=p) for p in sorted(permissions)]
            session.add(role)
        session.commit()
        return
    for name, previous in LEGACY_ROLES.items():
        role = roles.get(name)
        if not role or role.description != f'Initial {name} role':
            continue
        if {p.permission for p in role.permissions} != previous:
            continue
        referenced = session.scalar(select(UserRole.id).where(UserRole.role_id == role.id).limit(1))
        task = session.scalar(select(GovernanceWorkItem.id).where(GovernanceWorkItem.assignee_role_id == role.id).limit(1))
        # Historical assignment changes retain role IDs in audit notes.
        history = session.scalar(select(GovernanceWorkEvent.id).where(
            GovernanceWorkEvent.event == 'reassigned',
            GovernanceWorkEvent.note.contains(f'role:{role.id}')
        ).limit(1))
        used = bool(referenced or task or history)
        if name in {'Offensive Security Analyst', 'Offensive Security Manager'}:
            renamed = name.replace('Offensive ', '', 1)
            if renamed not in roles:
                role.name = renamed
                role.description = ROLE_DESCRIPTIONS[renamed]
                if not used:
                    role.permissions.extend(RolePermission(permission=p) for p in sorted(DEFAULT_ROLES[renamed] - previous))
        elif name in {'Governance Approver', 'Security Specialist'}:
            # Remove only unused, unmodified defaults. Retain every referenced
            # role as a configurable legacy role, including historical items.
            if not used:
                session.delete(role)
            else:
                role.description = 'Retained legacy role; review permissions explicitly before consolidation'
                if name == 'Governance Approver':
                    role.permissions.append(RolePermission(permission='governance.tasks.queue'))
        elif name in {'Governance Analyst', 'Governance Manager', 'Administrator'}:
            role.permissions.append(RolePermission(permission='governance.tasks.queue'))
            if not used:
                for grant in list(role.permissions):
                    if grant.permission not in DEFAULT_ROLES[name]:
                        role.permissions.remove(grant)
            role.description = ROLE_DESCRIPTIONS[name]
    # Retired directory authority must not survive as a configurable permission.
    for role in roles.values():
        if role in session.deleted:
            continue
        for grant in list(role.permissions):
            if grant.permission == 'governance.directory':
                role.permissions.remove(grant)
    session.commit()


def hash_password(password: str) -> str:
    if not 12 <= len(password) <= 128: raise ValueError('Password must have 12–128 characters')
    salt=secrets.token_bytes(16)
    hashed=hashlib.scrypt(password.encode('utf-8'), salt=salt, n=2**14, r=8, p=1)
    return 'scrypt$'+salt.hex()+'$'+hashed.hex()


def verify_password(password: str, encoded: str) -> bool:
    if not isinstance(password, str) or len(password) > 128:
        return False
    try:
        method, salt_hex, digest_hex = encoded.split('$')
        salt, digest = bytes.fromhex(salt_hex), bytes.fromhex(digest_hex)
        if method != 'scrypt' or len(salt) != 16 or len(digest) != 64:
            return False
        derived = hashlib.scrypt(password.encode('utf-8'), salt=salt, n=2**14, r=8, p=1)
        return hmac.compare_digest(derived, digest)
    except (AttributeError, ValueError, UnicodeError):
        return False


# One fixed dummy hash per process; preserve comparable password-hashing work
# for unknown, inactive and locked accounts, including short invalid passwords.
_DUMMY_HASH = hash_password('not-a-real-account-password')


def create_user(session: Session, username: str, name: str, email: str, password: str,
                role_ids: list[int], superuser: bool = False) -> UserAccount:
    username,name,email=username.strip().lower(),name.strip(),email.strip().lower()
    if not 3<=len(username)<=80 or not username.replace('_','').replace('-','').isalnum():
        raise ValueError('Username must be 3–80 letters, digits, hyphens or underscores')
    if not name or len(name)>160 or len(email)>254 or '@' not in email:
        raise ValueError('Valid display name and email are required')
    if session.scalar(select(UserAccount).where((UserAccount.username==username)|(UserAccount.email==email))):
        raise ValueError('Username or email already exists')
    ids=set(role_ids)
    known=session.scalars(select(AccessRole).where(AccessRole.id.in_(ids))).all() if ids else []
    if len(known)!=len(ids): raise ValueError('One or more roles do not exist')
    user=UserAccount(username=username,name=name,email=email,password_hash=hash_password(password),is_superuser=superuser)
    user.roles=[UserRole(role_id=r.id) for r in known]
    session.add(user);session.commit();return user


def login(session: Session, username: str, password: str) -> str | None:
    if len(username) > 256 or len(password) > 128:
        return None
    user=session.scalar(select(UserAccount).where(UserAccount.username==username.strip().lower()))
    now=utcnow()
    if not user or not user.is_active or not user.login_provisioned or (user.locked_until and user.locked_until>now):
        verify_password(password, _DUMMY_HASH)
        return None
    if not verify_password(password,user.password_hash):
        user.failed_logins+=1
        if user.failed_logins>=5:
            user.locked_until=now+timedelta(minutes=15)
            user.failed_logins=0
        session.commit();return None
    user.failed_logins=0;user.locked_until=None
    raw=secrets.token_urlsafe(32)
    record=LoginSession(token_hash=hashlib.sha256(raw.encode()).hexdigest(), user_id=user.id,
                        csrf_token=secrets.token_hex(32),expires_at=now+timedelta(hours=SESSION_HOURS))
    session.add(record);session.commit();return raw


def resolve_session(session: Session, raw: str):
    if not raw or len(raw) != 43 or not raw.isascii(): return None
    record=session.scalar(select(LoginSession).where(LoginSession.token_hash==hashlib.sha256(raw.encode()).hexdigest())
                          .options(selectinload(LoginSession.user).selectinload(UserAccount.roles)
                                   .selectinload(UserRole.role).selectinload(AccessRole.permissions)))
    if not record or record.expires_at<=utcnow() or not record.user.is_active or not record.user.login_provisioned: return None
    user=record.user
    perms=set(PERMISSIONS) if user.is_superuser else {p.permission for link in user.roles for p in link.role.permissions} & set(PERMISSIONS)
    return user, perms, record.csrf_token


def revoke_session(session: Session, raw: str) -> None:
    if raw:
        item=session.scalar(select(LoginSession).where(LoginSession.token_hash==hashlib.sha256(raw.encode()).hexdigest()))
        if item: session.delete(item);session.commit()


def update_role(session: Session, role: AccessRole, name: str, description: str, permissions: list[str]):
    name=name.strip()
    if not 2<=len(name)<=100 or len(description)>350: raise ValueError('Invalid role name or description')
    requested=set(permissions)
    if requested-set(PERMISSIONS): raise ValueError('Unknown permission selected')
    existing=session.scalar(select(AccessRole).where(AccessRole.name==name, AccessRole.id!=role.id))
    if existing: raise ValueError('Role name already exists')
    role.name=name;role.description=description.strip()
    role.permissions.clear()
    session.flush()  # remove old unique(role_id,permission) keys before inserting replacements
    role.permissions.extend(RolePermission(permission=p) for p in sorted(requested))
    session.commit()


def assign_roles(session: Session, account: UserAccount, role_ids: list[int], active: bool):
    ids=set(role_ids)
    known=session.scalars(select(AccessRole).where(AccessRole.id.in_(ids))).all() if ids else []
    if len(known)!=len(ids): raise ValueError('Unknown access role')
    account.roles.clear()
    session.flush()  # avoid duplicate unique(user_id,role_id) on overlapping assignments
    account.roles.extend(UserRole(role_id=r.id) for r in known)
    account.is_active=bool(active)
    session.query(LoginSession).filter(LoginSession.user_id==account.id).delete()
    session.commit()
