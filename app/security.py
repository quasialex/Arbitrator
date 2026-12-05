"""Explicit HTTP access policy and browser response protections."""
from fastapi.routing import APIRoute
from starlette.routing import Match

# Entries are method + registered route template, not user-supplied path prefixes.
# An empty tuple means authenticated account access; nonempty tuples are OR rules.
PUBLIC_ROUTES = frozenset(("GET /health", "GET /login", "POST /login"))
ROUTE_PERMISSIONS = {
    "GET /": ("dashboard.read",),
    "GET /assessments": ("assessments.read",),
    "GET /assessments/{assessment_id}": ("assessments.read",),
    "POST /assessments": ("assessments.write",),
    "GET /imports": ("imports.read",),
    "POST /imports": ("imports.write",),
    "POST /imports/tenable": ("imports.write",),
    "GET /observations": ("observations.read",),
    "GET /assets": ("assets.read",),
    "GET /assets/{asset_id}": ("assets.read",),
    "GET /assets/rules": ("assets.read",),
    "POST /assets/assign": ("assets.write",),
    "POST /assets/{asset_id}": ("assets.write",),
    "POST /assets/{asset_id}/identity": ("assets.write",),
    "GET /ownership": ("teams.read",),
    "GET /ownership/teams": ("teams.read",),
    "GET /ownership/teams/{team_id}/edit": ("teams.read",),
    "POST /ownership/teams": ("teams.write",),
    "POST /ownership/teams/{team_id}": ("teams.write",),
    "GET /ownership/approvers": ("governance.directory",),
    "POST /ownership/approvers": ("governance.directory",),
    "POST /ownership/approvers/{person_id}": ("governance.directory",),
    "GET /ownership/roles": ("governance.directory",),
    "POST /ownership/roles": ("governance.directory",),
    "POST /ownership/roles/{role_id}": ("governance.directory",),
    "GET /ownership/routing": ("routing.read",),
    "GET /ownership/routing/{rule_id}/edit": ("routing.read",),
    "POST /ownership/routing": ("routing.write",),
    "POST /ownership/routing/{rule_id}/edit": ("routing.write",),
    "POST /ownership/routing/apply": ("routing.write",),
    "POST /ownership/routing/apply-scoped": ("routing.write",),
    "GET /findings": ("findings.read",),
    "GET /findings/{finding_id}": ("findings.read",),
    "POST /findings/{finding_id}/servicenow/refresh": ("findings.read",),
    "POST /findings/{finding_id}/assign": ("findings.assign",),
    "POST /findings/{finding_id}/decisions": ("governance.approve",),
    "POST /findings/{finding_id}/servicenow/create": ("findings.assign", "governance.approve"),
    "POST /findings/{finding_id}/servicenow/sync": ("findings.assign", "governance.approve"),
    "GET /governance": ("governance.read",),
    "GET /admin/sample-data": ("accounts.manage",),
    "POST /admin/sample-data": ("accounts.manage",),
    "GET /admin/users": ("accounts.manage",),
    "GET /admin/users/new": ("accounts.manage",),
    "POST /admin/users": ("accounts.manage",),
    "GET /admin/users/{user_id}/edit": ("accounts.manage",),
    "POST /admin/users/{user_id}/edit": ("accounts.manage",),
    "POST /admin/users/{user_id}/password": ("accounts.manage",),
    "GET /admin/roles": ("accounts.manage",),
    "POST /admin/roles": ("accounts.manage",),
    "GET /admin/roles/{role_id}/edit": ("accounts.manage",),
    "POST /admin/roles/{role_id}/edit": ("accounts.manage",),
    "GET /admin/connectors": ("accounts.manage",),
    "POST /account/connectors/tenable": ("integrations.manage", "accounts.manage"),
    "POST /account/connectors/tenable/delete": ("integrations.manage", "accounts.manage"),
    "POST /integrations/servicenow": ("integrations.manage", "accounts.manage"),
    "POST /integrations/servicenow/delete": ("integrations.manage", "accounts.manage"),
    "POST /integrations/servicenow/search": ("integrations.manage", "accounts.manage"),
    "POST /integrations/servicenow/groups": ("integrations.manage", "accounts.manage"),
    "POST /integrations/tenable/test": ("integrations.manage", "accounts.manage"),
    "POST /integrations/servicenow/test": ("integrations.manage", "accounts.manage"),
    "GET /work-items": ("governance.tasks.read",),
    "GET /work-items/{item_id}": ("governance.tasks.read",),
    "POST /work-items/{item_id}/action": ("governance.tasks.read",),
    "GET /work-items/new": ("governance.tasks.create",),
    "POST /work-items/create": ("governance.tasks.create",),
    "POST /work-items/{item_id}/reassign": ("governance.tasks.manage",),
    "POST /logout": (),
    "GET /account/password": (),
    "POST /account/password": (),
    "GET /account/profile": (),
    "POST /account/profile": (),
    "GET /account/settings": (),
    "POST /account/settings": (),
    "GET /integrations": (),
}


def matched_route(request):
    for route in request.app.routes:
        if isinstance(route, APIRoute) and route.matches(request.scope)[0] == Match.FULL:
            return f"{request.method} {route.path}"
    return None


def add_security_headers(request, response):
    # Existing templates use inline scripts/styles. These directives restrict
    # framing, forms, plugins and base URLs without claiming script-level CSP.
    response.headers["Content-Security-Policy"] = (
        "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if not request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store"
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


def cross_origin_login(request):
    # Reject browser-initiated cross-origin login submissions. Existing
    # authenticated state-changing forms retain their per-session CSRF tokens.
    origin = request.headers.get("origin")
    expected = f"{request.url.scheme}://{request.url.netloc}"
    return (request.headers.get("sec-fetch-site") == "cross-site"
            or (origin is not None and origin != expected))
