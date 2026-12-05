"""Explicit HTTP access policy and browser response protections."""
from fastapi.routing import APIRoute
from starlette.routing import Match
from starlette.responses import PlainTextResponse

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
    "GET /governance/actions": ("governance.read",),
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
    # HTML login form POSTs can have Origin: null under no-referrer.
    # Same-origin still prevents external referrer disclosure.
    response.headers["Referrer-Policy"] = "same-origin" if request.url.path == "/login" else "no-referrer"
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
    site = request.headers.get("sec-fetch-site")
    expected = f"{request.url.scheme}://{request.url.netloc}"
    # A same-site request from another origin is not a trusted login.
    if site in {"cross-site", "same-site"}:
        return True
    # Privacy settings or a previously rendered no-referrer login page can
    # serialize the form's origin as null. Require browser-controlled
    # same-origin metadata in that case; never trust an opaque origin alone.
    if origin == "null":
        return site != "same-origin"
    # A contradictory explicit Origin is never rescued by Fetch Metadata.
    # Preserve compatibility with nonbrowser clients that send neither.
    return origin is not None and origin != expected


class RequestBodyLimit:
    """Bound form/multipart input before framework parsing, including chunked bodies.

    The file importer separately enforces the stricter 2 MiB file limit.
    This service has no streaming upload routes. Buffer at most 3 MiB per
    authenticated request (or public login); an edge proxy should also bound
    concurrent connections, body size and read timeouts.
    """
    def __init__(self, app, max_bytes=3 * 1024 * 1024):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("method") not in {"POST", "PUT", "PATCH", "DELETE"}:
            await self.app(scope, receive, send)
            return
        lengths = [value for key, value in scope.get("headers", []) if key.lower() == b"content-length"]
        if lengths:
            try:
                if len(lengths) != 1 or not lengths[0].isdigit():
                    raise ValueError
                length = int(lengths[0])
            except ValueError:
                await PlainTextResponse("Invalid Content-Length", status_code=400)(scope, receive, send)
                return
            if length > self.max_bytes:
                await PlainTextResponse("Request body exceeds size limit", status_code=413)(scope, receive, send)
                return
        buffer = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"")
            if len(buffer) + len(chunk) > self.max_bytes:
                await PlainTextResponse("Request body exceeds size limit", status_code=413)(scope, receive, send)
                return
            buffer.extend(chunk)
            if not message.get("more_body", False):
                break
        body = bytes(buffer)
        del buffer
        sent = False

        async def replay():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)
