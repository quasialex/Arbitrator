"""Security regression evidence for the authenticated HTTP boundary."""
import pytest
from fastapi.routing import APIRoute
from sqlalchemy import select
from app import main
from app.auth import PERMISSIONS, verify_password, hash_password
from app.models import LoginSession
from app.security import PUBLIC_ROUTES, ROUTE_PERMISSIONS
from test_v06_auth import web, login_as


def test_every_registered_route_has_explicit_access_policy_and_mutation_csrf():
    actual = {f"{method} {route.path}" for route in main.app.routes
              if isinstance(route, APIRoute) for method in route.methods}
    assert actual == set(ROUTE_PERMISSIONS) | PUBLIC_ROUTES
    assert not (set(ROUTE_PERMISSIONS) & PUBLIC_ROUTES)
    for required in ROUTE_PERMISSIONS.values():
        assert set(required) <= set(PERMISSIONS)
    for route in main.app.routes:
        if isinstance(route, APIRoute) and route.methods & {"POST", "PUT", "PATCH", "DELETE"}:
            if route.path != "/login":
                assert any(dep.dependency is main.require_csrf for dep in route.dependencies), route.path


def test_unlisted_route_is_denied_even_to_administrator(web):
    client, _ = web
    login_as(client, "admin")
    async def unlisted():
        return {"unexpected": True}
    main.app.add_api_route("/unlisted-security-test", unlisted, methods=["GET"])
    try:
        response = client.get("/unlisted-security-test")
        assert response.status_code == 403
        assert "unexpected" not in response.text
    finally:
        main.app.router.routes.pop()


@pytest.mark.parametrize("path", ["/login", "/health", "/findings", "/static/site.css"])
def test_response_security_headers_on_public_and_protected_paths(web, path):
    client, _ = web
    response = client.get(path, follow_redirects=False)
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert response.headers["referrer-policy"] == ("same-origin" if path == "/login" else "no-referrer")
    if not path.startswith("/static/"):
        assert response.headers["cache-control"] == "no-store"
    assert "strict-transport-security" not in response.headers


@pytest.mark.parametrize("headers", [
    {"Origin": "https://foreign.example.test"},
    {"Origin": "null"},
    {"Sec-Fetch-Site": "cross-site"},
    {"Origin": "null", "Sec-Fetch-Site": "same-site"},
    {"Origin": "null", "Sec-Fetch-Site": "cross-site"},
    {"Origin": "https://foreign.example.test", "Sec-Fetch-Site": "same-origin"},
    {"Sec-Fetch-Site": "same-site"},
])
def test_cross_origin_login_is_rejected(web, headers):
    client, factory = web
    response = client.post("/login", headers=headers, data={
        "username": "admin", "password": "this-is-only-a-test-admin-password"},
        follow_redirects=False)
    assert response.status_code == 403
    with factory() as db:
        assert db.scalar(select(LoginSession)) is None


def test_unicode_csrf_returns_controlled_denial(web):
    client, _ = web
    login_as(client, "admin")
    response = client.post("/assessments", data={
        "csrf_token": "é" * 64, "engagement_name": "Example", "assessment_name": "Test"},
        follow_redirects=False)
    assert response.status_code == 403


@pytest.mark.parametrize("username,action,allowed", [
    ("viewer", "create", False), ("viewer", "sync", False),
    ("viewer", "refresh", True), ("approver", "create", True),
    ("approver", "sync", True),
])
def test_servicenow_route_authority_matches_handler(web, monkeypatch, username, action, allowed):
    client, _ = web
    token = login_as(client, username)
    calls = []
    def fake(*args, **kwargs):
        calls.append(True)
        from app.connectors import ConnectorError
        raise ConnectorError("Mock connector called")
    monkeypatch.setattr(main, {"create": "create_incident", "sync": "sync_finding_notes",
                              "refresh": "refresh_incident"}[action], fake)
    response = client.post(f"/findings/1/servicenow/{action}",
                           data={"csrf_token": token}, follow_redirects=False)
    assert response.status_code == (303 if allowed else 403)
    assert bool(calls) is allowed


def test_password_hash_validation_and_boundaries():
    valid = hash_password("a-valid-test-password")
    assert verify_password("a-valid-test-password", valid)
    assert not verify_password("x" * 129, valid)
    assert not verify_password("a-valid-test-password", "scrypt$00$00")


def test_oversized_http_body_rejected_before_import_parsing(web):
    client, factory = web
    login_as(client, "admin")
    from app.models import ImportBatch
    response = client.post("/imports", content=b"x" * (3 * 1024 * 1024 + 1),
                           headers={"Content-Type": "application/octet-stream"},
                           follow_redirects=False)
    assert response.status_code == 413
    assert response.headers["cache-control"] == "no-store"
    with factory() as db:
        assert db.scalar(select(ImportBatch)) is None


def test_chunked_body_limit_without_content_length():
    import asyncio
    from app.security import RequestBodyLimit
    forwarded = []
    sent = []
    async def downstream(scope, receive, send):
        forwarded.append(await receive())
    chunks = iter([
        {"type": "http.request", "body": b"1234", "more_body": True},
        {"type": "http.request", "body": b"5678", "more_body": False},
    ])
    async def receive():
        return next(chunks)
    async def send(message):
        sent.append(message)
    scope = {"type": "http", "method": "POST", "headers": []}
    asyncio.run(RequestBodyLimit(downstream, max_bytes=7)(scope, receive, send))
    assert not forwarded
    assert sent[0]["status"] == 413


def test_chunked_body_within_limit_is_replayed_exactly():
    import asyncio
    from app.security import RequestBodyLimit
    forwarded = []
    async def downstream(scope, receive, send):
        forwarded.append(await receive())
    chunks = iter([
        {"type": "http.request", "body": b"abc", "more_body": True},
        {"type": "http.request", "body": b"def", "more_body": False},
    ])
    async def receive():
        return next(chunks)
    async def send(message):
        pass
    asyncio.run(RequestBodyLimit(downstream, max_bytes=6)(
        {"type": "http", "method": "POST", "headers": []}, receive, send))
    assert forwarded == [{"type": "http.request", "body": b"abcdef", "more_body": False}]


@pytest.mark.parametrize("url", [
    "https://demo.service-now.com:0",
    "https://demo.service-now.com:bad",
    "https://demo.service-now.com:",
    "https://user@demo.service-now.com",
    "https://demo.service-now.com.attacker.test",
    "https://demo.service-now.com/internal",
    "https://demo.service-now.com?next=1",
    "https://demo.service-now.com\\@evil.test",
    "https://demo.\nservice-now.com",
    "https://-demo.service-now.com",
    "http://demo.service-now.com",
    "https://[malformed",
])
def test_servicenow_url_validation_rejects_malformed_or_nonallowed_origins(url):
    from app.connectors import ConnectorError, validate_servicenow_url
    with pytest.raises(ConnectorError):
        validate_servicenow_url(url)


def test_servicenow_url_preserves_valid_instance():
    from app.connectors import validate_servicenow_url
    assert validate_servicenow_url("https://demo.service-now.com/") == "https://demo.service-now.com"


@pytest.mark.parametrize("key", ["valid-key;secretKey=other", "valid-key\nInjected", "valid key", "non-ascii-é-key"])
def test_tenable_key_header_injection_rejected(db_session, key):
    from app.connectors import ConnectorError, save_tenable_credentials
    with pytest.raises(ConnectorError, match="printable ASCII"):
        save_tenable_credentials(db_session, 1, key, "valid-secret")


@pytest.mark.parametrize("address", ["224.0.0.1", "239.255.0.1", "ff02::1", "ff0e::1"])
def test_multicast_is_not_classified_as_public_unicast(address):
    from app.classification import classify_asset
    assert classify_asset(address)[0] == "Review required"


@pytest.mark.parametrize("origin,site", [
    ("matching", "same-origin"),
    ("matching", None),
    ("null", "same-origin"),
    (None, "same-origin"),
])
def test_same_origin_browser_form_login_succeeds(web, origin, site):
    client, factory = web
    page = client.get("/login")
    assert page.headers["referrer-policy"] == "same-origin"
    assert 'action="/login"' in page.text
    headers = {}
    if origin is not None:
        headers["Origin"] = str(client.base_url).rstrip("/") if origin == "matching" else origin
    if site is not None:
        headers["Sec-Fetch-Site"] = site
    response = client.post("/login", headers=headers, data={
        "username": "admin", "password": "this-is-only-a-test-admin-password"},
        follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert client.get("/").status_code == 200
    with factory() as db:
        assert db.scalar(select(LoginSession)) is not None


def test_failed_browser_login_keeps_retry_form_compatible(web):
    client, _ = web
    headers = {"Origin": str(client.base_url).rstrip("/"), "Sec-Fetch-Site": "same-origin"}
    response = client.post("/login", headers=headers, data={
        "username": "admin", "password": "incorrect-password"},
        follow_redirects=False)
    assert response.status_code == 200
    assert "Invalid credentials" in response.text
    assert response.headers["referrer-policy"] == "same-origin"
    response = client.post("/login", headers=headers, data={
        "username": "admin", "password": "this-is-only-a-test-admin-password"},
        follow_redirects=False)
    assert response.status_code == 303
