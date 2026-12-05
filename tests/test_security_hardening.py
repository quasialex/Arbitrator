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
    assert response.headers["referrer-policy"] == "no-referrer"
    if not path.startswith("/static/"):
        assert response.headers["cache-control"] == "no-store"
    assert "strict-transport-security" not in response.headers


@pytest.mark.parametrize("headers", [
    {"Origin": "https://foreign.example.test"},
    {"Origin": "null"},
    {"Sec-Fetch-Site": "cross-site"},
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
