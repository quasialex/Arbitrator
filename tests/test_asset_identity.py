"""Asset links are advisory, reversible and never change source identities."""
import json

import pytest
from sqlalchemy import select, func

from app.asset_identity import (
    identity_candidates, identity_history, confirmed_asset_ids, review_identity,
)
from app.correlation import find_candidates
from app.models import Asset, Finding, Observation, UserAccount
from app.services import import_findings
from test_v06_auth import web, login_as


def seed(session):
    import_findings(session, b"Host,Name,Risk,Plugin ID,CVE,Port,Protocol\n"
                    b"192.0.2.10,Synthetic scanner issue,High,100,CVE-2026-12345,443,tcp\n",
                    "synthetic.csv", "nessus_csv")
    nuclei = {"template-id": "synthetic", "host": "web.example.test",
              "matched-at": "web.example.test:443", "type": "tcp", "ip": "192.0.2.10",
              "info": {"name": "Synthetic web issue", "severity": "high",
                       "classification": {"cve-id": ["CVE-2026-12345"]}}}
    import_findings(session, json.dumps(nuclei).encode(), "synthetic.jsonl", "nuclei_jsonl")
    assets = {a.identity_key: a for a in session.scalars(select(Asset))}
    findings = {f.vulnerability.source: f for f in session.scalars(select(Finding))}
    return assets["192.0.2.10"], assets["web.example.test"], findings["nessus_csv"], findings["nuclei_jsonl"]


def test_source_metadata_suggests_bidirectional_links_without_auto_merge(db_session):
    a, b, f1, f2 = seed(db_session)
    assert [x.asset.id for x in identity_candidates(db_session, a)] == [b.id]
    assert [x.asset.id for x in identity_candidates(db_session, b)] == [a.id]
    assert "192.0.2.10" in identity_candidates(db_session, b)[0].reason
    assert confirmed_asset_ids(db_session, a.id) == set()
    assert find_candidates(db_session, f1.id) == []
    assert f1.asset_id != f2.asset_id


def test_confirm_revoke_preserves_findings_and_history(db_session):
    a, b, f1, f2 = seed(db_session)
    actor = UserAccount(username="reviewer", name="Synthetic Reviewer",
                        email="reviewer@example.test", password_hash="not-used")
    db_session.add(actor)
    db_session.commit()
    fingerprints = (f1.fingerprint, f2.fingerprint)
    review_identity(db_session, a.id, b.id, actor.id, "confirm", "Verified inventory record for both addresses.")
    assert confirmed_asset_ids(db_session, a.id) == {b.id}
    assert confirmed_asset_ids(db_session, b.id) == {a.id}
    assert identity_candidates(db_session, a) == []
    candidates = find_candidates(db_session, f1.id)
    assert [(c.finding.id, c.confidence) for c in candidates] == [(f2.id, "Review")]
    assert "analyst-confirmed asset identity link" in candidates[0].reason
    with pytest.raises(ValueError, match="already confirmed"):
        review_identity(db_session, b.id, a.id, actor.id, "confirm", "Duplicate confirmation attempt.")
    review_identity(db_session, b.id, a.id, actor.id, "revoke", "Inventory mapping is no longer valid.")
    assert confirmed_asset_ids(db_session, a.id) == set()
    assert find_candidates(db_session, f1.id) == []
    assert [e.action for e in identity_history(db_session, a.id)] == ["revoke", "confirm"]
    assert all(e.actor_name == "Synthetic Reviewer" for e in identity_history(db_session, a.id))
    assert (f1.fingerprint, f2.fingerprint) == fingerprints
    assert f1.asset_id == a.id and f2.asset_id == b.id
    assert db_session.scalar(select(func.count()).select_from(Observation)) == 2


def test_links_do_not_propagate_transitively(db_session):
    a, b, _, _ = seed(db_session)
    c = Asset(identity_key="other.example.test", display_name="Other")
    actor = UserAccount(username="reviewer", name="Reviewer", email="r@example.test",
                        password_hash="not-used")
    db_session.add_all([c, actor])
    db_session.commit()
    review_identity(db_session, a.id, b.id, actor.id, "confirm", "Verified first direct link.")
    review_identity(db_session, b.id, c.id, actor.id, "confirm", "Verified second direct link.")
    assert confirmed_asset_ids(db_session, a.id) == {b.id}
    assert c.id not in confirmed_asset_ids(db_session, a.id)
    with pytest.raises(ValueError, match="itself"):
        review_identity(db_session, a.id, a.id, actor.id, "confirm", "Invalid self link attempt.")


def test_tenable_uuid_is_a_hint_only(db_session):
    raw = []
    for ip in ("192.0.2.20", "192.0.2.21"):
        raw.append({"asset": {"ipv4": ip, "uuid": "11111111-2222-3333-4444-555555555555"},
                    "plugin": {"id": 100, "name": "Inventory", "risk_factor": "Low"}})
    import_findings(db_session, json.dumps(raw).encode(), "synthetic.json", "tenable_json")
    a, b = db_session.scalars(select(Asset).order_by(Asset.id)).all()
    [candidate] = identity_candidates(db_session, a)
    assert candidate.asset.id == b.id
    assert "Tenable asset UUID" in candidate.reason
    assert confirmed_asset_ids(db_session, a.id) == set()


def test_identity_review_ui_permissions_and_csrf(web):
    client, factory = web
    with factory() as session:
        a, b, _, _ = seed(session)
        aid, bid = a.id, b.id
    token = login_as(client, "viewer")
    path = f"/assets/{aid}/identity"
    data = {"csrf_token": token, "peer_id": bid, "action": "confirm",
            "rationale": "Verified asset inventory mapping."}
    page = client.get(f"/assets/{aid}")
    assert page.status_code == 200
    assert "Possible related assets" in page.text
    assert "Confirm identity link" not in page.text
    assert client.post(path, data=data).status_code == 403
    token = login_as(client, "admin")
    data["csrf_token"] = token
    assert client.post(path, data={**data, "csrf_token": "invalid"}).status_code == 403
    result = client.post(path, data=data, follow_redirects=False)
    assert result.status_code == 303
    page = client.get(f"/assets/{aid}")
    assert "Confirmed links" in page.text and "Revoke identity link" in page.text
    with factory() as session:
        assert confirmed_asset_ids(session, aid) == {bid}
