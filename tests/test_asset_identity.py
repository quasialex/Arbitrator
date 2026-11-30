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
    import_findings(session, b"CVSS Score,CVSS Version,Host,Name,Risk,Plugin ID,CVE,Port,Protocol\n"
                    b"8.1,3.1,192.0.2.10,Synthetic scanner issue,High,100,CVE-2026-12345,443,tcp\n",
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
                    "plugin": {"id": 100, "name": "Inventory", "risk_factor": "Low", "cvss3_base_score": 3.1}})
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

def test_logical_asset_group_includes_ipv4_ipv6_and_dns_and_splits_on_revoke(db_session):
    from app.asset_identity import logical_assets
    a, b, _, _ = seed(db_session)
    c = Asset(identity_key="2001:db8::10", display_name="IPv6 record",
              ip_address="2001:db8::10", exposure="External")
    actor = UserAccount(username="group-reviewer", name="Reviewer",
                        email="group@example.test", password_hash="not-used")
    db_session.add_all([c, actor])
    db_session.commit()
    review_identity(db_session, a.id, b.id, actor.id, "confirm", "Verified DNS and IPv4 inventory.")
    review_identity(db_session, b.id, c.id, actor.id, "confirm", "Verified IPv6 inventory record.")
    [group] = logical_assets(db_session)
    assert group.primary.id == min(a.id, b.id, c.id)
    assert group.ids == tuple(sorted((a.id, b.id, c.id)))
    assert group.addresses == (("web.example.test",), ("192.0.2.10",), ("2001:db8::10",))
    assert group.exposure == "Review required"
    assert group.matches("2001:db8::10")
    assert group.matches("WEB.EXAMPLE.TEST")
    # Presentation groups do not make inferred direct links authoritative.
    assert confirmed_asset_ids(db_session, a.id) == {b.id}
    review_identity(db_session, b.id, c.id, actor.id, "revoke", "IPv6 address belongs to another record.")
    assert len(logical_assets(db_session)) == 2
    assert db_session.get(Asset, c.id).identity_key == "2001:db8::10"
    assert db_session.get(Asset, b.id).ip_address is None


def test_logical_inventory_and_detail_view(web):
    from bs4 import BeautifulSoup
    client, factory = web
    with factory() as session:
        a, b, f1, f2 = seed(session)
        aid, bid = a.id, b.id
        finding_ids = {f1.id, f2.id}
    token = login_as(client, "admin")
    def register(url="/assets"):
        response = client.get(url)
        assert response.status_code == 200
        return BeautifulSoup(response.text, "html.parser").select("tr.logical-asset-row")

    assert len(register()) == 2
    data = {"csrf_token": token, "peer_id": bid, "action": "confirm",
            "rationale": "Verified same underlying inventory identity."}
    assert client.post(f"/assets/{aid}/identity", data=data, follow_redirects=False).status_code == 303
    [row] = register()
    assert row["data-asset-id"] == str(min(aid, bid))
    assert "web.example.test" in row.get_text()
    assert "192.0.2.10" in row.get_text()
    assert len(register("/assets?q=web.example.test")) == 1
    assert len(register("/assets?q=192.0.2.10")) == 1
    for asset_id in (aid, bid):
        response = client.get(f"/assets/{asset_id}")
        assert response.status_code == 200
        page = BeautifulSoup(response.text, "html.parser")
        summary = page.select_one(".identity-summary").get_text(" ", strip=True)
        assert "DNS hostname web.example.test" in summary
        assert "IPv4 address 192.0.2.10" in summary
        assert "IPv6 address Not provided" in summary
        assert "2 tracked finding instances across 2 reconciled source records" in page.get_text()
        for finding_id in finding_ids:
            assert page.select_one(f'a[href="/findings/{finding_id}"]')
    assert client.post(f"/assets/{aid}/identity", data={**data, "action": "revoke"},
                       follow_redirects=False).status_code == 303
    assert len(register()) == 2
    page = BeautifulSoup(client.get(f"/assets/{bid}").text, "html.parser")
    assert "IPv4 address Not provided" in page.select_one(".identity-summary").get_text(" ", strip=True)
    assert "1 tracked finding instances" in page.get_text()
    with factory() as session:
        assert session.get(Asset, bid).ip_address is None
        assert len(identity_history(session, aid)) == 2

def test_reconciliation_forms_have_scoped_vertical_resize_and_bounded_grid():
    from pathlib import Path
    from bs4 import BeautifulSoup
    root = Path(__file__).resolve().parents[1]
    page = BeautifulSoup((root / "app/templates/asset_detail.html").read_text(), "html.parser")
    forms = page.select(".asset-reconciliation form")
    assert len(forms) == 3
    assert all(form.select_one('textarea[name="rationale"]') for form in forms)
    css = (root / "app/static/site.css").read_text()
    assert ".asset-reconciliation .upload-form {min-width:0;max-width:100%;grid-template-columns:minmax(0,1fr);}" in css
    assert ".asset-reconciliation .upload-form textarea {width:100%;max-width:100%;box-sizing:border-box;resize:vertical;}" in css

def test_import_classifies_private_address_ranges_and_special_use(db_session):
    data = b"CVSS Score,CVSS Version,asset,title,severity\n8.1,3.1,10.0.0.1,Example,High\n8.1,3.1,172.16.0.1,Example,High\n8.1,3.1,192.168.0.1,Example,High\n8.1,3.1,fd00::1,Example,High\n8.1,3.1,192.0.2.13,Example,High\n8.1,3.1,2001:db8::1,Example,High\n"
    import_findings(db_session, data, "address-spaces.csv", "generic_csv")
    exposures = {asset.identity_key: asset.exposure for asset in db_session.scalars(select(Asset))}
    assert exposures == {
        "10.0.0.1": "Internal", "172.16.0.1": "Internal", "192.168.0.1": "Internal",
        "fd00::1": "Internal", "192.0.2.13": "Review required", "2001:db8::1": "Review required",
    }


def test_logical_exposure_uses_private_ip_evidence_but_preserves_conflicts(db_session):
    from app.asset_identity import logical_assets
    import_findings(db_session, b"CVSS Score,CVSS Version,asset,title,severity\n8.1,3.1,internal.example.test,Example,High\n"
                    b"8.1,3.1,10.0.0.1,Example,High\n8.1,3.1,192.0.2.13,Example,High\n8.1,3.1,8.8.8.8,Example,High\n",
                    "addresses.csv", "generic_csv")
    assets = {a.identity_key: a for a in db_session.scalars(select(Asset))}
    host, private = assets["internal.example.test"], assets["10.0.0.1"]
    actor = UserAccount(username="exposure-reviewer", name="Reviewer",
                        email="exposure@example.test", password_hash="not-used")
    db_session.add(actor)
    db_session.commit()

    def exposure():
        return next(group.exposure for group in logical_assets(db_session) if host.id in group.ids)

    assert exposure() == "Review required"
    review_identity(db_session, host.id, private.id, actor.id, "confirm", "Verified same synthetic asset.")
    assert exposure() == "Internal"
    assert host.exposure == "Review required"
    for peer in (assets["192.0.2.13"], assets["8.8.8.8"]):
        review_identity(db_session, host.id, peer.id, actor.id, "confirm", "Test contradictory or special-use evidence.")
        assert exposure() == "Review required"
        review_identity(db_session, host.id, peer.id, actor.id, "revoke", "Remove test identity relationship.")
        assert exposure() == "Internal"
    host.classification_source = "manual"
    host.classification_reason = "Explicitly classified by analyst"
    db_session.commit()
    assert exposure() == "Review required"
    review_identity(db_session, host.id, private.id, actor.id, "revoke", "Revoke synthetic identity relationship.")
    assert exposure() == "Review required"
