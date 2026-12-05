"""Dashboard counts and drill-down views must describe the same data."""
from datetime import date, timedelta

from bs4 import BeautifulSoup
from sqlalchemy import select

from app.asset_identity import review_identity
from app.governance_tasks import create_work_item
from app.models import Asset, Finding, UserAccount
from app.services import create_assessment, import_findings
from app.workflows import assign_finding, create_team, record_authenticated_decision
from test_v06_auth import web, login_as


def soup(client, path):
    response = client.get(path)
    assert response.status_code == 200
    return BeautifulSoup(response.text, "html.parser")


def metric(page, label):
    for element in page.select(".metric"):
        heading = element.select_one(".metric-label")
        if heading and heading.get_text(strip=True) == label:
            return int(element.select_one(".metric-value").get_text(strip=True))
    raise AssertionError(f"Metric not found: {label}")


def seed(factory):
    with factory() as db:
        assessment = create_assessment(db, "Dashboard lab", "Baseline")
        data = (b"CVSS Score,CVSS Version,asset,title,severity\n8.1,3.1,web.example.test,Weak TLS,High\n"
                b"5.3,3.1,192.0.2.10,Weak header,Medium\n"
                b"9.8,3.1,db.example.test,Outdated database,Critical\n")
        import_findings(db, data, "baseline.csv", "generic_csv", assessment.id)
        followup = create_assessment(db, "Dashboard lab", "Follow-up")
        import_findings(db, data, "followup.csv", "generic_csv", followup.id)
        users = {u.username: u.id for u in db.scalars(select(UserAccount))}
        assets = {a.identity_key: a.id for a in db.scalars(select(Asset))}
        findings = {f.vulnerability.title: f.id for f in db.scalars(select(Finding))}
        return users, assets, findings


def test_logical_assets_change_without_changing_finding_or_observation_counts(web):
    client, factory = web
    users, assets, _ = seed(factory)
    login_as(client, "admin")
    initial = soup(client, "/")
    assert metric(initial, "LOGICAL ASSETS") == 3
    assert metric(initial, "TRACKED FINDINGS") == 3
    assert metric(initial, "OBSERVATIONS") == 6
    with factory() as db:
        review_identity(db, assets["web.example.test"], assets["192.0.2.10"],
                        users["admin"], "confirm", "Verified synthetic inventory mapping.")
    page = soup(client, "/")
    assert metric(page, "LOGICAL ASSETS") == 2
    assert "3 retained source records" in page.get_text()
    assert len(soup(client, "/assets").select("tr.logical-asset-row")) == 2
    assert metric(page, "TRACKED FINDINGS") == 3
    assert metric(page, "OBSERVATIONS") == 6
    with factory() as db:
        review_identity(db, assets["web.example.test"], assets["192.0.2.10"],
                        users["admin"], "revoke", "Corrected synthetic inventory mapping.")
    assert metric(soup(client, "/"), "LOGICAL ASSETS") == 3
    assert len(soup(client, "/assets").select("tr.logical-asset-row")) == 3


def test_decision_events_current_outcomes_and_review_queue(web):
    client, factory = web
    users, _, findings = seed(factory)
    with factory() as db:
        team = create_team(db, "Platform")
        for title in ("Weak TLS", "Weak header"):
            assign_finding(db, findings[title], str(team.id))
        record_authenticated_decision(db, findings["Weak TLS"], "accept_risk",
            users["approver"], "Documented risk acceptance.", date.today().isoformat())
        record_authenticated_decision(db, findings["Weak TLS"], "request_remediation",
            users["approver"], "Supersede with remediation request.")
        record_authenticated_decision(db, findings["Weak header"], "defer",
            users["approver"], "Documented deferral decision.", date.today().isoformat())
    login_as(client, "admin")
    page = soup(client, "/")
    assert metric(page, "GOVERNANCE ACTIONS") == 3
    history = soup(client, "/governance/actions")
    assert "3 decision events" in history.get_text()
    assert len(history.select("tr[data-decision-id]")) == 3
    assert len({a["href"] for a in history.select("tbody a.table-primary")}) == 2
    assert "Documented risk acceptance." in history.get_text()
    assert "Supersede with remediation request." in history.get_text()
    assert metric(page, "FINDINGS WITH DECISIONS") == 2
    assert metric(page, "REVIEWS DUE") == 1
    assert metric(page, "UNASSIGNED FINDINGS") == 1
    assert metric(page, "PENDING GOVERNANCE TRIAGE") == 0
    states = {tag["data-outcome"]: int(tag.get_text(strip=True)) for tag in page.select("[data-outcome]")}
    assert states == {"pending_triage": 1, "remediation_requested": 1, "escalated": 0,
                      "risk_accepted": 0, "deferred": 1}
    assert sum(states.values()) == metric(page, "TRACKED FINDINGS")
    register = soup(client, "/governance")
    tiles = register.select(".governance-register-summary a.dashboard-tile.metric-link")
    assert len(tiles) == 4
    for card, label, value, bucket in zip(tiles,
            ("UNASSIGNED FINDINGS", "PENDING TRIAGE", "FINDINGS WITH DECISIONS", "REVIEWS DUE"),
            (1, 0, 2, 1), ("unassigned", "pending", "decided", "review_due")):
        children = card.find_all("div", recursive=False)
        assert len(children) == 3
        assert all(cls in child["class"] for child, cls in zip(children,
                   ("metric-label", "metric-value", "metric-note")))
        assert children[0].get_text(strip=True) == label
        assert int(children[1].get_text(strip=True)) == value
        assert card["href"] == "/governance?bucket=" + bucket
        assert len(soup(client, card["href"]).select("tbody a.table-primary")) == value
    assert "1 matches" in soup(client, "/governance?bucket=review_due").get_text()
    assert "2 matches" in soup(client, "/governance?bucket=decided").get_text()
    assert "0 matches" in soup(client, "/governance?bucket=pending").get_text()
    for severity, expected in [("High", 1), ("Medium", 1), ("Critical", 1), ("Low", 0), ("Informational", 0)]:
        row = page.select_one(f'a.severity-row[href="/findings?severity={severity}"]')
        assert int(row.select_one("strong").get_text(strip=True)) == expected
        assert len(soup(client, f"/findings?severity={severity}").select("tbody a.table-primary")) == expected


def test_dashboard_work_counters_match_manager_and_assignee_queues(web):
    client, factory = web
    users, _, findings = seed(factory)
    with factory() as db:
        for assignee in ("admin", "approver"):
            create_work_item(db, finding_id=findings["Weak TLS"], kind="risk_approval",
                title=f"Review by {assignee}", description="Synthetic approval request.",
                assignee_user_id=users[assignee], assignee_role_id=None,
                due_date=(date.today()-timedelta(days=1)).isoformat(), created_by_id=users["admin"])
    for username, expected in (("admin", [1, 2, 2, 2]), ("approver", [1, 1, 1, 1]), ("viewer", [0, 0, 0, 0])):
        login_as(client, username)
        page = soup(client, "/")
        cards = page.select(".dashboard-queue-metrics .dashboard-tile")
        assert [int(card.select_one(".metric-value").get_text(strip=True)) for card in cards] == expected
        for card, count in zip(cards, expected):
            assert f"{count} items" in soup(client, card["href"]).get_text()
        if username == "admin":
            assert "AWAITING APPROVAL" in page.get_text()
            assert "OVERDUE" in page.get_text()


def test_empty_dashboard_has_zero_counts(web):
    client, _ = web
    login_as(client, "admin")
    page = soup(client, "/")
    for label in ("LOGICAL ASSETS", "TRACKED FINDINGS", "OBSERVATIONS", "GOVERNANCE ACTIONS",
                  "FINDINGS WITH DECISIONS", "REVIEWS DUE"):
        assert metric(page, label) == 0
    assert all(int(tag.get_text(strip=True)) == 0 for tag in page.select("[data-outcome]"))

def test_dashboard_outcomes_are_inside_main_content_not_breadcrumb(web):
    client, _ = web
    login_as(client, "admin")
    page = soup(client, "/")
    panels = page.select('section[aria-labelledby="dashboard-outcomes-title"]')
    assert len(panels) == 1
    assert page.select_one('main.content section[aria-labelledby="dashboard-outcomes-title"]') == panels[0]
    assert not page.select("header.topbar .panel, header.topbar .metric-grid")
    assert page.select_one(".breadcrumb strong").get_text(strip=True) == "OVERVIEW"
    assert len(panels[0].select("[data-outcome]")) == 5
    html = str(page.select_one("main.content"))
    assert html.index('id="dashboard-outcomes-title"') < html.index('id="dashboard-work-title"') < html.index("Findings by severity")

def test_shared_forms_constrain_textarea_width_and_keep_paired_fields_bounded():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    css = (root / "app/static/site.css").read_text()
    assert "textarea {resize:vertical;max-width:100%;box-sizing:border-box;}" in css
    assert ".upload-form{display:grid;grid-template-columns:minmax(0,1fr);min-width:0;max-width:100%;" in css
    assert ".upload-form > * {min-width:0;max-width:100%;}" in css
    assert ".form-pair{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));min-width:0;" in css
    assert ".form-pair>div{display:grid;min-width:0;" in css
    assert ".upload-form textarea {width:100%;}" in css
    expected = {
        "assessments.html": "scope",
        "finding_detail.html": "rationale",
        "imports.html": "tag_filters",
        "work_item_new.html": "description",
        "work_item_detail.html": "rationale",
        "asset_detail.html": "rationale",
    }
    for name, field in expected.items():
        page = BeautifulSoup((root / "app/templates" / name).read_text(), "html.parser")
        assert page.select_one(f'form.upload-form textarea[name="{field}"]'), name
    # The canonical access-role forms use a bounded single-line description.
    for name in ("admin_roles.html", "admin_role_edit.html"):
        page = BeautifulSoup((root / "app/templates" / name).read_text(), "html.parser")
        assert page.select_one('form.upload-form input[name="description"][maxlength="350"]'), name
    # Catch any new page that bypasses the shared form containment.
    for path in (root / "app/templates").glob("*.html"):
        page = BeautifulSoup(path.read_text(), "html.parser")
        for textarea in page.select("textarea"):
            form = textarea.find_parent("form")
            assert form is not None and "upload-form" in form.get("class", []), path.name


def test_governance_default_all_and_both_summaries_share_authorized_scope(web):
    from app.auth import PERMISSIONS
    from app.governance_tasks import update_work_item
    client, factory = web
    users, _, findings = seed(factory)
    with factory() as db:
        records = [
            ("Assigned admin review", "remediation_review", "admin", "admin", 3),
            ("Analyst submitted risk", "risk_approval", None, "analyst", 4),
            ("Overdue shared escalation", "escalation", None, "admin", -1),
            ("Assigned analyst escalation", "escalation", "analyst", "admin", 5),
            ("Historical completed review", "remediation_review", None, "admin", -2),
        ]
        for title, kind, assignee, creator, days in records:
            item = create_work_item(db, finding_id=findings["Weak TLS"], kind=kind,
                title=title, description="Synthetic work request.",
                assignee_user_id=users[assignee] if assignee else None, assignee_role_id=None,
                due_date=(date.today()+timedelta(days=days)).isoformat(), created_by_id=users[creator])
            if title == "Historical completed review":
                update_work_item(db, item_id=item.id, actor_id=users["admin"], permissions=set(PERMISSIONS),
                                 status="completed", rationale="Synthetic review completed.")

    expectations = [
        ("admin", [1, 4, 1, 1], {r[0] for r in records}),
        ("analyst", [1, 2, 1, 0], {"Analyst submitted risk", "Assigned analyst escalation"}),
        ("approver", [0, 0, 0, 0], set()),
        ("viewer", [0, 0, 0, 0], set()),
    ]
    for username, expected, titles in expectations:
        login_as(client, username)
        overview = soup(client, "/")
        queue = soup(client, "/work-items")
        assert queue.select_one(".tab-links .chosen").get_text(strip=True) == "All"
        assert {a.get_text(strip=True) for a in queue.select("tbody a.table-primary")} == titles
        assert {a.get_text(strip=True) for a in soup(client, "/work-items?bucket=all").select("tbody a.table-primary")} == titles
        header_link = overview.select_one(".dashboard-queue-header a")
        assert header_link["href"] == "/work-items"
        assert overview.select_one('a.nav-link[href="/work-items"]').get_text(strip=True) == "Governance work"
        assert overview.select_one('a.nav-link[href="/governance"]').get_text(strip=True) == "Governance register"
        dashboard_cards = overview.select(".dashboard-queue-metrics .dashboard-tile")
        queue_cards = queue.select(".work-queue-summary a.dashboard-tile.metric-link")
        for card in queue_cards:
            children = card.find_all("div", recursive=False)
            assert len(children) == 2
            assert "metric-value" in children[0]["class"]
            assert "metric-label" in children[1]["class"]
        expected_links = ["/work-items?bucket=" + bucket for bucket in ("mine", "pending", "approvals", "overdue")]
        assert [card["href"] for card in dashboard_cards] == [card["href"] for card in queue_cards] == expected_links
        assert [int(card.select_one(".metric-value").get_text(strip=True)) for card in dashboard_cards] == expected
        assert [int(card.select_one(".metric-value").get_text(strip=True)) for card in queue_cards] == expected
        for href, count in zip(expected_links, expected):
            assert len(soup(client, href).select("tbody a.table-primary")) == count
        if username == "admin":
            register = soup(client, "/governance")
            assert register.select_one("h1").get_text(strip=True) == "Governance register"
            assert len(register.select("tbody a.table-primary")) == 3
            assert len(queue.select("tbody a.table-primary")) == 5


def test_all_overview_statistics_use_identical_full_card_links(web):
    client, factory = web
    seed(factory)
    login_as(client, "admin")
    overview = soup(client, "/")
    cards = overview.select(".dashboard-tile")
    assert len(cards) == 17  # eight summary, five outcomes, four work counters
    assert len(overview.select("a.dashboard-tile.metric.metric-link")) == len(cards)
    assert not overview.select(".metric-number-link")
    for card in cards:
        children = [child for child in card.find_all("div", recursive=False)]
        is_summary = "dashboard-summary-grid" in card.parent.get("class", [])
        expected = ["metric-label", "metric-value", "metric-note"] if is_summary else ["metric-value", "metric-label"]
        assert len(children) == len(expected)
        assert all(cls in child["class"] for child, cls in zip(children, expected))
        assert card.select_one(".metric-label")
        assert card.select_one(".metric-value")
        assert not card.select("a")
        assert client.get(card["href"]).status_code == 200
    actions = next(card for card in cards if card.select_one(".metric-label").get_text(strip=True) == "GOVERNANCE ACTIONS")
    assert actions["href"] == "/governance/actions"
    assert "No governance decisions recorded." in soup(client, actions["href"]).get_text()


def test_governance_history_permission_and_tile_link(web):
    from app.auth import create_user
    from app.models import AccessRole, RolePermission
    client, factory = web
    with factory() as db:
        role = AccessRole(name="Dashboard only", description="Restricted test account")
        role.permissions = [RolePermission(permission="dashboard.read")]
        db.add(role)
        db.flush()
        create_user(db, "dashboardonly", "Dashboard reader", "dashboard@example.test",
                    "restricted-test-password", [role.id])
    assert client.get("/governance/actions", follow_redirects=False).status_code == 303
    assert client.post("/login", data={"username":"dashboardonly", "password":"restricted-test-password"},
                       follow_redirects=False).status_code == 303
    assert client.get("/governance/actions").status_code == 403
    page = soup(client, "/")
    tile = next(card for card in page.select(".dashboard-tile")
                if card.select_one(".metric-label").get_text(strip=True) == "GOVERNANCE ACTIONS")
    assert tile.name == "div" and not tile.has_attr("href")
    login_as(client, "viewer")
    assert client.get("/governance/actions").status_code == 200
