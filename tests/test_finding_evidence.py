"""Finding evidence is grouped for presentation, not deduplicated in storage."""
from datetime import datetime
from bs4 import BeautifulSoup
from sqlalchemy import select, func

from app.models import Finding, Observation
from app.services import create_assessment, import_findings
from test_v06_auth import web, login_as


def scan(evidence):
    return (
        "CVSS Score,CVSS Version,Host,Finding,Severity,Plugin ID,Evidence\n"
        + "".join(
            f"3.1,3.1,web.example.test,Synthetic TLS issue,Low,100,{value}\n"
            for value in evidence
        )
    ).encode()


def test_evidence_groups_preserve_assessments_batches_and_observations(web):
    client, factory = web
    with factory() as session:
        baseline = create_assessment(
            session, "Synthetic", "Baseline Scan", started_on="2026-11-01"
        )
        followup = create_assessment(
            session, "Synthetic", "Follow-up Scan", started_on="2026-11-15"
        )
        import_findings(session, scan(["TLS 1.0", "TLS 1.1"]), "followup.csv",
                        "generic_csv", followup.id)
        import_findings(session, scan(["<script>alert(1)</script>"]), "extra.csv",
                        "generic_csv", followup.id)
        # Import the older assessment last; assessment order is not upload order.
        import_findings(session, scan(["TLS 1.0", "TLS 1.1"]), "baseline.csv",
                        "generic_csv", baseline.id)
        finding_id = session.scalar(select(Finding.id))
        assert session.scalar(select(func.count()).select_from(Finding)) == 1
        assert session.scalar(select(func.count()).select_from(Observation)) == 5

    login_as(client, "admin")
    response = client.get(f"/findings/{finding_id}")
    assert response.status_code == 200
    page = BeautifulSoup(response.text, "html.parser")
    groups = page.select(".finding-evidence-panel details.evidence-assessment")
    assert len(groups) == 2
    assert "Follow-up Scan" in groups[0].summary.get_text()
    assert groups[0].has_attr("open")
    assert "Baseline Scan" in groups[1].summary.get_text()
    assert not groups[1].has_attr("open")
    assert len(groups[0].select(".evidence-batch")) == 2
    assert len(groups[1].select(".evidence-batch")) == 1
    assert len(groups[0].select(".evidence-observation")) == 3
    assert len(groups[1].select(".evidence-observation")) == 2
    observations = page.select(".evidence-observation")
    assert len({o["data-observation-id"] for o in observations}) == 5
    assert "<script>alert(1)</script>" in groups[0].get_text()
    assert not groups[0].select("script")
    headings = [h.get_text(strip=True) for h in page.select("h2")]
    assert headings.index("Technical context") < headings.index("Technical evidence")
    assert headings.index("Technical evidence") < headings.index("Governance decision")
    assert page.select_one(f'form[action="/findings/{finding_id}/assign"]')
    assert page.select_one(f'form[action="/findings/{finding_id}/decisions"]')


def test_finding_without_observations_displays_empty_evidence(web):
    client, factory = web
    with factory() as session:
        from app.models import Asset, Vulnerability
        asset = Asset(identity_key="web.example.test", display_name="Web")
        vulnerability = Vulnerability(
            source="generic_csv", external_key="synthetic", title="Example finding"
        )
        session.add_all([asset, vulnerability])
        session.flush()
        finding = Finding(fingerprint="a" * 64, asset_id=asset.id,
                          vulnerability_id=vulnerability.id, severity="Low")
        session.add(finding)
        session.commit()
        finding_id = finding.id
    login_as(client, "admin")
    response = client.get(f"/findings/{finding_id}")
    assert response.status_code == 200
    page = BeautifulSoup(response.text, "html.parser")
    panel = page.select_one(".finding-evidence-panel")
    assert "No observation records." in panel.get_text()
    assert not panel.select(".evidence-assessment")


def test_evidence_timestamps_and_compact_layout(web):
    client, factory = web
    with factory() as session:
        assessment = create_assessment(session, "Synthetic", "Timestamp check")
        import_findings(
            session,
            scan(["short-one", "short-two", "x" * 100]),
            "synthetic.csv", "generic_csv", assessment.id,
        )
        observations = session.scalars(select(Observation).order_by(Observation.id)).all()
        observations[0].detected_at = datetime(2026, 11, 16, 20, 16, 1)
        observations[1].detected_at = datetime(2026, 11, 16, 20, 16, 59)
        observations[2].detected_at = datetime(2026, 11, 17, 8, 30)
        finding_id = observations[0].finding_id
        session.commit()

    login_as(client, "admin")
    response = client.get(f"/findings/{finding_id}")
    assert response.status_code == 200
    page = BeautifulSoup(response.text, "html.parser")
    groups = page.select(".evidence-time-group")
    assert len(groups) == 2
    assert len(groups[0].select(".evidence-time")) == 1
    assert "17 Nov 2026, 08:30" in groups[0].get_text()
    assert groups[0].select_one(".evidence-observation.evidence-wide")
    assert len(groups[1].select(".evidence-time")) == 1
    assert "16 Nov 2026, 20:16" in groups[1].get_text()
    assert len(groups[1].select(".evidence-observation")) == 2
    assert not groups[1].select(".evidence-wide")
    assert "20:16:01" in str(groups[1])
    assert "20:16:59" in str(groups[1])
    stylesheet = page.select_one('link[rel="stylesheet"][href^="/static/site.css?v="]')
    assert stylesheet is not None
    assert len(stylesheet["href"].split("?v=")[1]) == 12
