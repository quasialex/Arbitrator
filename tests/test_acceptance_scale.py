"""NFR-04: import 1,000 instances and inspect real paginated HTTP results."""
from bs4 import BeautifulSoup
from sqlalchemy import func, select

from app.models import Finding, Observation
from app.services import create_assessment, import_findings
from scripts.benchmark_correlation import generate_fixtures
from test_v06_auth import web, login_as


def test_thousand_findings_paginated_register(web):
    client, factory = web
    left, right, _ = generate_fixtures(1000)
    with factory() as db:
        assessment = create_assessment(db, "Scale acceptance", "Baseline")
        first = import_findings(db, left, "left.csv", "generic_csv", assessment.id)
        second = import_findings(db, right, "right.csv", "nessus_csv", assessment.id)
        assert first.findings_created + second.findings_created == 1000
        assert db.scalar(select(func.count()).select_from(Finding)) == 1000
        assert db.scalar(select(func.count()).select_from(Observation)) == 1000
        ids = db.scalars(select(Finding.id).order_by(Finding.id)).all()
    login_as(client, "admin")
    # Verify both boundaries and a middle page against persisted IDs.
    for page in (1, 50, 100):
        response = client.get(f"/findings?sort=id&direction=asc&page_size=10&page_num={page}")
        assert response.status_code == 200
        assert f"1000 matching findings · page {page} of 100" in response.text
        links = BeautifulSoup(response.text, "html.parser").select("tbody a.table-primary")
        assert [int(link["href"].rsplit("/", 1)[-1]) for link in links] == ids[(page-1)*10:page*10]
    response = client.get("/findings?q=plugin:a-0000")
    assert response.status_code == 200
    assert "1 matching findings" in response.text
    assert len(BeautifulSoup(response.text, "html.parser").select("tbody a.table-primary")) == 1
