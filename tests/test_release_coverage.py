"""Release acceptance tests: input boundaries, legacy formats and workflow error paths."""
import csv
import io
import json
from datetime import datetime
from urllib.parse import unquote_plus

import httpx
import pytest
from sqlalchemy import select, func

from app import importers, source_adapters, servicenow
from app.importers import ImportValidationError, parse_source
from app.models import Assessment, Asset, Finding, ImportBatch, Owner, ServiceNowGroupMapping, UserAccount
from app.services import create_assessment, import_findings
from app.workflows import (assign_assets, create_team, edit_asset, effective_owner,
                           team_from_selection, update_team, record_authenticated_decision)
from app.connectors import ConnectorError
from test_v06_auth import web, login_as


def encoded(value):
    return json.dumps(value).encode()


def csv_bytes(*rows):
    stream = io.StringIO()
    csv.writer(stream).writerows(rows)
    return stream.getvalue().encode()


@pytest.mark.parametrize("data, message", [
    (b"", "CSV file is empty"),
    (b"\xef\xbb\xbf", "CSV header row is missing"),
    (b"asset,title,severity,cvss_score\nweb.example.test,,Low,3.1", "Title is required"),
    (b"asset,title,severity,cvss_score\n" + b"x"*291 + b",Issue,Low,3.1", "Asset identifier is too long"),
    (b"asset,title,severity,cvss_score\nweb.example.test," + b"x"*301 + b",Low,3.1", "Title exceeds"),
    (b"asset,title,severity,cvss_score\n,,,", "CSV contains no findings"),
    (b"x"*(2*1024*1024+1), "exceeds 2 MiB"),
])
def test_csv_rejects_bad_inputs_atomically(db_session, data, message):
    with pytest.raises(ImportValidationError, match=message):
        import_findings(db_session, data, "bad.csv", "generic_csv")
    assert db_session.scalar(select(func.count()).select_from(ImportBatch)) == 0
    assert db_session.scalar(select(func.count()).select_from(Finding)) == 0


def test_csv_supported_source_and_record_limit(monkeypatch):
    with pytest.raises(ImportValidationError, match="Unsupported"):
        importers.parse_csv(b"x", "unknown")
    with pytest.raises(ImportValidationError, match="Unsupported"):
        parse_source(b"x", "unknown")
    monkeypatch.setattr(importers, "MAX_ROWS", 1)
    data = b"asset,title,severity,cvss_score\na.test,Issue,Low,3.1\nb.test,Issue,Low,3.1"
    with pytest.raises(ImportValidationError, match="maximum 1"):
        parse_source(data, "generic_csv")


@pytest.mark.parametrize("data, message", [
    (b"", "empty"),
    (b"\xff", "UTF-8"),
    (b"\n ", "No Nuclei findings"),
    (b"[]", "record must be"),
    (encoded({"template-id":"id", "info":"bad"}), "info must be"),
    (encoded({"host":"example.test"}), "template-id is required"),
    (encoded({"template-id":"id", "host":"https:///no-host"}), "Invalid target"),
    (encoded({"template-id":"id", "host":"https://user:pass@example.test"}), "Invalid target"),
    (encoded({"template-id":"id", "host":"https://example.test:0"}), "Invalid target"),
])
def test_nuclei_rejects_invalid_records(data, message):
    with pytest.raises(ImportValidationError, match=message):
        parse_source(data, "nuclei_jsonl")


def test_nuclei_udp_and_optional_classification(monkeypatch):
    row = {"template-id":"udp-test", "host":"udp://192.0.2.10:53",
           "type":"udp", "info":{"classification":"not a mapping"}}
    records = parse_source(b"\n" + encoded(row), "nuclei_jsonl")
    assert len(records) == 1
    assert records[0].asset == "192.0.2.10"
    assert records[0].location == "53/udp"
    assert records[0].scoring.score is None
    monkeypatch.setattr(importers, "MAX_ROWS", 1)
    with pytest.raises(ImportValidationError, match="exceeds"):
        parse_source(encoded(row) + b"\n" + encoded(row), "nuclei_jsonl")


def legacy_plex(**kwargs):
    return dict(title="Synthetic finding", severity="Low", cvss_score=3.1,
                report_id="report", flaw_id="flaw", description="Description",
                **kwargs)


def test_documented_plextrac_json_mapping_and_list():
    # Exercise the older public finding-object parser independently of PTRAC dispatch.
    item = legacy_plex(affected_assets={"a":{"asset":"WEB.TEST.", "locationUrl":"/admin",
                         "assignedTo":"Team", "evidence":{"proof":"synthetic"}}},
                       common_identifiers={"CVE":[{"name":"CVE-2024-1234"}]},
                       recommendations="Remediate")
    record, = importers.parse_plextrac_json(encoded({"findings":[item]}))
    assert (record.asset, record.plugin_id, record.path, record.owner) == ("web.test","report:flaw","/admin","Team")
    assert record.cve == "CVE-2024-1234"
    assert record.scoring.score == 3.1
    assert json.loads(record.evidence) == {"proof":"synthetic"}
    item["affected_assets"] = [{"hostname":"other.test"}]
    assert importers.parse_plextrac_json(encoded([item]))[0].asset == "other.test"


@pytest.mark.parametrize("data, message", [
    (b"", "empty"),
    (b"not json", "Invalid UTF-8 JSON"),
    (b"{}", "requires a findings array"),
    (b"[1]", "expected an object"),
    (b"[{}]", "title is required"),
    (encoded([legacy_plex(affected_assets="bad")]), "mapping or list"),
    (encoded([legacy_plex(affected_assets=[])]), "no affected assets"),
    (encoded([legacy_plex(affected_assets=[1])]), "invalid affected asset"),
    (encoded([legacy_plex(affected_assets=[{}])]), "identifier missing"),
    (encoded([legacy_plex(affected_assets=[{"asset":"x"*291}])]), "too long"),
    (b"[]", "No PlexTrac"),
])
def test_documented_plextrac_json_validation(data, message):
    with pytest.raises(ImportValidationError, match=message):
        importers.parse_plextrac_json(data)


def test_documented_plextrac_json_record_limit(monkeypatch):
    monkeypatch.setattr(importers, "MAX_ROWS", 1)
    item = legacy_plex(affected_assets=[{"asset":"a.test"},{"asset":"b.test"}])
    with pytest.raises(ImportValidationError, match="exceeds"):
        importers.parse_plextrac_json(encoded([item]))


@pytest.mark.parametrize("source,data,message", [
    ("plextrac_json", b"", "empty"),
    ("plextrac_json", b"\xff", "UTF-8"),
    ("plextrac_json", b"{", "Invalid PlexTrac JSON"),
    ("plextrac_json", b"42", "requires flaws_array"),
    ("plextrac_json", b"[{}]", "missing title"),
    ("plextrac_json", b"[]", "No PlexTrac records"),
    ("plextrac_json", encoded([legacy_plex(affected_assets=["https:///bad"])]), "Malformed affected-asset URL"),
    ("plextrac_json", encoded([legacy_plex(affected_assets=["https://a.test:99999"])]), "Invalid affected-asset port"),
    ("plextrac_json", encoded([legacy_plex(affected_assets=[{"asset":"a.test","ports":"bad"}])]), "Invalid PlexTrac port collection"),
    ("plextrac_json", encoded([legacy_plex(affected_assets=[{"asset":"a.test","ports":[{}]}])]), "Invalid PlexTrac port entry"),
    ("sec1_csv", b"bad", "expected at least 9"),
    ("sec1_csv", b"\n", "No Sec-1"),
    ("old_sec1_csv", b"bad", "expected at least 8"),
    ("old_sec1_csv", b"\n", "No legacy"),
    ("tenable_json", b"{", "Invalid Tenable JSON"),
    ("tenable_json", b"{}", "requires a vulnerability array"),
    ("tenable_json", b"[[]]", "expected object"),
    ("tenable_json", b'[{"plugin":"bad"}]', "invalid nested fields"),
    ("tenable_json", b"[{}]", "plugin ID is required"),
    ("tenable_json", b'[{"plugin":{"id":1}}]', "missing asset identity"),
    ("tenable_json", b"[]", "no applicable findings"),
    ("nessus_html", b"<p>No report</p>", "No Nessus vulnerability sections"),
    ("nessus_html", b'<div class="section-wrapper"></div>', "Cannot determine report host"),
    ("nessus_html", b'<div class="table-wrapper details">IP: 192.0.2.1</div><div>Report summary</div><div class="section-wrapper"></div>', "No Nessus vulnerability records"),
])
def test_source_dispatch_rejects_malformed_reports(source,data,message):
    with pytest.raises(ImportValidationError, match=message):
        parse_source(data, source)


def test_ptrac_fallbacks_preserve_only_valid_assets():
    item = legacy_plex(fields={"merged_assets":{"value":"999.999.999.999 (tcp 80), 192.0.2.1 (tcp 443), 192.0.2.2"}})
    records = parse_source(encoded([item]), "plextrac_json")
    assert {(r.asset,r.port) for r in records} == {("192.0.2.1","443"),("192.0.2.2","")}
    item = dict(title="Fallback", severity="Low", cvss_score=3.1,
                description="Invalid 999.999.999.999; valid 192.0.2.3 twice 192.0.2.3")
    assert [r.asset for r in parse_source(encoded([item]),"plextrac_json")] == ["192.0.2.3"]
    item["description"] = "Android application configuration"
    assert parse_source(encoded([item]),"plextrac_json")[0].asset == "android application"
    item["affected_assets"] = [42, {"asset":"a.test", "ports":{"number":443,"protocol":"tcp"}}]
    record, = parse_source(encoded([item]),"plextrac_json")
    assert record.location == "443/tcp"


def test_legacy_consultant_rows_and_tenable_wrappers(monkeypatch):
    header = ["id","Finding name","x","x","risk","description","fix","assets"]
    row = ["1","Issue","x","x","Low/3.1","Description","Fix","a.test, ,b.test","3.1","3.1"]
    records = parse_source(csv_bytes([],header,row),"old_sec1_csv")
    assert [r.asset for r in records] == ["a.test","b.test"]
    assert all(r.scoring.score == 3.1 for r in records)
    monkeypatch.setattr(source_adapters,"MAX_ROWS",1)
    with pytest.raises(ImportValidationError,match="exceeds"):
        parse_source(csv_bytes(row),"old_sec1_csv")
    modern = ["Issue","x","x","Low","x","a.test, ,b.test","Description","Fix","Other","proof","3.1","3.1"]
    with pytest.raises(ImportValidationError,match="exceeds"):
        parse_source(csv_bytes([],["Title"]+["x"]*8,modern),"sec1_csv")
    item = {"plugin":{"id":1,"cvss3_base_score":3.1},"asset":{"ipv4":"192.0.2.1"},"severity":1}
    record, = parse_source(encoded({"vulnerabilities":[[item]]}),"tenable_json")
    assert record.severity == "Low"
    with pytest.raises(ImportValidationError,match="exceeds"):
        parse_source(encoded([item,item]),"tenable_json")


def test_workflow_validation_preserves_existing_team(db_session):
    team = create_team(db_session,"Operations","ops@example.test")
    for name,email,message in [("x","","Team name"),("Another","invalid","valid email"),("operations","","already exists")]:
        with pytest.raises(ValueError,match=message):
            create_team(db_session,name,email)
    with pytest.raises(ValueError,match="Select a team"):
        team_from_selection(db_session,"bad")
    with pytest.raises(ValueError,match="Unknown team"):
        team_from_selection(db_session,"99999")
    for ident,name,email,message in [(99999,"Other","","Team not found"),(team.id,"x","","Team name"),(team.id,"Valid","bad","valid email")]:
        with pytest.raises(ValueError,match=message):
            update_team(db_session,ident,name,email)
    other = create_team(db_session,"Security")
    with pytest.raises(ValueError,match="already exists"):
        update_team(db_session,other.id,"OPERATIONS")
    assert db_session.get(Owner,team.id).name == "Operations"
    assert db_session.get(Owner,other.id).name == "Security"


def test_bulk_stakeholders_do_not_assign_findings(db_session):
    team = create_team(db_session,"Operations")
    import_findings(db_session,b"asset,title,severity,cvss_score\na.test,Issue,Low,3.1","test.csv","generic_csv")
    asset = db_session.scalar(select(Asset))
    finding = db_session.scalar(select(Finding))
    with pytest.raises(ValueError,match="Select 1"):
        assign_assets(db_session,[],str(team.id))
    with pytest.raises(ValueError,match="Select a stakeholder"):
        assign_assets(db_session,[asset.id],"")
    with pytest.raises(ValueError,match="Unknown asset"):
        assign_assets(db_session,[99999],str(team.id))
    assert assign_assets(db_session,[asset.id],str(team.id)) == 1
    assert assign_assets(db_session,[asset.id],str(team.id)) == 1
    db_session.refresh(asset)
    assert len(asset.memberships) == 1
    assert effective_owner(finding) is None
    with pytest.raises(ValueError,match="valid DNS"):
        edit_asset(db_session,asset.id,"Host","Internal",[],hostname="invalid host")
    db_session.rollback()
    with pytest.raises(ValueError,match="valid IPv4"):
        edit_asset(db_session,asset.id,"Host","Internal",[],ip_address="not an IP")
    db_session.rollback()
    assert db_session.get(Asset,asset.id).display_name == "a.test"


def test_assessment_and_import_http_validation(web):
    client,factory = web
    token = login_as(client,"admin")
    missing = client.post("/assessments",data={"csrf_token":token,"engagement_name":"","assessment_name":"Bad"},follow_redirects=False)
    assert missing.status_code == 422
    bad = client.post("/assessments",data={"csrf_token":token,"engagement_name":"Demo","assessment_name":"Bad","methodology":"Unsupported methodology"},follow_redirects=False)
    assert bad.status_code == 303 and "error=" in bad.headers["location"]
    assert client.get("/assessments/99999").status_code == 404
    assert client.get("/assets/99999").status_code == 404
    with factory() as s:
        assessment = create_assessment(s,"Demo","Review")
        ident = assessment.id
        import_findings(s,b"asset,title,severity,cvss_score\na.test,Example issue,Low,3.1","example.csv","generic_csv",assessment_id=ident)
    response = client.get(f"/assessments/{ident}")
    assert response.status_code == 200 and "Example issue" in response.text and "example.csv" in response.text
    for filename,payload,expected in [("bad.exe",b"data","corresponding file type"),("bad.csv",b"bad","CSV must include")]:
        response = client.post("/imports",data={"csrf_token":token,"source":"generic_csv","assessment_id":ident},files={"uploaded":(filename,payload)},follow_redirects=True)
        assert response.status_code == 200 and expected in response.text
    with factory() as s:
        assert s.scalar(select(func.count()).select_from(ImportBatch)) == 1


def test_team_forms_and_scoped_routing_validation(web):
    client,factory = web
    token = login_as(client,"admin")
    def post(path,**values):
        r = client.post(path,data=dict(csrf_token=token,**values),follow_redirects=False)
        assert r.status_code == 303
        return unquote_plus(r.headers["location"])
    assert "error=" in post("/ownership/teams",name="A",email="")
    assert "Remediation team created" in post("/ownership/teams",name="Operations",email="ops@example.test")
    with factory() as s:
        team = s.scalar(select(Owner).where(Owner.name=="Operations"))
        ident = team.id
    assert "error=" in post(f"/ownership/teams/{ident}",name="Operations updated",email="")
    assert "Remediation team updated" in post(f"/ownership/teams/{ident}",name="Operations updated",email="updated@example.test")
    assert "error=" in post("/ownership/teams/99999",name="Unknown",email="unknown@example.test")
    with factory() as s:
        updated = s.get(Owner, ident)
        assert (updated.name, updated.email) == ("Operations updated", "updated@example.test")
    for scope,pattern in [("bad","x"),("team","99999"),("hostname","["),("cidr","bad")]:
        assert "error=" in post("/ownership/routing/apply-scoped",scope=scope,pattern=pattern)
    assert "error=" in post("/assets/assign",owner_id=str(ident))
    assert "error=" in post("/findings/99999/assign",owner_id=str(ident))


def test_servicenow_group_updates_and_invalid_remote_responses(db_session,monkeypatch):
    team = create_team(db_session,"Operations")
    sys_id = "a"*32
    other_id = "b"*32
    servicenow.configure_group(db_session,team.id,sys_id,"Original","a@example.test",instance_url="https://old.example.test")
    servicenow.configure_group(db_session,team.id,other_id,"Updated","b@example.test",instance_url="https://new.example.test")
    row = db_session.get(ServiceNowGroupMapping,team.id)
    assert (row.group_sys_id,row.group_name,row.instance_url) == (other_id,"Updated","https://new.example.test")
    assert servicenow.describe_state({"value":"2"}) == "In Progress"
    monkeypatch.setattr(servicenow,"read_servicenow_credentials",lambda *a: {"instance_url":"https://new.example.test","username":"test","password":"synthetic"})
    cases = [(401,{},"rejected"),(200,{},"invalid group directory"),(200,{"result":[{"active":True,"sys_id":"bad","name":"Invalid"}]},"")]
    for status,payload,message in cases:
        with httpx.Client(base_url="https://new.example.test",transport=httpx.MockTransport(lambda r: httpx.Response(status,json=payload))) as client:
            if message:
                with pytest.raises(ConnectorError,match=message):
                    servicenow.search_groups(db_session,1,"Operations",client=client)
            else:
                assert servicenow.search_groups(db_session,1,"Operations",client=client) == []
    for status,payload,message in [(403,{},"rejected"),(200,[],"Invalid ServiceNow"),(200,{"result":{"sys_id":other_id,"active":True,"name":"Other"}},"could not be verified"),(200,{"result":{"sys_id":sys_id,"active":True,"name":""}},"no name")]:
        with httpx.Client(base_url="https://new.example.test",transport=httpx.MockTransport(lambda r: httpx.Response(status,json=payload))) as client:
            with pytest.raises(ConnectorError,match=message):
                servicenow.select_group(db_session,1,team.id,sys_id,client=client)
    def unavailable(request):
        raise httpx.ConnectError("synthetic outage",request=request)
    with httpx.Client(base_url="https://new.example.test",transport=httpx.MockTransport(unavailable)) as client:
        with pytest.raises(ConnectorError,match="unavailable"):
            servicenow.search_groups(db_session,1,"Operations",client=client)
        with pytest.raises(ConnectorError,match="lookup failed"):
            servicenow.select_group(db_session,1,team.id,sys_id,client=client)
    assert db_session.get(ServiceNowGroupMapping,team.id).group_sys_id == other_id
