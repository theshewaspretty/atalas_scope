"""End-to-end API tests: auth/RBAC, agent enrollment + signed collection, vulnerability workflow, reports."""
import gzip
import io
import json
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.security import agent_signature, sha256_hex

from .conftest import make_payload

ADMIN = {"username": "admin", "password": "Test-Admin-Pass-1!"}


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def admin(client):
    r = client.post("/api/v1/auth/login", json=ADMIN)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def signed(client, cred, method, path, body: bytes, *, nonce=None, ts=None, tamper=False, headers=None):
    ts = ts or str(int(time.time()))
    nonce = nonce or uuid.uuid4().hex
    sig = agent_signature(cred["secret"], method, path, ts, nonce, sha256_hex(body))
    h = {"X-Agent-Id": cred["agent_id"], "X-Agent-Timestamp": ts, "X-Agent-Nonce": nonce, "X-Agent-Signature": sig,
         "Content-Type": "application/json", **(headers or {})}
    if tamper:
        body = body.replace(b"api-web01", b"evil-web01")
    return client.request(method, path, content=body, headers=h)


def wait_sync(client, admin, source, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        last = client.get("/api/v1/vulns/sync/status", headers=admin).json()["sources"][source]["last"]
        if last and last["status"] != "running":
            return last
        time.sleep(0.2)
    raise AssertionError(f"sync {source} did not finish")


def test_auth_and_rbac(client, admin):
    assert client.get("/api/v1/tables/servers").status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    assert client.get("/api/v1/auth/me", headers=admin).json()["role"] == "admin"

    # weak password rejected, viewer cannot change anything or read admin-only tables
    weak = {"username": "viewer1", "password": "short", "role": "viewer"}
    assert client.post("/api/v1/admin/users", json=weak, headers=admin).status_code == 400
    ok = {"username": "viewer1", "password": "Viewer-Pass-123!", "role": "viewer"}
    assert client.post("/api/v1/admin/users", json=ok, headers=admin).status_code == 200
    tok = client.post("/api/v1/auth/login", json={"username": "viewer1", "password": "Viewer-Pass-123!"}).json()
    viewer = {"Authorization": f"Bearer {tok['access_token']}"}
    assert tok["user"]["must_change_password"] is True
    assert client.get("/api/v1/tables/servers", headers=viewer).status_code == 200
    assert client.get("/api/v1/tables/audit_logs", headers=viewer).status_code == 403
    assert client.post("/api/v1/agents/tokens", json={"name": "x"}, headers=viewer).status_code == 403
    assert client.post("/api/v1/vulns/sync/kev", headers=viewer).status_code == 403
    assert client.post("/api/v1/admin/sample-data", headers=viewer).status_code == 403

    # the audit trail recorded the failed login and the user creation
    logs = client.get("/api/v1/tables/audit_logs", params={"page_size": 200}, headers=admin).json()["rows"]
    actions = {(r["category"], r["action"]) for r in logs}
    assert ("auth", "login_failed") in actions and ("auth", "login_success") in actions
    assert any(r["category"] == "change" and r["path"].startswith("/api/v1/admin/users") for r in logs)


def test_agent_enroll_collect_integrity(client, admin):
    envs = client.get("/api/v1/environments", headers=admin).json()
    vpc1 = next(e for e in envs if e["code"] == "vpc1")
    tok = client.post("/api/v1/agents/tokens", json={"name": "test", "environment_id": vpc1["id"], "max_uses": 2},
                      headers=admin).json()
    assert tok["token"].startswith("iit_")

    bad = client.post("/api/agent/v1/enroll", json={"enrollment_token": "iit_not-a-real-token", "hostname": "x"})
    assert bad.status_code == 401
    cred = client.post("/api/agent/v1/enroll", json={"enrollment_token": tok["token"], "hostname": "api-web01",
                                                     "os_family": "linux", "agent_version": "1.0.0"}).json()
    assert cred["agent_id"] and cred["secret"]

    path = "/api/agent/v1/inventory"
    payload = make_payload("api-web01", "10.31.1.11")
    body = json.dumps(payload).encode()

    assert client.post(path, content=body).status_code == 401                      # unsigned
    assert signed(client, cred, "POST", path, body, tamper=True).status_code == 401  # body modified in transit
    assert signed(client, cred, "POST", path, body, ts=str(int(time.time()) - 4000)).status_code == 401  # stale

    r = signed(client, cred, "POST", path, body, nonce="fixed-nonce-1")
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["baseline"] is True and out["sections"]["middleware"] == 1
    assert signed(client, cred, "POST", path, body, nonce="fixed-nonce-1").status_code == 401  # replay

    # gzip transport + change detection on the second collection
    payload["middleware"][0]["version"] = "1.20.2"
    gz = gzip.compress(json.dumps(payload).encode())
    r2 = signed(client, cred, "POST", path, gz, headers={"Content-Encoding": "gzip"})
    assert r2.status_code == 200 and r2.json()["changes"] >= 1 and r2.json()["server_id"] == out["server_id"]

    hb = signed(client, cred, "POST", "/api/agent/v1/heartbeat", json.dumps({"heartbeat_sec": 300}).encode())
    assert hb.status_code == 200 and hb.json()["collect_interval_sec"] > 0

    detail = client.get(f"/api/v1/servers/{out['server_id']}", headers=admin).json()
    assert detail["environment"]["code"] == "vpc1" and detail["server"]["data_source"] == "agent"
    assert detail["agents"][0]["health"] == "online" and detail["last_run"]["integrity_verified"] is True
    assert detail["middleware"][0]["version"] == "1.20.2"

    rows = client.get("/api/v1/tables/agents", params={"q": "api-web01"}, headers=admin).json()["rows"]
    agent_pk = rows[0]["agent_id"]
    assert client.post(f"/api/v1/agents/{agent_pk}/revoke", headers=admin).status_code == 200
    assert signed(client, cred, "POST", path, body).status_code == 401  # revoked credential


def test_vulnerability_matching_and_remediation(client, admin):
    csv_text = (
        "cve_id,title,cvss_score,severity,cpe_vendor,cpe_product,version_start_incl,version_end_excl,version_exact\n"
        "CVE-2099-0001,Test range match,9.8,Critical,f5,nginx,1.20.0,1.26.0,\n"
        "CVE-2099-0002,Test unbounded,7.5,High,f5,nginx,,,\n"
        "CVE-2099-0003,Test not affected,9.1,Critical,f5,nginx,1.0.0,1.10.0,\n"
    )
    r = client.post("/api/v1/vulns/import", data={"kind": "cve_csv"},
                    files={"file": ("cves.csv", io.BytesIO(csv_text.encode()), "text/csv")}, headers=admin)
    assert r.status_code == 200 and r.json()["imported"] == 3, r.text
    assert wait_sync(client, admin, "match")["status"] == "success"

    rows = client.get("/api/v1/tables/findings", params={"f_hostname": "api-web01"}, headers=admin).json()["rows"]
    by_cve = {x["cve_id"]: x for x in rows}
    assert by_cve["CVE-2099-0001"]["match_status"] == "confirmed" and by_cve["CVE-2099-0001"]["fixed_version"] == "1.26.0"
    assert by_cve["CVE-2099-0002"]["match_status"] == "needs_review"   # no version bound -> never auto-confirmed
    assert "CVE-2099-0003" not in by_cve

    fid = by_cve["CVE-2099-0001"]["finding_id"]
    # accepting a risk without a reason is refused
    assert client.patch(f"/api/v1/vulns/findings/{fid}", json={"status": "accepted_risk"}, headers=admin).status_code == 400
    r = client.patch(f"/api/v1/vulns/findings/{fid}",
                     json={"status": "in_progress", "assignee": "kim", "due_date": "2027-01-31", "note": "패치 예정"}, headers=admin)
    assert r.status_code == 200
    d = client.get(f"/api/v1/vulns/findings/{fid}", headers=admin).json()
    assert d["status"] == "in_progress" and d["assignee"] == "kim" and d["history"][0]["to_status"] == "in_progress"

    cve = client.get("/api/v1/vulns/cves/CVE-2099-0001", headers=admin).json()
    assert cve["severity"] == "Critical" and any(f["hostname"] == "api-web01" for f in cve["findings"])

    summary = client.get("/api/v1/dashboard/summary", headers=admin).json()
    assert summary["vulns"]["by_severity"]["Critical"] >= 1 and summary["vulns"]["needs_review"] >= 1
    assert summary["servers"]["total"] >= 1 and summary["servers"]["links"]["total"].startswith("/tables/servers")

    cov = client.get("/api/v1/vulns/coverage", headers=admin).json()
    assert any(c["product_key"] == "nginx" for c in cov)


def test_topology_reports_samples(client, admin):
    r = client.post("/api/v1/admin/sample-data", headers=admin)
    assert r.status_code == 200 and r.json()["servers"] >= 20, r.text

    topo = client.get("/api/v1/topology", headers=admin).json()
    assert {e["code"] for e in topo["environments"]} >= {"onprem", "vpc1", "vpc2", "vpc3", "vpc4"}
    sample_links = [l for l in topo["links"] if l["data_source"] == "sample"]
    assert {l["confidence"] for l in sample_links} == {"confirmed", "inferred"}
    hosts = {s["id"]: s for s in topo["servers"]}
    # hybrid link: VPC3 WebLogic -> On-Prem Oracle observed as a socket
    assert any(
        l["confidence"] == "confirmed" and hosts[l["source_server_id"]]["hostname"] == "v3-app01"
        and hosts[l["target_server_id"]]["hostname"] == "op-db01" and l["target_component"] == "database:oracle_database"
        for l in sample_links if l["source_server_id"] and l["target_server_id"]
    )
    assert any(h["ip"] == "10.21.9.99" for h in topo["unmanaged_hosts"])
    real = client.get("/api/v1/topology", params={"include_sample": "false"}, headers=admin).json()
    assert all(s["data_source"] != "sample" for s in real["servers"])

    # sample rows stay distinguishable everywhere
    rows = client.get("/api/v1/tables/servers", params={"f_data_source": "sample", "page_size": 100}, headers=admin).json()
    assert rows["total"] >= 20 and all(x["data_source"] == "sample" for x in rows["rows"])
    changes = client.get("/api/v1/tables/asset_changes", params={"f_data_source": "sample"}, headers=admin).json()
    assert changes["total"] > 0
    s_all = client.get("/api/v1/dashboard/summary", headers=admin).json()
    s_real = client.get("/api/v1/dashboard/summary", params={"real_only": "true"}, headers=admin).json()
    assert s_all["sample_servers"] >= 20 and s_real["servers"]["total"] == s_all["servers"]["total"] - s_all["sample_servers"]

    reports = client.get("/api/v1/reports", headers=admin).json()
    assert len(reports) == 10
    for rep in reports:
        x = client.get(f"/api/v1/reports/{rep['id']}/download", params={"format": "xlsx"}, headers=admin)
        assert x.status_code == 200 and x.content[:2] == b"PK", rep["id"]
        p = client.get(f"/api/v1/reports/{rep['id']}/download", params={"format": "pdf"}, headers=admin)
        assert p.status_code == 200 and p.content[:5] == b"%PDF-", rep["id"]

    x = client.get("/api/v1/tables/servers/export", params={"f_os_family": "windows"}, headers=admin)
    assert x.status_code == 200 and x.content[:2] == b"PK"

    assert client.delete("/api/v1/admin/sample-data", headers=admin).json()["servers_removed"] >= 20
    after = client.get("/api/v1/tables/servers", params={"f_data_source": "sample"}, headers=admin).json()
    assert after["total"] == 0
