"""Ingestion, change detection, topology links and the table engine."""
import copy

from sqlalchemy import select

from app.models import (
    AssetChange, DiscoveredHost, Environment, MiddlewareInstance, Server, ServerPackage, ServerProcess, TopologyLink,
)
from app.services import tables
from app.services.ingest import ingest_inventory

from .conftest import make_payload


def _server(db, key, env_code="onprem"):
    env = db.scalar(select(Environment).where(Environment.code == env_code))
    s = Server(asset_key=key, hostname=key, environment_id=env.id, data_source="agent")
    db.add(s)
    db.flush()
    return s


def _ingest(db, server, payload):
    run = ingest_inventory(db, server, None, payload, payload_sha256="x", payload_bytes=1, integrity_verified=True)
    db.commit()
    return run


def test_baseline_then_changes(db):
    server = _server(db, "ing-web01")
    p1 = make_payload("ing-web01", "10.10.1.11")
    run1 = _ingest(db, server, p1)
    assert run1.is_baseline and run1.changes_count == 0 and run1.status == "success"
    assert server.hostname == "ing-web01" and server.primary_ip == "10.10.1.11"
    assert server.subnet_id is not None  # subnet derived from the real interface CIDR
    assert server.cpu_logical == 16 and server.firewall_status == "enabled"

    # secrets on command lines are masked before storage
    proc = db.scalar(select(ServerProcess).where(ServerProcess.server_id == server.id))
    assert "hunter2" not in proc.cmdline and "****" in proc.cmdline

    p2 = copy.deepcopy(p1)
    p2["packages"][0]["version"] = "1.20.1-16.el9"            # upgraded
    p2["packages"].append({"name": "curl", "version": "7.76.1", "arch": "x86_64", "source": "rpm"})  # added
    p2["middleware"][0]["version"] = "1.26.2"
    p2["network"]["listening_ports"].append({"protocol": "tcp", "address": "0.0.0.0", "port": 8443, "process": "nginx"})
    p2["hardware"]["memory_total_mb"] = 65536
    run2 = _ingest(db, server, p2)
    assert not run2.is_baseline and run2.changes_count >= 5
    changes = db.scalars(select(AssetChange).where(AssetChange.run_id == run2.id)).all()
    kinds = {(c.category, c.change_type, c.field) for c in changes}
    assert ("package", "modified", "version") in kinds
    assert ("package", "added", "version") in kinds
    assert ("middleware", "modified", "version") in kinds
    assert ("port", "added", None) in kinds
    assert ("hardware", "modified", "memory_total_mb") in kinds

    # a payload without a section must not wipe that section
    p3 = copy.deepcopy(p2)
    del p3["packages"]
    _ingest(db, server, p3)
    assert db.scalars(select(ServerPackage).where(ServerPackage.server_id == server.id)).all()


def test_duplicates_are_collapsed(db):
    server = _server(db, "ing-dup01")
    p = make_payload("ing-dup01", "10.10.1.12")
    p["middleware"].append(copy.deepcopy(p["middleware"][0]))
    p["network"]["listening_ports"].append(copy.deepcopy(p["network"]["listening_ports"][0]))
    _ingest(db, server, p)
    assert len(db.scalars(select(MiddlewareInstance).where(MiddlewareInstance.server_id == server.id)).all()) == 1


def test_topology_confirmed_vs_inferred(db):
    web = _server(db, "topo-web")
    was = _server(db, "topo-was")
    pw = make_payload("topo-web", "10.20.1.11")
    pw["middleware"][0]["references"] = [
        {"type": "proxy_pass", "host": "10.20.2.21", "port": 8080, "raw": "proxy_pass http://10.20.2.21:8080"}
    ]
    pw["network"]["connections"] = [
        # observed socket to the WAS
        {"protocol": "tcp", "local_address": "10.20.1.11", "local_port": 40000, "remote_address": "10.20.2.21",
         "remote_port": 8080, "state": "ESTABLISHED", "process": "nginx"},
        # private peer without an agent -> unregistered host
        {"protocol": "tcp", "local_address": "10.20.1.11", "local_port": 40001, "remote_address": "10.20.9.99",
         "remote_port": 5432, "state": "ESTABLISHED", "process": "nginx"},
        # public peer -> ignored
        {"protocol": "tcp", "local_address": "10.20.1.11", "local_port": 40002, "remote_address": "8.8.8.8",
         "remote_port": 443, "state": "ESTABLISHED", "process": "curl"},
    ]
    pa = make_payload("topo-was", "10.20.2.21")
    pa["middleware"] = [{"product": "tomcat", "version": "9.0.80", "install_path": "/opt/tomcat", "ports": [8080],
                         "status": "running", "install_source": "binary"}]
    pa["network"]["listening_ports"] = [{"protocol": "tcp", "address": "0.0.0.0", "port": 8080, "process": "java"}]
    _ingest(db, was, pa)
    _ingest(db, web, pw)

    links = db.scalars(select(TopologyLink).where(TopologyLink.source_server_id == web.id)).all()
    confirmed = [l for l in links if l.confidence == "confirmed" and l.target_server_id == was.id]
    inferred = [l for l in links if l.confidence == "inferred" and l.target_server_id == was.id]
    assert len(confirmed) == 1 and confirmed[0].evidence_type == "socket" and confirmed[0].target_port == 8080
    assert confirmed[0].target_component == "middleware:tomcat"
    assert len(inferred) == 1 and inferred[0].evidence_type == "config"
    assert not [l for l in links if l.target_ip == "8.8.8.8"]
    assert db.scalar(select(DiscoveredHost).where(DiscoveredHost.ip == "10.20.9.99")) is not None


def test_table_engine(db):
    td = tables.get_table("servers")
    res = tables.query(db, td, {"q": "ing-web", "page_size": "10"})
    assert res["total"] == 1 and res["rows"][0]["hostname"] == "ing-web01"
    assert res["rows"][0]["middleware_count"] == 1

    res = tables.query(db, tables.get_table("ports"), {"f_port": "80", "sort": "hostname"})
    assert res["total"] >= 1 and all(r["port"] == 80 for r in res["rows"])

    res = tables.query(db, tables.get_table("packages"), {"q": "openssl"})
    assert res["total"] >= 1

    for table_id, td in tables.TABLES.items():  # every registered table must be queryable
        out = tables.query(db, td, {"page_size": "5"})
        assert out["total"] >= 0, table_id
        assert tables.meta(db, td)["columns"], table_id

    xlsx = tables.export_xlsx(db, tables.get_table("middleware"), {}, "tester")
    assert xlsx[:2] == b"PK"

    try:
        tables.query(db, td, {"f_nope": "1"})
        raise AssertionError("unknown filter must be rejected")
    except tables.TableError:
        pass
