"""Agent tests.

Detectors for products that are not installed on the build machine are exercised
against fake installation trees (real file formats, temporary directories).
"""
import hashlib
import hmac
import json
import os
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from infra_agent import transport, util  # noqa: E402
from infra_agent.plugins import Context, load_detectors, run_detectors  # noqa: E402


def ctx_for(processes, ports=(), services=(), packages=(), os_family="linux"):
    return Context(os_family, list(processes), list(ports), list(services), list(packages), [])


def proc(pid, name, argv, exe=None, ppid=1, user="svc"):
    return {"pid": pid, "ppid": ppid, "name": name, "username": user, "exe": exe, "argv": argv}


def port(pid, number):
    return {"protocol": "tcp", "address": "0.0.0.0", "port": number, "pid": pid, "process": "java"}


def by_product(items, product):
    found = [i for i in items if i["product"] == product]
    assert found, f"{product} not detected in {[i['product'] for i in items]}"
    return found[0]


# ---- core helpers ---------------------------------------------------------------------------
def test_signature_format():
    body = b'{"a":1}'
    expected = hmac.new(b"s3cret", "\n".join(
        ["POST", "/api/agent/v1/inventory", "1700000000", "abc", hashlib.sha256(body).hexdigest()]).encode(),
        hashlib.sha256).hexdigest()
    assert transport.sign("s3cret", "post", "/api/agent/v1/inventory", "1700000000", "abc", body) == expected


def test_http_refused_without_opt_in():
    try:
        transport.Client("http://inventory.example.com")
    except transport.TransportError as exc:
        assert "HTTPS" in str(exc)
    else:
        raise AssertionError("plain HTTP must be refused by default")
    assert transport.Client("http://127.0.0.1:8000", allow_http=True).base == "http://127.0.0.1:8000"
    assert transport.Client("https://inventory.example.com/base/").base_path == "/base"


def test_mask_secrets():
    assert "hunter2" not in util.mask_secrets("mysqld --user=db --password=hunter2 --port=3306")
    assert "hunter2" not in util.mask_secrets("-Djavax.net.ssl.keyStorePassword=hunter2")
    assert "pw1" not in util.mask_secrets("jdbc:postgresql://app:pw1@10.0.0.5:5432/db")
    assert "3306" in util.mask_secrets("mysqld --password=x --port=3306")


def test_jdbc_refs():
    text = """
      url="jdbc:oracle:thin:@10.10.3.31:1521/ORCL"
      <connection-url>jdbc:mysql://db01.corp.local/app?user=a&amp;password=topsecret</connection-url>
      jdbc:sqlserver://10.10.3.40;databaseName=erp
    """
    refs = {(r["host"], r["port"]) for r in util.jdbc_refs(text)}
    assert refs == {("10.10.3.31", 1521), ("db01.corp.local", 3306), ("10.10.3.40", 1433)}
    assert "topsecret" not in json.dumps(util.jdbc_refs(text))


def test_plugin_discovery():
    names = {d.name for d in load_detectors()}
    assert {"apache_httpd", "nginx", "iis", "webtob", "tomcat", "jboss_wildfly", "weblogic", "websphere", "jeus",
            "kafka", "rabbitmq", "redis", "oracle_database", "mysql_mariadb", "postgresql", "mongodb", "mssql",
            "tibero", "altibase", "db2"} <= names


# ---- detectors against fake installations ------------------------------------------------------
def test_tomcat(tmp_path):
    home = tmp_path / "apache-tomcat-9.0.83"
    (home / "lib").mkdir(parents=True)
    (home / "conf").mkdir()
    with zipfile.ZipFile(home / "lib" / "catalina.jar", "w") as z:
        z.writestr("org/apache/catalina/util/ServerInfo.properties",
                   "server.info=Apache Tomcat/9.0.83\nserver.number=9.0.83.0\n")
    (home / "conf" / "server.xml").write_text(
        '<Server port="8005"><Service>\n<!-- <Connector port="9999"/> -->\n'
        '<Connector port="8080" protocol="HTTP/1.1"/>\n<Connector port="8009" protocol="AJP/1.3"/>\n</Service></Server>',
        encoding="utf-8")
    (home / "conf" / "context.xml").write_text(
        '<Context><Resource name="jdbc/app" username="app" password="dbpass123" '
        'url="jdbc:oracle:thin:@10.10.3.31:1521/ORCL"/></Context>', encoding="utf-8")
    argv = ["/usr/bin/java", f"-Dcatalina.base={home}", f"-Dcatalina.home={home}", "-Xmx2g",
            "org.apache.catalina.startup.Bootstrap", "start"]
    mw, dbs, errors = run_detectors(ctx_for([proc(4100, "java", argv, "/usr/bin/java")], [port(4100, 8080)]))
    assert not errors and not dbs
    t = by_product(mw, "tomcat")
    assert t["version"] == "9.0.83" and t["status"] == "running" and t["pid"] == 4100
    assert t["ports"] == [8080] and t["install_path"] == str(home)
    assert t["config_summary"]["connector_ports"] == [8009, 8080] and t["config_summary"]["jvm_xmx"] == "2g"
    assert t["references"] == [{"type": "jdbc", "host": "10.10.3.31", "port": 1521,
                                "raw": "jdbc:oracle:thin:@10.10.3.31:1521/ORCL"}]
    assert "dbpass123" not in json.dumps(t)
    assert {"process", "install_metadata", "config"} <= set(t["detection_methods"])


def test_jboss_eap_and_wildfly(tmp_path):
    def make(root, name, version):
        mf = root / "modules" / "system" / "layers" / "base" / "org" / "jboss" / "as" / "product" / "x" / "dir" / "META-INF"
        mf.mkdir(parents=True)
        (mf / "MANIFEST.MF").write_text(
            f"JBoss-Product-Release-Name: {name}\nJBoss-Product-Release-Version: {version}\n", encoding="utf-8")
        (root / "standalone" / "configuration").mkdir(parents=True)
        (root / "standalone" / "configuration" / "standalone.xml").write_text(
            "<connection-url>jdbc:postgresql://10.20.3.15:5432/app</connection-url>", encoding="utf-8")
        return ["java", "-D[Standalone]", f"-Djboss.home.dir={root}", f"-Djboss.server.base.dir={root / 'standalone'}",
                "-jar", str(root / "jboss-modules.jar"), "org.jboss.as.standalone"]

    eap = make(tmp_path / "eap", "JBoss EAP", "7.4.13.GA")
    wf = make(tmp_path / "wildfly", "WildFly Full", "26.1.3.Final")
    mw, _, errors = run_detectors(ctx_for([proc(10, "java", eap), proc(11, "java", wf)], [port(10, 8080), port(11, 8180)]))
    assert not errors
    e, w = by_product(mw, "jboss_eap"), by_product(mw, "wildfly")
    assert (e["version"], e["edition"], e["ports"]) == ("7.4.13", "GA", [8080])
    assert (w["version"], w["edition"], w["ports"]) == ("26.1.3", "Final", [8180])
    assert e["references"][0]["host"] == "10.20.3.15" and e["references"][0]["port"] == 5432


def test_weblogic(tmp_path):
    mw_home = tmp_path / "Oracle" / "Middleware"
    wl_home = mw_home / "wlserver" / "server"
    (mw_home / "inventory").mkdir(parents=True)
    wl_home.mkdir(parents=True)
    (mw_home / "inventory" / "registry.xml").write_text(
        '<registry><distribution status="installed" name="WebLogic Server" version="12.2.1.4.0"/></registry>', encoding="utf-8")
    domain = tmp_path / "domains" / "base_domain"
    (domain / "config" / "jdbc").mkdir(parents=True)
    (domain / "config" / "config.xml").write_text("<domain><domain-version>12.2.1.4.0</domain-version></domain>", encoding="utf-8")
    (domain / "config" / "jdbc" / "erp-jdbc.xml").write_text(
        "<url>jdbc:oracle:thin:@//10.10.3.31:1521/ERP</url><password-encrypted>{AES}abc</password-encrypted>", encoding="utf-8")
    argv = ["java", "-Dweblogic.Name=AdminServer", f"-Dweblogic.home={wl_home}", f"-Ddomain.home={domain}", "weblogic.Server"]
    mw, _, errors = run_detectors(ctx_for([proc(20, "java", argv)], [port(20, 7001)]))
    assert not errors
    w = by_product(mw, "weblogic")
    assert w["version"] == "12.2.1.4.0" and w["version_source"] == "inventory/registry.xml"
    assert w["ports"] == [7001] and w["config_summary"]["server_name"] == "AdminServer"
    assert (w["references"][0]["host"], w["references"][0]["port"]) == ("10.10.3.31", 1521)


def test_websphere_liberty(tmp_path):
    wlp = tmp_path / "wlp"
    (wlp / "bin" / "tools").mkdir(parents=True)
    (wlp / "lib" / "versions").mkdir(parents=True)
    (wlp / "lib" / "versions" / "WebSphereApplicationServer.properties").write_text(
        "com.ibm.websphere.productId=com.ibm.websphere.appserver\ncom.ibm.websphere.productVersion=23.0.0.12\n", encoding="utf-8")
    argv = ["java", "-javaagent:x", "-jar", str(wlp / "bin" / "tools" / "ws-server.jar"), "defaultServer"]
    mw, _, errors = run_detectors(ctx_for([proc(30, "java", argv)], [port(30, 9080)]))
    assert not errors
    w = by_product(mw, "websphere")
    assert (w["version"], w["edition"], w["ports"]) == ("23.0.0.12", "Liberty", [9080])


def test_kafka(tmp_path):
    home = tmp_path / "kafka"
    (home / "libs").mkdir(parents=True)
    (home / "config").mkdir()
    (home / "libs" / "kafka_2.13-3.6.1.jar").write_bytes(b"")
    conf = home / "config" / "server.properties"
    conf.write_text("broker.id=1\nlisteners=PLAINTEXT://:9092\nzookeeper.connect=10.30.2.11:2181,10.30.2.12:2181/kafka\n"
                    "ssl.keystore.password=kspass\n", encoding="utf-8")
    argv = ["java", "-Xmx1G", f"-Dkafka.logs.dir={home}/logs", "kafka.Kafka", str(conf)]
    mw, _, errors = run_detectors(ctx_for([proc(40, "java", argv)], [port(40, 9092)]))
    assert not errors
    k = by_product(mw, "kafka")
    assert k["version"] == "3.6.1" and k["ports"] == [9092]
    assert k["config_summary"]["listeners"] == "PLAINTEXT://:9092"
    assert {(r["host"], r["port"]) for r in k["references"]} == {("10.30.2.11", 2181), ("10.30.2.12", 2181)}
    assert "kspass" not in json.dumps(k)


def test_redis_reported_as_middleware_and_database(tmp_path):
    conf = tmp_path / "redis.conf"
    conf.write_text("bind 0.0.0.0\nport 6379\nrequirepass verysecret\nprotected-mode yes\n", encoding="utf-8")
    argv = ["/opt/redis/bin/redis-server 0.0.0.0:6379", str(conf)]
    mw, dbs, errors = run_detectors(ctx_for([proc(50, "redis-server", argv, "/opt/redis/bin/redis-server")],
                                            [{"protocol": "tcp", "address": "0.0.0.0", "port": 6379, "pid": 50}]))
    assert not errors
    m, d = by_product(mw, "redis"), by_product(dbs, "redis")
    assert m["ports"] == [6379] and d["port"] == 6379
    assert m["config_summary"]["requirepass_set"] is True
    assert "verysecret" not in json.dumps([m, d])
    assert "_kind" not in d


def test_mssql_linux_from_package():
    ctx = ctx_for([proc(60, "sqlservr", ["/opt/mssql/bin/sqlservr"], "/opt/mssql/bin/sqlservr", ppid=59),
                   proc(59, "sqlservr", ["/opt/mssql/bin/sqlservr"], "/opt/mssql/bin/sqlservr")],
                  [{"protocol": "tcp", "address": "0.0.0.0", "port": 1433, "pid": 60}],
                  packages=[{"name": "mssql-server", "version": "16.0.4105.2-2"}])
    _, dbs, errors = run_detectors(ctx)
    assert not errors
    d = by_product(dbs, "mssql")
    assert (d["version"], d["port"], d["pid"]) == ("16.0.4105.2", 1433, 59)


def test_broken_detector_is_isolated(monkeypatch):
    from infra_agent.plugins.middleware import java_was

    def boom(self, ctx):
        raise RuntimeError("boom")

    monkeypatch.setattr(java_was.TomcatDetector, "detect", boom)
    mw, dbs, errors = run_detectors(ctx_for([]))
    assert mw == [] and dbs == []
    assert errors == [{"section": "plugin:tomcat", "message": "RuntimeError: boom"}]


# ---- real collection on the machine running the tests ---------------------------------------------
def test_collect_on_this_host():
    from infra_agent.runner import collect

    payload = collect()
    for key in ("schema_version", "agent_version", "collected_at", "asset_key", "system", "hardware", "network",
                "processes", "middleware", "databases", "errors", "duration_ms"):
        assert key in payload, key
    assert payload["system"]["hostname"] and payload["system"]["os_family"] in ("windows", "linux")
    assert payload["hardware"]["memory_total_mb"] > 0 and payload["hardware"]["filesystems"]
    assert payload["network"]["interfaces"]
    assert len(payload["processes"]) > 5
    text = json.dumps(payload)
    assert os.environ.get("INFRA_AGENT_TOKEN", "\0never\0") not in text
    json.loads(text)  # serialisable


def test_resolve_server_url_port():
    from infra_agent.service_mgmt import resolve_server_url

    assert resolve_server_url("inventory.example.com", 8443) == "https://inventory.example.com:8443"
    assert resolve_server_url("https://inventory.example.com", 8443) == "https://inventory.example.com:8443"
    assert resolve_server_url("https://inventory.example.com:9443", 8443) == "https://inventory.example.com:9443"
    assert resolve_server_url("127.0.0.1", 8000, http=True) == "http://127.0.0.1:8000"
    assert resolve_server_url("https://inventory.example.com/path") == "https://inventory.example.com/path"
