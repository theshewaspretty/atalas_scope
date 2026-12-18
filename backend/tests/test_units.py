"""Unit tests: version comparison, CPE/NVD parsing, KISA RSS parsing, EOL cycle selection, masking, cloud mapping."""
from sqlalchemy import select

from app.models import CloudAccount, CloudResource, DiscoveredHost, Environment, EolCycle, ProductCatalog, Server, Subnet
from app.security import mask_secrets
from app.services import versions
from app.services.cloud import apply_resources, collect_aws_region
from app.services.eol import eol_status, pick_cycle
from app.services.vuln_match import Component
from app.services.vuln_sync import CVE_RE, parse_cpe, parse_kisa_rss, parse_nvd_cve


def test_version_compare_and_ranges():
    assert versions.compare("9.0.65", "9.0.100")[0] == -1
    assert versions.compare("1.20.1", "1.20.1")[0] == 0
    assert versions.compare("10.0.14393.6614", "10.0.14393.7000")[0] == -1
    assert versions.upstream_version("1:2.4.37-62.module+el8.9.0") == "2.4.37"
    assert versions.in_range("9.0.65", "9.0.0", None, None, "9.0.71") == (True, True)
    assert versions.in_range("9.0.71", "9.0.0", None, None, "9.0.71")[0] is False
    assert versions.in_range("8.5.99", "9.0.0", None, None, "9.0.71")[0] is False
    assert versions.is_distro_version("2.4.37-62.el8") and not versions.is_distro_version("2.4.37")


def test_masking():
    assert "hunter2" not in mask_secrets("java -Ddb.password=hunter2 -jar app.jar")
    assert "s3cr3t" not in mask_secrets("mysql --password s3cr3t -u root")
    assert "pw123" not in mask_secrets("jdbc:postgresql://app:pw123@10.0.0.5:5432/db")
    assert mask_secrets("nginx -g daemon off;") == "nginx -g daemon off;"


def test_parse_nvd_cve_and_cpe():
    assert parse_cpe("cpe:2.3:a:apache:tomcat:9.0.0:milestone1:*:*:*:*:*:*") == {
        "cpe_part": "a", "cpe_vendor": "apache", "cpe_product": "tomcat", "version_exact": "9.0.0",
        "version_update": "milestone1",
    }
    item = {"cve": {
        "id": "CVE-2023-0001", "published": "2023-01-01T00:00:00.000", "lastModified": "2023-02-01T00:00:00.000",
        "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "Example flaw. More text."}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "attackVector": "NETWORK", "attackComplexity": "LOW", "privilegesRequired": "NONE", "userInteraction": "NONE"}}]},
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-20"}]}],
        "references": [{"url": "https://example.org/adv", "source": "x"}],
        "configurations": [
            {"nodes": [{"operator": "OR", "cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
                 "versionStartIncluding": "9.0.0", "versionEndExcluding": "9.0.71"}]}]},
            {"operator": "AND", "nodes": [
                {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*"}]},
                {"operator": "OR", "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]},
        ]}}
    p = parse_nvd_cve(item)
    assert p["severity"] == "Critical" and p["cvss_score"] == 9.8 and p["attack_vector"] == "NETWORK"
    assert p["cwe_ids"] == ["CWE-20"]
    tomcat = next(a for a in p["affects"] if a["cpe_product"] == "tomcat")
    assert tomcat["version_end_excl"] == "9.0.71" and tomcat["conditional"] is False
    nginx = next(a for a in p["affects"] if a["cpe_product"] == "nginx")
    assert nginx["conditional"] is True and "microsoft:windows" in nginx["condition_note"]


def test_parse_kisa_rss():
    xml = """<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>보안공지</title>
    <item><title>MS 12월 보안 위협에 따른 정기 보안 업데이트 권고</title>
    <link>https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&amp;nttId=71999&amp;menuNo=205020</link>
    <pubDate>2026-12-10</pubDate></item></channel></rss>"""
    items = parse_kisa_rss(xml)
    assert items[0]["advisory_id"] == "71999" and items[0]["published_at"].year == 2026
    assert CVE_RE.findall("영향: CVE-2026-12345, cve-2025-1234567") == ["CVE-2026-12345", "cve-2025-1234567"]


def test_eol_cycle_selection(db):
    def cyc(slug, cycle, eol, latest=None):
        return EolCycle(slug=slug, cycle=cycle, eol=eol, latest=latest)

    catalog = {e.product_key: e for e in db.scalars(select(ProductCatalog))}
    srv = Server(asset_key="eol-x", hostname="eol-x", os_family="windows", os_name="Microsoft Windows 11 Enterprise",
                 os_build="10.0.26100.2314")

    ws = {c.cycle: c for c in (cyc("windows-server", "2012-r2", "2023-10-10"), cyc("windows-server", "2012", "2023-10-10"),
                               cyc("windows-server", "2022", "2031-10-14"))}
    comp = Component("os", "os", "Windows", "windows_server_2012_r2", "6.3.9600")
    assert pick_cycle(catalog["windows_server_2012_r2"], comp, srv, ws).cycle == "2012-r2"

    win = {c.cycle: c for c in (cyc("windows", "11-24h2-e", "2027-10-12", "10.0.26100"),
                                cyc("windows", "11-24h2-w", "2026-10-13", "10.0.26100"),
                                cyc("windows", "11-23h2-e", "2026-11-10", "10.0.22631"))}
    comp = Component("os", "os", "Windows 11", "windows_11_24h2", "10.0.26100.2314")
    assert pick_cycle(catalog["windows_11_24h2"], comp, srv, win).cycle == "11-24h2-e"
    srv.os_name = "Microsoft Windows 11 Pro"
    assert pick_cycle(catalog["windows_11_24h2"], comp, srv, win).cycle == "11-24h2-w"

    ms = {c.cycle: c for c in (cyc("mssqlserver", "13.0-sp3", "2026-07-14", "13.0.6300.2"),
                               cyc("mssqlserver", "13.0-sp2", "2022-01-11", "13.0.5026.0"),
                               cyc("mssqlserver", "15.0", "2030-01-08", "15.0.4405.4"))}
    comp = Component("database", "db:x", "SQL Server", "mssql", "13.0.5026.0")
    assert pick_cycle(catalog["mssql"], comp, srv, ms).cycle == "13.0-sp2"
    comp.version = "15.0.4153.1"
    assert pick_cycle(catalog["mssql"], comp, srv, ms).cycle == "15.0"

    tc = {c.cycle: c for c in (cyc("tomcat", "9.0", "false"), cyc("tomcat", "8.5", "2024-03-31"))}
    comp = Component("middleware", "mw:x", "Tomcat", "tomcat", "8.5.99")
    assert pick_cycle(catalog["tomcat"], comp, srv, tc).cycle == "8.5"

    from datetime import date
    today = date(2026, 12, 18)
    assert eol_status("2024-03-31", today) == ("eol", "2024-03-31")
    assert eol_status("2027-03-01", today)[0] == "eol_soon"
    assert eol_status("false", today)[0] == "supported" and eol_status(None, today)[0] == "unknown"


class FakeEc2:
    """Stands in for a boto3 EC2 client (the connector only uses paginated Describe* calls)."""

    DATA = {
        "describe_vpcs": {"Vpcs": [{"VpcId": "vpc-0aaa", "CidrBlock": "10.50.0.0/16", "Tags": [{"Key": "Name", "Value": "prod"}]},
                                   {"VpcId": "vpc-0zzz", "CidrBlock": "172.31.0.0/16", "IsDefault": True}]},
        "describe_subnets": {"Subnets": [{"SubnetId": "subnet-01", "VpcId": "vpc-0aaa", "CidrBlock": "10.50.1.0/24",
                                          "AvailabilityZone": "ap-northeast-2a", "Tags": [{"Key": "Name", "Value": "web-a"}]}]},
        "describe_instances": {"Reservations": [{"Instances": [
            {"InstanceId": "i-0001", "VpcId": "vpc-0aaa", "SubnetId": "subnet-01", "PrivateIpAddress": "10.50.1.10",
             "State": {"Name": "running"}, "InstanceType": "m5.large", "Tags": [{"Key": "Name", "Value": "no-agent-host"}]},
            {"InstanceId": "i-0002", "VpcId": "vpc-0aaa", "PrivateIpAddress": "10.50.1.11", "State": {"Name": "stopped"},
             "InstanceType": "t3.micro"}]}]},
        "describe_security_groups": {"SecurityGroups": [{"GroupId": "sg-01", "GroupName": "web", "VpcId": "vpc-0aaa",
            "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]},
    }

    def get_paginator(self, method):
        data = self.DATA[method]

        class P:
            def paginate(self_inner):
                return [data]

        return P()


def test_cloud_connector_mapping(db):
    resources = collect_aws_region(FakeEc2(), "ap-northeast-2")
    assert {r["resource_type"] for r in resources} == {"vpc", "subnet", "instance", "security_group"}
    sg = next(r for r in resources if r["resource_type"] == "security_group")
    assert sg["data"]["open_to_world"] == ["tcp/22"]

    env = db.scalar(select(Environment).where(Environment.code == "vpc2"))
    env.cloud_vpc_id = "vpc-0aaa"
    account = CloudAccount(name="unit-test", provider="aws", regions=["ap-northeast-2"])
    db.add(account)
    db.flush()
    stats = apply_resources(db, account, resources)
    db.commit()
    assert stats["resources"] == 6 and stats["subnets_linked"] == 1 and stats["unmapped_vpcs"] == 1
    sn = db.scalar(select(Subnet).where(Subnet.cloud_subnet_id == "subnet-01"))
    assert sn.environment_id == env.id and sn.data_source == "cloud_api" and sn.zone == "ap-northeast-2a"
    host = db.scalar(select(DiscoveredHost).where(DiscoveredHost.ip == "10.50.1.10"))
    assert host.source == "cloud_api" and host.evidence["instance_id"] == "i-0001"
    assert db.scalar(select(DiscoveredHost).where(DiscoveredHost.ip == "10.50.1.11")) is None  # stopped instance
    assert db.scalars(select(CloudResource).where(CloudResource.account_id == account.id)).all()
    env.cloud_vpc_id = None
    db.delete(account)
    db.commit()
