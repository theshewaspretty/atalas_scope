"""Cloud API connector (hybrid collection: Agent + cloud API).

Read-only ``Describe*`` calls only. Credentials are never stored by this
application: the connector uses the AWS default credential chain (instance
role, environment variables) or a named profile of the account running the
backend. Grant that identity a read-only policy (e.g. ``ReadOnlyAccess`` or
``AmazonEC2ReadOnlyAccess``).

Other providers plug in by adding a function to ``PROVIDERS``.
"""
from __future__ import annotations

import logging
from typing import Any, Callable

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..models import (
    Agent,
    CloudAccount,
    CloudResource,
    DiscoveredHost,
    Environment,
    Server,
    ServerInterface,
    Subnet,
    SyncRun,
    utcnow,
)

log = logging.getLogger("infra.cloud")


def _name(tags: list[dict] | None) -> str | None:
    for t in tags or []:
        if t.get("Key") == "Name":
            return (t.get("Value") or "")[:255] or None
    return None


def _paginate(client, method: str, key: str) -> list[dict]:
    out: list[dict] = []
    for page in client.get_paginator(method).paginate():
        out.extend(page.get(key) or [])
    return out


def collect_aws_region(ec2, region: str) -> list[dict]:
    """Returns normalised resources of one region. ``ec2`` is a boto3 EC2 client (or a test double)."""
    res: list[dict] = []
    for v in _paginate(ec2, "describe_vpcs", "Vpcs"):
        res.append({
            "resource_type": "vpc", "resource_id": v["VpcId"], "name": _name(v.get("Tags")), "region": region,
            "vpc_id": v["VpcId"], "summary": f"CIDR {v.get('CidrBlock')}" + (" (default)" if v.get("IsDefault") else ""),
            "data": {"cidr": v.get("CidrBlock"), "is_default": v.get("IsDefault"), "state": v.get("State")},
        })
    for s in _paginate(ec2, "describe_subnets", "Subnets"):
        res.append({
            "resource_type": "subnet", "resource_id": s["SubnetId"], "name": _name(s.get("Tags")), "region": region,
            "vpc_id": s.get("VpcId"),
            "summary": f"{s.get('CidrBlock')} / {s.get('AvailabilityZone')}"
            + (" / public-ip-on-launch" if s.get("MapPublicIpOnLaunch") else ""),
            "data": {"cidr": s.get("CidrBlock"), "zone": s.get("AvailabilityZone"),
                     "map_public_ip": s.get("MapPublicIpOnLaunch")},
        })
    for r in _paginate(ec2, "describe_instances", "Reservations"):
        for i in r.get("Instances") or []:
            state = (i.get("State") or {}).get("Name")
            res.append({
                "resource_type": "instance", "resource_id": i["InstanceId"], "name": _name(i.get("Tags")),
                "region": region, "vpc_id": i.get("VpcId"),
                "summary": f"{state} / {i.get('InstanceType')} / {i.get('PrivateIpAddress') or '-'}"
                + (f" / public {i.get('PublicIpAddress')}" if i.get("PublicIpAddress") else ""),
                "data": {
                    "state": state, "instance_type": i.get("InstanceType"), "private_ip": i.get("PrivateIpAddress"),
                    "public_ip": i.get("PublicIpAddress"), "subnet_id": i.get("SubnetId"),
                    "platform": i.get("PlatformDetails") or i.get("Platform"), "image_id": i.get("ImageId"),
                    "security_groups": [g.get("GroupId") for g in i.get("SecurityGroups") or []],
                    "launch_time": str(i.get("LaunchTime")) if i.get("LaunchTime") else None,
                },
            })
    for g in _paginate(ec2, "describe_security_groups", "SecurityGroups"):
        open_rules = []
        for p in g.get("IpPermissions") or []:
            if any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges") or []) or any(
                r.get("CidrIpv6") == "::/0" for r in p.get("Ipv6Ranges") or []
            ):
                proto = p.get("IpProtocol")
                ports = "all" if proto == "-1" else (
                    str(p.get("FromPort")) if p.get("FromPort") == p.get("ToPort") else f"{p.get('FromPort')}-{p.get('ToPort')}"
                )
                open_rules.append(f"{'all' if proto == '-1' else proto}/{ports}")
        res.append({
            "resource_type": "security_group", "resource_id": g["GroupId"], "name": (g.get("GroupName") or "")[:255],
            "region": region, "vpc_id": g.get("VpcId"),
            "summary": f"inbound {len(g.get('IpPermissions') or [])} rules"
            + (f" / 0.0.0.0/0 허용: {', '.join(open_rules[:8])}" if open_rules else ""),
            "data": {"description": g.get("Description"), "open_to_world": open_rules,
                     "inbound_rules": len(g.get("IpPermissions") or []), "outbound_rules": len(g.get("IpPermissionsEgress") or [])},
        })
    return res


def _aws_clients(account: CloudAccount) -> list[tuple[str, Any]]:
    import boto3  # imported lazily: only needed when a cloud account is configured

    session = boto3.Session(profile_name=account.profile_name) if account.auth_mode == "profile" else boto3.Session()
    regions = account.regions or ([session.region_name] if session.region_name else [])
    if not regions:
        raise RuntimeError("리전이 지정되지 않았습니다.")
    return [(r, session.client("ec2", region_name=r)) for r in regions]


def collect_aws(account: CloudAccount) -> list[dict]:
    out: list[dict] = []
    for region, client in _aws_clients(account):
        out.extend(collect_aws_region(client, region))
    return out


PROVIDERS: dict[str, Callable[[CloudAccount], list[dict]]] = {"aws": collect_aws}


def apply_resources(db: Session, account: CloudAccount, resources: list[dict]) -> dict:
    """Stores cloud resources and links them to environments, subnets, servers and unregistered hosts."""
    now = utcnow()
    env_by_vpc = {e.cloud_vpc_id: e for e in db.scalars(select(Environment).where(Environment.cloud_vpc_id.is_not(None)))}
    stats = {"resources": len(resources), "subnets_linked": 0, "instances_linked": 0, "unregistered": 0, "unmapped_vpcs": 0}

    existing = {
        (r.resource_type, r.resource_id): r
        for r in db.scalars(select(CloudResource).where(CloudResource.account_id == account.id))
    }
    seen = set()
    for item in resources:
        key = (item["resource_type"], item["resource_id"])
        seen.add(key)
        env = env_by_vpc.get(item.get("vpc_id"))
        row = existing.get(key)
        if row is None:
            row = CloudResource(account_id=account.id, resource_type=key[0], resource_id=key[1])
            db.add(row)
        row.name, row.region, row.vpc_id = item.get("name"), item.get("region"), item.get("vpc_id")
        row.summary, row.data, row.last_seen_at = item.get("summary"), item.get("data"), now
        row.environment_id = env.id if env else None
    stale = [r.id for k, r in existing.items() if k not in seen]
    if stale:
        db.execute(delete(CloudResource).where(CloudResource.id.in_(stale)))

    for item in resources:
        env = env_by_vpc.get(item.get("vpc_id"))
        data = item.get("data") or {}
        if item["resource_type"] == "vpc":
            if env is None:
                stats["unmapped_vpcs"] += 1
                continue
            env.provider, env.region, env.cidr = account.provider, item.get("region"), data.get("cidr") or env.cidr
        elif item["resource_type"] == "subnet" and env is not None and data.get("cidr"):
            sn = db.scalar(select(Subnet).where(Subnet.environment_id == env.id, Subnet.cidr == data["cidr"]))
            if sn is None:
                sn = Subnet(environment_id=env.id, cidr=data["cidr"], name=item.get("name") or data["cidr"])
                db.add(sn)
            sn.name = item.get("name") or sn.name
            sn.cloud_subnet_id, sn.zone, sn.data_source = item["resource_id"], data.get("zone"), "cloud_api"
            stats["subnets_linked"] += 1
    db.flush()

    for item in resources:
        if item["resource_type"] != "instance":
            continue
        env = env_by_vpc.get(item.get("vpc_id"))
        data = item.get("data") or {}
        ip = data.get("private_ip")
        if env is None or not ip:
            continue
        server = db.scalar(
            select(Server)
            .join(ServerInterface, ServerInterface.server_id == Server.id)
            .where(Server.environment_id == env.id, ServerInterface.address == ip, Server.is_active.is_(True),
                   Server.data_source != "sample")
            .limit(1)
        )
        if server is not None:
            server.cloud_instance_id = item["resource_id"]
            stats["instances_linked"] += 1
            has_agent = db.scalar(select(Agent.id).where(Agent.server_id == server.id, Agent.status == "active").limit(1))
            if has_agent:
                db.execute(delete(DiscoveredHost).where(DiscoveredHost.ip == ip, DiscoveredHost.source == "cloud_api"))
                continue
        if data.get("state") != "running":
            continue
        host = db.scalar(select(DiscoveredHost).where(DiscoveredHost.ip == ip))
        evidence = {"instance_id": item["resource_id"], "name": item.get("name"), "instance_type": data.get("instance_type"),
                    "platform": data.get("platform"), "account": account.name}
        if host is None:
            db.add(DiscoveredHost(ip=ip, hostname=item.get("name"), environment_id=env.id, source="cloud_api",
                                  evidence=evidence, data_source="cloud_api"))
        else:
            host.hostname = host.hostname or item.get("name")
            host.evidence = {**(host.evidence or {}), **evidence}
            host.last_seen_at = now
        stats["unregistered"] += 1
    return stats


def sync_account(db: Session, account_id: int, triggered_by: str) -> SyncRun:
    account = db.get(CloudAccount, account_id)
    run = SyncRun(source="cloud", triggered_by=triggered_by)
    db.add(run)
    db.commit()
    try:
        collector = PROVIDERS.get(account.provider)
        if collector is None:
            raise RuntimeError(f"지원하지 않는 provider: {account.provider}")
        resources = collector(account)
        stats = apply_resources(db, account, resources)
        run.items_fetched = run.items_changed = stats["resources"]
        run.status = "success"
        run.message = (
            f"{account.name}: 리소스 {stats['resources']}건, 서브넷 연결 {stats['subnets_linked']}건, "
            f"인스턴스-서버 연결 {stats['instances_linked']}건, Agent 미설치 인스턴스 {stats['unregistered']}건"
            + (f", 환경에 매핑되지 않은 VPC {stats['unmapped_vpcs']}개(System Settings에서 VPC ID 지정)" if stats["unmapped_vpcs"] else "")
        )
    except Exception as exc:
        db.rollback()
        log.exception("cloud sync failed for account %s", account_id)
        run = db.get(SyncRun, run.id)
        account = db.get(CloudAccount, account_id)
        run.status, run.message = "failed", f"{type(exc).__name__}: {str(exc)[:500]}"
    account.last_sync_at, account.last_status = utcnow(), f"{run.status}: {run.message}"[:1000]
    run.finished_at = utcnow()
    db.commit()
    return run
