"""Built-in product catalog: inventory product key -> CPE (NVD) and EOL feed slug.

``eol_slug`` values were verified against https://endoflife.date/api/all.json.
Products without a public EOL feed (WildFly, WebLogic, WebSphere, IIS, JEUS,
WebtoB, Tibero, Altibase) have ``eol_slug=None`` and report ``unknown``.

``nvd_sync=False`` for Linux distributions and OS packages: NVD upstream version
ranges do not reflect vendor back-ported fixes, so automatic matching there
would be misleading. They can be enabled per product in System Settings; the
matcher then classifies such results as ``needs_review``.
"""
from __future__ import annotations

# kind, product_key, display_name, cpe_part, vendor, product, alt, eol_slug, nvd_sync, aliases, version_tag, note
_ROWS: list[tuple] = [
    # ---- middleware -------------------------------------------------------
    ("middleware", "apache_httpd", "Apache HTTP Server", "a", "apache", "http_server", None, "apache-http-server", True, ["httpd", "apache2", "apache"], None, None),
    ("middleware", "nginx", "Nginx", "a", "f5", "nginx", [["nginx", "nginx"]], "nginx", True, ["nginx", "nginx-core"], None, None),
    ("middleware", "tomcat", "Apache Tomcat", "a", "apache", "tomcat", None, "tomcat", True, ["tomcat", "tomcat9", "tomcat10"], None, None),
    ("middleware", "jboss_eap", "JBoss EAP", "a", "redhat", "jboss_enterprise_application_platform", None, "redhat-jboss-eap", True, None, None, None),
    ("middleware", "wildfly", "WildFly", "a", "redhat", "wildfly", None, None, True, None, None, None),
    ("middleware", "weblogic", "Oracle WebLogic Server", "a", "oracle", "weblogic_server", None, None, True, None, None, None),
    ("middleware", "websphere", "IBM WebSphere Application Server", "a", "ibm", "websphere_application_server", None, None, True, None, None, None),
    ("middleware", "iis", "Microsoft IIS", "a", "microsoft", "internet_information_services", [["microsoft", "iis"], ["microsoft", "internet_information_server"]], None, True, None, None, None),
    ("middleware", "webtob", "TmaxSoft WebtoB", "a", "tmaxsoft", "webtob", [["tmax", "webtob"]], None, True, None, None, "CPE 식별자 미검증: NVD 등재가 드물어 벤더/KISA 권고 수동 확인 필요"),
    ("middleware", "jeus", "TmaxSoft JEUS", "a", "tmaxsoft", "jeus", [["tmax", "jeus"]], None, True, None, None, "CPE 식별자 미검증: NVD 등재가 드물어 벤더/KISA 권고 수동 확인 필요"),
    ("middleware", "redis", "Redis", "a", "redis", "redis", [["redislabs", "redis"]], "redis", True, ["redis", "redis-server"], None, None),
    ("middleware", "kafka", "Apache Kafka", "a", "apache", "kafka", None, "apache-kafka", True, None, None, None),
    ("middleware", "rabbitmq", "RabbitMQ", "a", "vmware", "rabbitmq", [["pivotal_software", "rabbitmq"], ["broadcom", "rabbitmq_server"]], "rabbitmq", True, ["rabbitmq-server"], None, None),
    # ---- databases --------------------------------------------------------
    ("database", "oracle_database", "Oracle Database", "a", "oracle", "database_server", [["oracle", "database"]], "oracle-database", True, None, None, None),
    ("database", "mysql", "MySQL", "a", "oracle", "mysql", [["oracle", "mysql_server"], ["mysql", "mysql"]], "mysql", True, ["mysql-server", "mysql-community-server"], None, None),
    ("database", "mariadb", "MariaDB", "a", "mariadb", "mariadb", None, "mariadb", True, ["mariadb-server"], None, None),
    ("database", "postgresql", "PostgreSQL", "a", "postgresql", "postgresql", None, "postgresql", True, ["postgresql-server"], None, None),
    ("database", "mssql", "Microsoft SQL Server", "a", "microsoft", "sql_server", None, "mssqlserver", True, ["mssql-server"], None, "연도별 CPE(sql_server_2019 등)는 메이저 버전으로 자동 선택"),
    ("database", "tibero", "Tibero", "a", "tmaxsoft", "tibero", [["tmax", "tibero"]], None, True, None, None, "CPE 식별자 미검증"),
    ("database", "altibase", "Altibase", "a", "altibase", "altibase", None, None, True, None, None, "CPE 식별자 미검증"),
    ("database", "mongodb", "MongoDB", "a", "mongodb", "mongodb", None, "mongodb", True, ["mongodb-org-server"], None, None),
    ("database", "db2", "IBM Db2", "a", "ibm", "db2", None, "ibm-db2", True, None, None, None),
    # ---- operating systems -------------------------------------------------
    ("os", "windows_server_2012", "Windows Server 2012", "o", "microsoft", "windows_server_2012", None, "windows-server", True, None, "-", None),
    ("os", "windows_server_2012_r2", "Windows Server 2012 R2", "o", "microsoft", "windows_server_2012", None, "windows-server", True, None, "r2", None),
    ("os", "windows_server_2016", "Windows Server 2016", "o", "microsoft", "windows_server_2016", None, "windows-server", True, None, None, None),
    ("os", "windows_server_2019", "Windows Server 2019", "o", "microsoft", "windows_server_2019", None, "windows-server", True, None, None, None),
    ("os", "windows_server_2022", "Windows Server 2022", "o", "microsoft", "windows_server_2022", None, "windows-server", True, None, None, None),
    ("os", "windows_server_2025", "Windows Server 2025", "o", "microsoft", "windows_server_2025", None, "windows-server", True, None, None, None),
    ("os", "windows_10_22h2", "Windows 10 22H2", "o", "microsoft", "windows_10_22h2", None, "windows", True, None, None, None),
    ("os", "windows_11_22h2", "Windows 11 22H2", "o", "microsoft", "windows_11_22h2", None, "windows", True, None, None, None),
    ("os", "windows_11_23h2", "Windows 11 23H2", "o", "microsoft", "windows_11_23h2", None, "windows", True, None, None, None),
    ("os", "windows_11_24h2", "Windows 11 24H2", "o", "microsoft", "windows_11_24h2", None, "windows", True, None, None, None),
    ("os", "windows_11_25h2", "Windows 11 25H2", "o", "microsoft", "windows_11_25h2", None, "windows", True, None, None, None),
    ("os", "rhel", "Red Hat Enterprise Linux", "o", "redhat", "enterprise_linux", None, "rhel", False, None, None, "배포판 백포트 특성상 NVD 자동 매칭 기본 비활성"),
    ("os", "centos", "CentOS", "o", "centos", "centos", None, "centos", False, None, None, "배포판 백포트 특성상 NVD 자동 매칭 기본 비활성"),
    ("os", "rocky", "Rocky Linux", "o", "rockylinux", "rocky_linux", None, "rocky-linux", False, None, None, "배포판 백포트 특성상 NVD 자동 매칭 기본 비활성"),
    ("os", "almalinux", "AlmaLinux", "o", "almalinux", "almalinux", None, "almalinux", False, None, None, "배포판 백포트 특성상 NVD 자동 매칭 기본 비활성"),
    ("os", "ubuntu", "Ubuntu", "o", "canonical", "ubuntu_linux", None, "ubuntu", False, None, None, "배포판 백포트 특성상 NVD 자동 매칭 기본 비활성"),
    ("os", "debian", "Debian", "o", "debian", "debian_linux", None, "debian", False, None, None, "배포판 백포트 특성상 NVD 자동 매칭 기본 비활성"),
    ("os", "sles", "SUSE Linux Enterprise Server", "o", "suse", "linux_enterprise_server", None, "sles", False, None, None, "배포판 백포트 특성상 NVD 자동 매칭 기본 비활성"),
    ("os", "oracle_linux", "Oracle Linux", "o", "oracle", "linux", None, "oracle-linux", False, None, None, "배포판 백포트 특성상 NVD 자동 매칭 기본 비활성"),
    # ---- OS packages (opt-in) ---------------------------------------------
    ("package", "openssl", "OpenSSL", "a", "openssl", "openssl", None, "openssl", False, ["openssl", "openssl-libs", "libssl3", "libssl1.1"], None, "OS 패키지: 활성화 시 결과는 '추가 확인 필요'로 분류"),
    ("package", "openssh", "OpenSSH", "a", "openbsd", "openssh", None, None, False, ["openssh-server", "openssh"], None, "OS 패키지: 활성화 시 결과는 '추가 확인 필요'로 분류"),
]

_FIELDS = (
    "kind", "product_key", "display_name", "cpe_part", "cpe_vendor", "cpe_product",
    "cpe_alt", "eol_slug", "nvd_sync", "aliases", "cpe_version_tag", "note",
)

DEFAULT_CATALOG: list[dict] = [dict(zip(_FIELDS, row)) for row in _ROWS]

# Server role classification used by topology (WEB / WAS / DB ...).
ROLE_BY_PRODUCT = {
    "apache_httpd": "WEB", "nginx": "WEB", "iis": "WEB", "webtob": "WEB",
    "tomcat": "WAS", "jboss_eap": "WAS", "wildfly": "WAS", "weblogic": "WAS",
    "websphere": "WAS", "jeus": "WAS",
    "kafka": "MQ", "rabbitmq": "MQ", "redis": "CACHE",
}

# Windows build number -> product key (client and server share some builds).
WINDOWS_CLIENT_BUILDS = {
    19045: "windows_10_22h2",
    22621: "windows_11_22h2",
    22631: "windows_11_23h2",
    26100: "windows_11_24h2",
    26200: "windows_11_25h2",
}

LINUX_DISTRO_KEYS = {
    "rhel": "rhel", "redhat": "rhel", "centos": "centos", "rocky": "rocky",
    "almalinux": "almalinux", "ubuntu": "ubuntu", "debian": "debian",
    "sles": "sles", "sles_sap": "sles", "suse": "sles", "ol": "oracle_linux",
    "oracle": "oracle_linux", "oraclelinux": "oracle_linux",
}

MSSQL_YEAR_BY_MAJOR = {17: "2025", 16: "2022", 15: "2019", 14: "2017", 13: "2016", 12: "2014", 11: "2012"}
