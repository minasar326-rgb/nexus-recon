"""Port specs, top-port lists, service-name table and OUI hints."""
from __future__ import annotations

from typing import List

TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 119, 123, 135, 137, 139, 143, 161, 179, 389, 443, 445,
             465, 514, 515, 587, 631, 636, 873, 993, 995, 1080, 1433, 1521, 1723, 2049, 2181, 2375,
             2376, 3000, 3128, 3306, 3389, 4443, 5000, 5060, 5432, 5601, 5672, 5900, 5901, 5984, 5985,
             5986, 6379, 6443, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9092, 9200,
             9300, 9443, 10000, 11211, 15672, 27017, 27018, 50000]

SERVICE_NAMES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    111: "rpcbind", 119: "nntp", 123: "ntp", 135: "msrpc", 137: "netbios-ns", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 179: "bgp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    514: "syslog", 515: "printer", 587: "submission", 631: "ipp", 636: "ldaps", 873: "rsync",
    993: "imaps", 995: "pop3s", 1080: "socks", 1433: "mssql", 1521: "oracle", 1723: "pptp",
    2049: "nfs", 2181: "zookeeper", 2375: "docker", 2376: "docker-tls", 3000: "http-alt",
    3128: "squid", 3306: "mysql", 3389: "rdp", 4443: "https-alt", 5000: "http-alt", 5060: "sip",
    5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc", 5901: "vnc", 5984: "couchdb",
    5985: "winrm", 5986: "winrm-tls", 6379: "redis", 6443: "kubernetes-api", 7001: "weblogic",
    8000: "http-alt", 8008: "http-alt", 8080: "http-proxy", 8081: "http-alt", 8088: "http-alt",
    8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt", 9092: "kafka",
    9200: "elasticsearch", 9300: "elasticsearch", 9443: "https-alt", 10000: "webmin",
    11211: "memcached", 15672: "rabbitmq-mgmt", 27017: "mongodb", 27018: "mongodb", 50000: "db2",
}

HTTP_PORTS = {80, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090, 5601, 5984, 9200,
              10000, 15672, 631}
TLS_PORTS = {443, 465, 636, 993, 995, 2376, 4443, 5986, 6443, 8443, 9443}

QUICK = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432,
         5900, 6379, 8080, 8443, 9200, 27017]


class PortSpecError(ValueError):
    pass


def parse_ports(spec: str) -> List[int]:
    """'22,80,8000-8100' | 'top' | 'quick' | 'all'  ->  sorted unique ports."""
    spec = spec.strip().lower()
    if spec == "top":
        return sorted(TOP_PORTS)
    if spec == "quick":
        return sorted(QUICK)
    if spec == "all":
        return list(range(1, 65536))
    out = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                a, b = (int(x) for x in part.split("-", 1))
                if a > b:
                    raise PortSpecError(f"reversed range {part!r}")
                rng = range(a, b + 1)
                if rng[0] < 1 or rng[-1] > 65535:
                    raise PortSpecError(f"port out of range 1-65535: {part!r}")
                out.update(rng)
            else:
                p = int(part)
                if not 1 <= p <= 65535:
                    raise PortSpecError(f"port out of range 1-65535: {part!r}")
                out.add(p)
        except ValueError as e:
            if isinstance(e, PortSpecError):
                raise
            raise PortSpecError(f"invalid port spec {part!r}") from None
    if not out:
        raise PortSpecError("empty port spec")
    return sorted(out)


def format_ports(ports: List[int]) -> str:
    """Inverse of parse_ports (compact ranges)."""
    ports = sorted(set(ports))
    if not ports:
        return ""
    out, start, prev = [], ports[0], ports[0]
    for p in ports[1:] + [None]:
        if p is not None and p == prev + 1:
            prev = p
            continue
        out.append(str(start) if start == prev else f"{start}-{prev}")
        if p is not None:
            start = prev = p
    return ",".join(out)


def service_name(port: int) -> str:
    return SERVICE_NAMES.get(port, "unknown")
