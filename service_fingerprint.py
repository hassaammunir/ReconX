"""ReconX service fingerprinting: port hints, protocol probes and banner signatures (no nmap required)."""
from __future__ import annotations

import re

TOP_100 = [7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144, 179, 199,
           389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025,
           1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2375, 2717, 3000, 3128,
           3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001,
           6379, 6443, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200, 9999, 10000, 11211, 27017, 32768, 49152]
WEB_PORTS = [80, 443, 3000, 5000, 7001, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9443]
EXTRA_1000 = [1080, 1194, 1521, 2082, 2083, 2086, 2087, 2181, 2222, 2376, 3001, 3260, 4369, 4443, 4848, 5044, 5601,
              5672, 5984, 5985, 5986, 6000, 6666, 7000, 7001, 7443, 7474, 8001, 8002, 8086, 8089, 8161, 8180, 8200,
              8500, 8834, 9000, 9001, 9042, 9090, 9092, 9093, 9300, 9443, 9600, 10250, 10255, 15672, 50000, 50070]

PORT_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission",
    993: "imaps", 995: "pop3s", 1433: "ms-sql", 1521: "oracle", 2049: "nfs", 2375: "docker", 2376: "docker-tls",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc", 5984: "couchdb",
    5985: "winrm", 6379: "redis", 6443: "kubernetes-api", 8080: "http-proxy", 8443: "https-alt", 9200: "elasticsearch",
    10250: "kubelet", 11211: "memcached", 15672: "rabbitmq-mgmt", 27017: "mongodb",
}

# Services that should almost never be reachable from the internet: (severity, title, why)
RISKY_SERVICES = {
    23: ("high", "Telnet service exposed", "Telnet sends credentials in clear text."),
    21: ("medium", "FTP service exposed", "FTP transmits credentials in clear text."),
    445: ("high", "SMB service exposed to the internet", "SMB is a frequent target of wormable exploits."),
    139: ("medium", "NetBIOS service exposed", "NetBIOS leaks host information and widens attack surface."),
    135: ("medium", "MSRPC endpoint mapper exposed", "RPC services should not face the internet."),
    3389: ("medium", "RDP service exposed", "Internet-facing RDP is a primary ransomware entry point."),
    5900: ("high", "VNC service exposed", "VNC often has weak or no authentication."),
    3306: ("high", "MySQL database exposed", "Databases should only be reachable from application hosts."),
    5432: ("high", "PostgreSQL database exposed", "Databases should only be reachable from application hosts."),
    1433: ("high", "MS SQL Server exposed", "Databases should only be reachable from application hosts."),
    1521: ("high", "Oracle database listener exposed", "Databases should only be reachable from application hosts."),
    27017: ("high", "MongoDB exposed", "MongoDB instances are frequently left unauthenticated."),
    6379: ("high", "Redis exposed", "Redis has no authentication by default."),
    9200: ("high", "Elasticsearch exposed", "Elasticsearch often allows unauthenticated data access."),
    5984: ("high", "CouchDB exposed", "CouchDB admin party mode allows unauthenticated access."),
    11211: ("high", "Memcached exposed", "Memcached is unauthenticated and abused for DDoS amplification."),
    2375: ("critical", "Docker API exposed without TLS", "An open Docker API gives root on the host."),
    10250: ("high", "Kubelet API exposed", "The kubelet API can allow command execution in pods."),
    6443: ("medium", "Kubernetes API server exposed", "Control-plane APIs should be restricted to admin networks."),
    5985: ("medium", "WinRM exposed", "Remote management services should not face the internet."),
    2049: ("high", "NFS exposed", "NFS exports may be mountable from the internet."),
    111: ("medium", "RPCbind exposed", "Portmapper leaks RPC services and is abused for amplification."),
    15672: ("medium", "RabbitMQ management exposed", "Management UIs commonly keep default credentials."),
}

# (regex, service, product, version-group-index) applied to banners/responses
BANNER_SIGNATURES: list[tuple[re.Pattern, str, str, int]] = [
    (re.compile(r"SSH-[\d.]+-OpenSSH[_-]([\w.]+)", re.I), "ssh", "OpenSSH", 1),
    (re.compile(r"SSH-[\d.]+-dropbear[_-]?([\w.]+)?", re.I), "ssh", "Dropbear", 1),
    (re.compile(r"SSH-[\d.]+-([\w.\-]+)", re.I), "ssh", "", 1),
    (re.compile(r"220[- ].*ProFTPD ([\d.]+\w*)", re.I), "ftp", "ProFTPD", 1),
    (re.compile(r"220[- ].*vsFTPd ([\d.]+)", re.I), "ftp", "vsftpd", 1),
    (re.compile(r"220[- ].*Pure-FTPd", re.I), "ftp", "Pure-FTPd", 0),
    (re.compile(r"220[- ].*FileZilla Server(?: version)? ?([\d.]+)?", re.I), "ftp", "FileZilla Server", 1),
    (re.compile(r"220[- ].*Microsoft FTP", re.I), "ftp", "Microsoft IIS ftpd", 0),
    (re.compile(r"220[- ].*Postfix", re.I), "smtp", "Postfix", 0),
    (re.compile(r"220[- ].*Exim ([\d.]+)", re.I), "smtp", "Exim", 1),
    (re.compile(r"220[- ].*Microsoft ESMTP MAIL Service", re.I), "smtp", "Microsoft Exchange", 0),
    (re.compile(r"220[- ].*Sendmail ([\d.]+)", re.I), "smtp", "Sendmail", 1),
    (re.compile(r"\* OK.*Dovecot", re.I), "imap", "Dovecot", 0),
    (re.compile(r"\+OK.*Dovecot", re.I), "pop3", "Dovecot", 0),
    (re.compile(r"^\+PONG", re.M), "redis", "Redis", 0),
    (re.compile(r"redis_version:([\d.]+)"), "redis", "Redis", 1),
    (re.compile(r"-NOAUTH|-ERR.*auth", re.I), "redis", "Redis", 0),
    (re.compile(r"([\d.]+)-MariaDB", re.I), "mysql", "MariaDB", 1),
    (re.compile(r"\x0a(\d+\.\d+\.\d+)[\w.-]*\x00", re.S), "mysql", "MySQL", 1),
    (re.compile(r"Server: Apache/?([\d.]+)?", re.I), "http", "Apache httpd", 1),
    (re.compile(r"Server: nginx/?([\d.]+)?", re.I), "http", "nginx", 1),
    (re.compile(r"Server: Microsoft-IIS/([\d.]+)", re.I), "http", "Microsoft IIS", 1),
    (re.compile(r"Server: lighttpd/?([\d.]+)?", re.I), "http", "lighttpd", 1),
    (re.compile(r"Server: LiteSpeed", re.I), "http", "LiteSpeed", 0),
    (re.compile(r"Server: openresty/?([\d.]+)?", re.I), "http", "OpenResty", 1),
    (re.compile(r"Server: Jetty\(([\d.]+)", re.I), "http", "Jetty", 1),
    (re.compile(r"Server: Apache-Coyote", re.I), "http", "Apache Tomcat", 0),
    (re.compile(r"Server: cloudflare", re.I), "http", "Cloudflare", 0),
    (re.compile(r"\"cluster_name\".*\"number\"\s*:\s*\"([\d.]+)\"", re.S), "elasticsearch", "Elasticsearch", 1),
    (re.compile(r"\"couchdb\"\s*:\s*\"Welcome\".*\"version\"\s*:\s*\"([\d.]+)\"", re.S), "couchdb", "CouchDB", 1),
    (re.compile(r"\"ApiVersion\".*\"Version\"\s*:\s*\"([\d.]+)\"", re.S), "docker", "Docker", 1),
    (re.compile(r"^HTTP/1\.[01] \d{3}", re.M), "http", "", 0),
    (re.compile(r"VERSION ([\d.]+)\r\n"), "memcached", "memcached", 1),
    (re.compile(r"RFB (\d{3}\.\d{3})"), "vnc", "VNC", 1),
]

# what to send to elicit a banner, by port (None = wait for server-first banner)
PROBES = {
    80: b"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: ReconX\r\n\r\n",
    6379: b"PING\r\n",
    11211: b"version\r\n",
    9200: b"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n",
    5984: b"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n",
    2375: b"GET /version HTTP/1.0\r\nHost: {host}\r\n\r\n",
}
HTTP_LIKE = set(WEB_PORTS) | {81, 3128, 8008, 8009, 7070, 10000, 8001, 8002, 8086, 8089, 8180, 8200, 8500, 5601, 15672}


def ports_for_profile(profile: str, custom: str = "") -> list[int]:
    profile = (profile or "top100").lower()
    if profile == "web":
        return WEB_PORTS
    if profile == "top1000":
        return sorted(set(TOP_100 + EXTRA_1000 + WEB_PORTS))
    if profile == "full":
        return list(range(1, 65536))
    if profile == "custom" and custom:
        return parse_port_spec(custom)
    return sorted(set(TOP_100 + WEB_PORTS))


def parse_port_spec(spec: str) -> list[int]:
    ports: set[int] = set()
    for part in spec.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)


def fingerprint_banner(port: int, banner: str) -> dict:
    """Return {service, product, version} using signatures, falling back to the port hint."""
    for rx, service, product, grp in BANNER_SIGNATURES:
        m = rx.search(banner)
        if m:
            version = (m.group(grp) or "") if grp and m.lastindex and grp <= m.lastindex else ""
            if not product and service == "ssh":
                product = (m.group(1) or "").split("_")[0]
            if service == "http" and port in (443, 8443, 9443):
                service = "https"
            return {"service": service, "product": product, "version": version}
    return {"service": PORT_HINTS.get(port, "unknown"), "product": "", "version": ""}
