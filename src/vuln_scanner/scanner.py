"""Network scanning functionality."""

import socket
import urllib.parse
from contextlib import closing
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .plugins import load_plugins


# Comprehensive list of common ports for scanning
DEFAULT_PORTS = [
    # Web Services
    80, 443, 8080, 8443, 8000, 8888, 9000, 9090, 3000, 5000, 
    # Mail
    25, 110, 143, 465, 587, 993, 995,
    # File Transfer
    21, 22, 23, 69, 115, 139, 445, 2222, 2121,
    # Remote Access
    22, 23, 3389, 5900, 5901, 6000, 6001,
    # Database
    1433, 3306, 5432, 27017, 6379, 9200, 9300,
    # DNS/DHCP
    53, 67, 68, 123, 161, 162,
    # Message Queuing
    5672, 61613, 61614, 1883, 8883,
    # Management
    111, 2049, 514, 1514,
    # Application Specific
    8081, 8082, 8083, 8084, 8085, 8086, 8087, 8089, 8111, 8126,
    # VPN/Security
    443, 445, 1723, 500, 4500, 1194, 4444,
    # Other Common
    137, 138, 139, 161, 162, 389, 636, 514, 515,
]

# All TCP ports (1-65535) - for full scan mode
ALL_TCP_PORTS = list(range(1, 65536))

# Comprehensive port to service mapping
PORT_TO_SERVICE = {
    # Well-known ports (0-1023)
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    69: "tftp",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    162: "snmptrap",
    179: "bgp",
    194: "irc",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "syslog",
    515: "printer",
    587: "submission",
    636: "ldaps",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "mssql",
    1434: "mssql-udp",
    1521: "oracle",
    1723: "pptp",
    2049: "nfs",
    2082: "cpanel",
    2083: "cpanel-ssl",
    2181: "zookeeper",
    2375: "docker",
    2376: "docker-tls",
    3000: "nodejs",
    3306: "mysql",
    3389: "rdp",
    4369: "epmd",
    5000: "uplink",
    5060: "sip",
    5432: "postgres",
    5672: "amqp",
    5900: "vnc",
    5901: "vnc",
    6379: "redis",
    6443: "kubernetes",
    8000: "http-alt",
    8008: "http-alt",
    8009: "ajp13",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "http-alt",
    9000: "sonarqube",
    9090: "prometheus",
    9091: "elasticsearch",
    9200: "elasticsearch",
    9300: "elasticsearch",
    9999: "zabbix",
    10000: "webmin",
    11211: "memcached",
    15672: "rabbitmq",
    18883: "node-exporter",
    27017: "mongodb",
    27018: "mongodb",
    27019: "mongodb",
    28017: "mongodb-web",
    50000: "sap",
    
    # Additional registered ports
    102: "x400",
    104: "acr-nema",
    109: "pop2",
    115: "sftp",
    118: "sql-services",
    150: "sql-net",
    156: "sqlservice",
    389: "ldap",
    427: "svrloc",
    444: "snmp",
    445: "microsoft-ds",
    464: "kpasswd",
    465: "smtps",
    497: "retrospect",
    510: "tam",
    514: "shell",
    515: "lpd",
    517: "talk",
    518: "ntalk",
    520: "efinger",
    525: "time",
    526: "timed",
    530: "courier",
    531: "conference",
    532: "netnews",
    540: "uucp",
    543: "klogin",
    544: "kshell",
    545: "macfile",
    554: "rtsp",
    560: "rmonitor",
    561: "monitor",
    562: "chshell",
    564: "9pfs",
    565: "whoami",
    587: "submission",
    600: "x11",
    611: "npmp-local",
    612: "hmpmg",
    631: "ipp",
    636: "ldaps",
    674: "afp",
    990: "ftps",
    993: "imaps",
    995: "pop3s",
    1010: "barracuda",
    1021: "exp1",
    1022: "exp2",
    1025: "blackjack",
    1026: "calendar",
    1027: "call-legacy",
    1028: "call-it",
    1029: "passwrd",
    1080: "socks",
    1194: "openvpn",
    1214: "kazaa",
    1220: "qt-server",
    1234: "hotline",
    1241: "nessus",
    1337: "waste",
    1433: "mssql",
    1434: "mssql-m",
    1494: "citrix",
    1521: "oracle",
    1524: "ingres",
    1604: "citrix-ica",
    1723: "pptp",
    1755: "mms",
    1812: "radius",
    1813: "radacct",
    1883: "mqtt",
    2000: "cisco-sccp",
    2001: "cisco-sccp",
    2044: "bmc",
    2045: "bmc",
    2082: "cpanel",
    2083: "cpanel-ssl",
    2095: "webmail",
    2096: "webmail-ssl",
    2121: "ftp-proxy",
    2144: "ozhooter",
    2161: "apc-2161",
    2301: "compaq",
    2375: "docker",
    2376: "docker-tls",
    2381: "compaq-ssl",
    2427: "grafiti",
    2533: "avant",
    2601: "zebra",
    2602: "zebra",
    2604: "zebra",
    2701: "snap",
    3000: "dev",
    3128: "squid",
    3300: "oracle-ems",
    3389: "rdp",
    3632: "distcc",
    4369: "epmd",
    4899: "radmin",
    5000: "upnp",
    5007: "plato",
    5009: "airport",
    5051: "ida",
    5060: "sip",
    5190: "aim",
    5357: "wssapi",
    5432: "postgres",
    5631: "pcanywhere",
    5666: "nrpe",
    5800: "vnc-http",
    5900: "vnc",
    5901: "vnc",
    6000: "x11",
    6001: "x11",
    6346: "gnutella",
    6443: "k8s-api",
    6660: "irc",
    6667: "irc",
    6679: "irc-ssl",
    6697: "irc-ssl",
    6881: "bittorrent",
    6969: "bittorrent-tracker",
    7100: "font-service",
    8000: "http-alt",
    8008: "http-alt",
    8009: "ajp13",
    8080: "http-proxy",
    8081: "http-alt",
    8082: "http-alt",
    8083: "http-alt",
    8084: "http-alt",
    8085: "http-alt",
    8086: "http-alt",
    8087: "http-alt",
    8088: "http-alt",
    8089: "http-alt",
    8090: "http-alt",
    8111: "mtl",
    8112: "mtl",
    8126: "apollo",
    8140: " puppet",
    8443: "https-alt",
    8888: "http-alt",
    9000: "sonarqube",
    9001: "tor-orport",
    9002: "tor-orport",
    9003: "tor-orport",
    9009: " graviton",
    9090: "prometheus",
    9091: "elastic",
    9092: "kafka",
    9093: "prometheus-push",
    9100: "p910nd",
    9200: "elasticsearch",
    9300: "elasticsearch",
    9418: "git",
    9999: "zabbix",
    10000: "webmin",
    11211: "memcached",
    12000: "couchdb",
    12345: "netbus",
    13364: "caulker",
    15672: "rabbitmq",
    16080: "osx",
    18091: "memcached-ssl",
    18092: "memcached-ssl",
    18883: "node-exp",
    20000: "dnp",
    20001: "dnp-ssl",
    20720: "k805pv",
    27017: "mongodb",
    27018: "mongodb",
    27019: "mongodb",
    28017: "mongodb-web",
    50000: "sap",
    50070: "hadoop",
    51433: "sarus",
    51966: "sarus",
    60000: "dropbox",
    60010: "hadoop",
    60020: "hadoop",
}


# Load plugin instances on import. Plugins should be light-weight.
PLUGINS = load_plugins("vuln_scanner.plugins")


def _parse_ports(vulns: Iterable[Dict[str, str]]) -> Set[int]:
    """Extract ports from vulnerability records."""

    ports: Set[int] = set()
    for v in vulns:
        if port := v.get("port"):
            try:
                ports.add(int(port))
            except (ValueError, TypeError):
                continue
        if ports_field := v.get("ports"):
            for p in str(ports_field).split(","):
                try:
                    ports.add(int(p.strip()))
                except (ValueError, TypeError):
                    continue

    return ports


def parse_target(target: str) -> Tuple[str, Optional[int], str]:
    """Parse target which can be IP, hostname, or URL.
    
    Returns:
        tuple: (hostname/ip, port if specified, original target)
    """
    # If it's a URL, parse it
    if "://" in target:
        parsed = urllib.parse.urlparse(target)
        host = parsed.hostname or ""
        port = parsed.port
        return host, port, target
    
    # Check if port is specified in the target
    if ":" in target:
        # Handle IPv6
        if target.startswith("["):
            # [IPv6]:port format
            end_bracket = target.find("]")
            if end_bracket != -1:
                host = target[1:end_bracket]
                if end_bracket + 1 < len(target) and target[end_bracket + 1] == ":":
                    try:
                        port = int(target[end_bracket + 2:])
                    except ValueError:
                        port = None
                else:
                    port = None
                return host, port, target
        else:
            # IPv4:port or hostname:port
            parts = target.rsplit(":", 1)
            if len(parts) == 2:
                try:
                    port = int(parts[1])
                    return parts[0], port, target
                except ValueError:
                    pass
    
    return target, None, target


def resolve_hostname(hostname: str) -> Optional[str]:
    """Resolve hostname to IP address.
    
    Returns:
        IP address as string or None if resolution fails
    """
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None


def _identify_service(banner: str, port: int) -> str:
    """Identify service based on banner and port.
    
    Args:
        banner: Service banner grabbed from the port
        port: Port number
        
    Returns:
        Identified service name
    """
    banner_lower = banner.lower()
    
    # Check banner for service identification
    if "ssh-" in banner_lower:
        return "ssh"
    if "http/" in banner_lower or "get " in banner_lower or "post " in banner_lower:
        return "http"
    if "220-" in banner_lower and ("ftp" in banner_lower or "220 " in banner_lower):
        return "ftp"
    if "220-" in banner_lower and "smtp" in banner_lower:
        return "smtp"
    if "* ok" in banner_lower and "imap" in banner_lower:
        return "imap"
    if "+ ok" in banner_lower and "pop" in banner_lower:
        return "pop3"
    if "mysql" in banner_lower:
        return "mysql"
    if "postgresql" in banner_lower or "psql" in banner_lower:
        return "postgres"
    if "mongodb" in banner_lower:
        return "mongodb"
    if "redis" in banner_lower:
        return "redis"
    if "ssh" in banner_lower:
        return "ssh"
    if "smtp" in banner_lower or "mail" in banner_lower:
        return "smtp"
    if "dns" in banner_lower:
        return "dns"
    if "ldap" in banner_lower:
        return "ldap"
    if "smb" in banner_lower or "microsoft-ds" in banner_lower:
        return "smb"
    if "rdp" in banner_lower or "xrdp" in banner_lower:
        return "rdp"
    if "vnc" in banner_lower:
        return "vnc"
    if "telnet" in banner_lower:
        return "telnet"
    if "ftp" in banner_lower:
        return "ftp"
    if "oracle" in banner_lower:
        return "oracle"
    if "snmp" in banner_lower:
        return "snmp"
    if "zabbix" in banner_lower:
        return "zabbix"
    if "nginx" in banner_lower:
        return "nginx"
    if "apache" in banner_lower:
        return "apache"
    if "iis" in banner_lower or "microsoft" in banner_lower:
        return "iis"
    if "jetty" in banner_lower:
        return "jetty"
    if "tomcat" in banner_lower:
        return "tomcat"
    if "node" in banner_lower:
        return "nodejs"
    if "python" in banner_lower:
        return "python"
    if "ruby" in banner_lower:
        return "ruby"
    if "elasticsearch" in banner_lower:
        return "elasticsearch"
    if "kibana" in banner_lower:
        return "kibana"
    if "prometheus" in banner_lower:
        return "prometheus"
    if "grafana" in banner_lower:
        return "grafana"
    if "rabbitmq" in banner_lower:
        return "rabbitmq"
    if "kafka" in banner_lower:
        return "kafka"
    if "zookeeper" in banner_lower:
        return "zookeeper"
    if "hadoop" in banner_lower:
        return "hadoop"
    if "docker" in banner_lower:
        return "docker"
    if "kubernetes" in banner_lower or "k8s" in banner_lower:
        return "kubernetes"
    
    # Fall back to port-based mapping
    return PORT_TO_SERVICE.get(port, "unknown")


def _is_vuln_match(vuln: Dict[str, str], port: int, service: Optional[str]) -> bool:
    """Determine if a vulnerability record matches a given open port/service."""

    if vuln_port := vuln.get("port"):
        try:
            if int(vuln_port) == port:
                return True
        except (TypeError, ValueError):
            pass

    if vuln_service := vuln.get("service"):
        if service and vuln_service.strip().lower() == service.lower():
            return True

    return False


def _is_port_open(target: str, port: int, timeout: float = 1.0) -> bool:
    """Check if a TCP port is open on the target."""

    try:
        with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
            sock.settimeout(timeout)
            sock.connect((target, port))
            return True
    except (OSError, socket.timeout):
        return False


def _grab_banner(target: str, port: int, timeout: float = 1.0, recv_bytes: int = 2048) -> str:
    """Grab a service banner by connecting and reading initial bytes."""

    try:
        with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
            sock.settimeout(timeout)
            sock.connect((target, port))
            try:
                data = sock.recv(recv_bytes)
                return data.decode("utf-8", errors="ignore").strip()
            except Exception:
                return ""
    except (OSError, socket.timeout):
        return ""


def _get_service_info(target: str, port: int, timeout: float = 1.0) -> Dict[str, str]:
    """Get detailed service information for a port.
    
    Returns dict with service name, version, and other info from banner.
    """
    info = {
        "service": PORT_TO_SERVICE.get(port, "unknown"),
        "banner": "",
        "version": "",
        "os": "",
    }
    
    banner = _grab_banner(target, port, timeout=timeout)
    if banner:
        info["banner"] = banner
        # Try to identify service from banner
        info["service"] = _identify_service(banner, port)
        
        # Try to extract version info
        import re
        # Look for version patterns like "Version 1.2.3" or "v1.2.3"
        version_match = re.search(r'[vV]ersion\s*[:=]?\s*(\d+[\d.]+)', banner)
        if version_match:
            info["version"] = version_match.group(1)
        
        # Look for product names
        if "OpenSSH" in banner:
            info["service"] = "ssh"
            ssh_ver = re.search(r'OpenSSH_(\d+[\d.]+\w*)', banner)
            if ssh_ver:
                info["version"] = ssh_ver.group(1)
        elif "Apache" in banner:
            info["service"] = "http"
            apache_ver = re.search(r'Apache/(\d+[\d.]+)', banner)
            if apache_ver:
                info["version"] = apache_ver.group(1)
        elif "nginx" in banner.lower():
            info["service"] = "nginx"
            nginx_ver = re.search(r'nginx/(\d+[\d.]+)', banner)
            if nginx_ver:
                info["version"] = nginx_ver.group(1)
        elif "Microsoft-IIS" in banner:
            info["service"] = "iis"
            iis_ver = re.search(r'Microsoft-IIS/(\d+[\d.]+)', banner)
            if iis_ver:
                info["version"] = iis_ver.group(1)
    
    return info


def scan_target(
    target: str,
    vulns: Iterable[Dict[str, str]],
    ports: Optional[Iterable[int]] = None,
    timeout: float = 1.0,
    threads: int = 10,
    plugins: Optional[List] = None,
    enable_plugins: Optional[Iterable[str]] = None,
    disable_plugins: Optional[Iterable[str]] = None,
    banner_bytes: int = 1024,
    scan_mode: str = "quick",
) -> List[Dict[str, str]]:
    """Scan the target for open ports and correlate with vulnerability data.

    Args:
        target: Hostname or IP to scan.
        vulns: Vulnerability records to correlate.
        ports: Optional list of ports to scan.
        timeout: Socket timeout in seconds.
        threads: Number of worker threads to use for the scan.
        plugins: Optional list of plugin instances to invoke for each open port.
        banner_bytes: Number of bytes to read when grabbing a banner.
        scan_mode: Scan mode - "quick" (common ports), "full" (all 65535 ports), 
                   "web" (web ports), or "custom" (user specified).
    """

    scan_results: List[Dict[str, str]] = []

    # Determine which ports to scan based on mode
    if scan_mode == "full":
        # Full scan - all TCP ports
        ports_to_scan = set(ALL_TCP_PORTS)
    elif scan_mode == "quick":
        # Quick scan - common ports
        ports_to_scan = set(DEFAULT_PORTS)
    elif scan_mode == "web":
        # Web-focused scan
        web_ports = [80, 443, 8080, 8443, 8000, 8888, 9000, 9090, 3000, 5000, 
                     8111, 8126, 8009, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8089, 8090]
        ports_to_scan = set(web_ports)
    else:
        # Custom mode - use provided ports or default
        ports_to_scan = set(DEFAULT_PORTS)
    
    # Add ports from vulns
    ports_to_scan.update(_parse_ports(vulns))
    
    # Add user-specified ports
    if ports:
        ports_to_scan.update(set(ports))

    if plugins is None:
        plugins = PLUGINS

    if enable_plugins:
        enabled = {n.strip().lower() for n in enable_plugins if n}
        plugins = [p for p in plugins if p.name.strip().lower() in enabled]

    if disable_plugins:
        disabled = {n.strip().lower() for n in disable_plugins if n}
        plugins = [p for p in plugins if p.name.strip().lower() not in disabled]

    def scan_port(port: int) -> List[Dict[str, str]]:
        # Get service info (includes banner grabbing)
        service_info = _get_service_info(target, port, timeout=timeout)
        service = service_info.get("service", "unknown")
        banner = service_info.get("banner", "")
        
        is_open = _is_port_open(target, port, timeout=timeout)

        port_results: List[Dict[str, str]] = []
        port_results.append(
            {
                "id": f"port-{port}",
                "title": f"Port {port} ({service})",
                "status": "open" if is_open else "closed",
                "port": port,
                "service": service,
                "target": target,
                "banner": banner,
                "version": service_info.get("version", ""),
                "severity": "info",
            }
        )

        if not is_open:
            return port_results

        # Run any installed plugins for this open port
        for plugin in plugins:
            try:
                for finding in plugin.scan(target, port, service or "", banner=banner):
                    finding.setdefault("severity", getattr(plugin, "severity", "medium"))
                    finding.setdefault("plugin", getattr(plugin, "name", "unknown"))
                    port_results.append(finding)
            except Exception:
                # Plugins should not break the scan.
                continue

        # Correlate open ports to provided vulnerability data
        for vuln in vulns:
            if _is_vuln_match(vuln, port, service):
                port_results.append(
                    {
                        "id": vuln.get("id", "unknown"),
                        "title": vuln.get("title", "(no title)"),
                        "status": "potential",
                        "port": port,
                        "service": service,
                        "target": target,
                        "details": "Open port matches vulnerability criteria.",
                        "severity": vuln.get("severity", "medium"),
                    }
                )

        return port_results

    # Parallelize port scanning
    from concurrent.futures import ThreadPoolExecutor, as_completed

    # For full scan, use more threads for faster scanning
    actual_threads = threads
    if scan_mode == "full":
        actual_threads = min(threads * 4, 200)  # Scale up for full scan
    
    with ThreadPoolExecutor(max_workers=actual_threads) as executor:
        future_to_port = {executor.submit(scan_port, p): p for p in sorted(ports_to_scan)}
        for future in as_completed(future_to_port):
            try:
                scan_results.extend(future.result())
            except Exception:
                continue

    return scan_results

