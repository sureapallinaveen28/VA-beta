"""Plugin that checks for SSL/TLS vulnerabilities and weak configurations."""

import ssl
import socket
from typing import Iterable

from .base import Plugin


class SSLTLSPlugin(Plugin):
    """Checks for SSL/TLS vulnerabilities and weak configurations."""

    @property
    def name(self) -> str:
        return "SSL/TLS Checker"

    @property
    def description(self) -> str:
        return "Detects weak SSL/TLS configurations and known TLS vulnerabilities."

    @property
    def severity(self) -> str:
        return "high"

    def scan(self, target: str, port: int, service: str, banner: str = "") -> Iterable[dict]:
        # Only check HTTPS ports
        if port not in (443, 8443, 993, 995, 465, 636) and service not in ("https",):
            return []

        findings = []

        # Check for SSLv2/SSLv3 (POODLE)
        weak_protocols = []
        for proto in [ssl.PROTOCOL_SSLv2, ssl.PROTOCOL_SSLv3, ssl.PROTOCOL_TLSv1, ssl.PROTOCOL_TLSv1_1]:
            try:
                context = ssl.SSLContext(proto)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                with socket.create_connection((target, port), timeout=3) as sock:
                    with context.wrap_socket(sock, server_hostname=target) as ssock:
                        version = ssock.version()
                        if version in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
                            weak_protocols.append(version)
            except Exception:
                pass

        if weak_protocols:
            findings.append({
                "id": "PLUGIN-SSL-WEAK-PROTOCOLS",
                "title": "Weak SSL/TLS protocols enabled",
                "status": "potential",
                "port": port,
                "service": service,
                "target": target,
                "details": f"Weak protocols detected: {', '.join(weak_protocols)}. Disable SSLv2, SSLv3, TLSv1.0 and TLSv1.1.",
                "banner": banner,
                "severity": "high",
            })

        # Check certificate info
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((target, port), timeout=3) as sock:
                with context.wrap_socket(sock, server_hostname=target) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    
                    # Check weak ciphers
                    if cipher and cipher[2] < 128:
                        findings.append({
                            "id": "PLUGIN-SSL-WEAK-CIPHER",
                            "title": "Weak SSL/TLS cipher in use",
                            "status": "potential",
                            "port": port,
                            "service": service,
                            "target": target,
                            "details": f"Weak cipher: {cipher[0]} ({cipher[2]} bits). Use AES-128 or stronger.",
                            "banner": banner,
                            "severity": "medium",
                        })

                    # Check for certificate expiration
                    if cert and "notAfter" in cert:
                        findings.append({
                            "id": "PLUGIN-SSL-CERT-INFO",
                            "title": "SSL Certificate Information",
                            "status": "info",
                            "port": port,
                            "service": service,
                            "target": target,
                            "details": f"Certificate expires: {cert.get('notAfter', 'Unknown')}",
                            "banner": banner,
                            "severity": "info",
                        })
        except Exception:
            pass

        return findings

