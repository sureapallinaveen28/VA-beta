"""Plugin that checks for SMTP vulnerabilities and misconfigurations."""

import socket
from typing import Iterable

from .base import Plugin


class SMTPPlugin(Plugin):
    """Checks for SMTP vulnerabilities and misconfigurations."""

    @property
    def name(self) -> str:
        return "SMTP Security Checker"

    @property
    def description(self) -> str:
        return "Detects SMTP open relay and other security issues."

    @property
    def severity(self) -> str:
        return "high"

    def scan(self, target: str, port: int, service: str, banner: str = "") -> Iterable[dict]:
        if service not in ("smtp", "smtps") and port not in (25, 465, 587):
            return []

        findings = []

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((target, port))
            
            # Read welcome message
            welcome = sock.recv(1024).decode("utf-8", errors="ignore")
            
            # Check SMTP version from banner
            if "Postfix" in welcome or "postfix" in welcome:
                findings.append({
                    "id": "PLUGIN-SMTP-SERVER",
                    "title": "SMTP Server Identified",
                    "status": "info",
                    "port": port,
                    "service": service,
                    "target": target,
                    "details": f"Server: {welcome.strip()}",
                    "banner": banner,
                    "severity": "info",
                })
            
            # Check for open relay (basic test)
            try:
                sock.send(b"MAIL FROM:<test@example.com>\r\n")
                resp = sock.recv(1024).decode("utf-8", errors="ignore")
                
                sock.send(b"RCPT TO:<test@relaytest.com>\r\n")
                resp = sock.recv(1024).decode("utf-8", errors="ignore")
                
                # If we get 250 without authentication, might be open relay
                if "250" in resp:
                    findings.append({
                        "id": "PLUGIN-SMTP-RELAY",
                        "title": "Potential SMTP Open Relay",
                        "status": "potential",
                        "port": port,
                        "service": service,
                        "target": target,
                        "details": "SMTP server may allow open relay. Configure authentication requirements.",
                        "banner": banner,
                        "severity": "high",
                    })
            except Exception:
                pass
            
            # Check for VRFY (user enumeration)
            try:
                sock.send(b"VRFY root\r\n")
                resp = sock.recv(1024).decode("utf-8", errors="ignore")
                
                if "252" in resp or "550" not in resp:
                    findings.append({
                        "id": "PLUGIN-SMTP-VRFY",
                        "title": "SMTP VRFY Command Enabled",
                        "status": "potential",
                        "port": port,
                        "service": service,
                        "target": target,
                        "details": "VRFY command is enabled, allowing user enumeration. Consider disabling.",
                        "banner": banner,
                        "severity": "medium",
                    })
            except Exception:
                pass
            
            sock.close()
        except Exception:
            return []

        return findings

