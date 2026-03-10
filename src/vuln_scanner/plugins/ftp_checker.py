"""Plugin that checks for FTP vulnerabilities and misconfigurations."""

import socket
from typing import Iterable

from .base import Plugin


class FTPPlugin(Plugin):
    """Checks for FTP vulnerabilities and misconfigurations."""

    @property
    def name(self) -> str:
        return "FTP Security Checker"

    @property
    def description(self) -> str:
        return "Detects FTP anonymous access and other security issues."

    @property
    def severity(self) -> str:
        return "high"

    def scan(self, target: str, port: int, service: str, banner: str = "") -> Iterable[dict]:
        if service != "ftp" and port != 21:
            return []

        findings = []

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((target, port))
            
            # Read welcome message
            welcome = sock.recv(1024).decode("utf-8", errors="ignore")
            
            # Try anonymous login
            try:
                sock.send(b"USER anonymous\r\n")
                resp = sock.recv(1024).decode("utf-8", errors="ignore")
                
                if "331" in resp:  # Password required
                    sock.send(b"PASS anonymous@example.com\r\n")
                    resp = sock.recv(1024).decode("utf-8", errors="ignore")
                    
                    if "230" in resp:  # Login successful
                        findings.append({
                            "id": "PLUGIN-FTP-ANONYMOUS",
                            "title": "FTP Anonymous Access Enabled",
                            "status": "potential",
                            "port": port,
                            "service": service,
                            "target": target,
                            "details": "FTP server allows anonymous access. Disable or restrict this access.",
                            "banner": banner,
                            "severity": "high",
                        })
            except Exception:
                pass
            
            sock.close()
        except Exception:
            return []

        return findings

