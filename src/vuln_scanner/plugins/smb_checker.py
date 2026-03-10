"""Plugin that checks for SMB vulnerabilities and misconfigurations."""

import socket
from typing import Iterable

from .base import Plugin


class SMBPlugin(Plugin):
    """Checks for SMB vulnerabilities and misconfigurations."""

    @property
    def name(self) -> str:
        return "SMB Security Checker"

    @property
    def description(self) -> str:
        return "Detects SMB vulnerabilities and weak configurations."

    @property
    def severity(self) -> str:
        return "high"

    def scan(self, target: str, port: int, service: str, banner: str = "") -> Iterable[dict]:
        if service != "smb" and port not in (139, 445):
            return []

        findings = []

        # Analyze banner or try to get SMB negotiation
        if banner:
            # Check for old Windows versions
            if "Windows 5" in banner or "Windows XP" in banner:
                findings.append({
                    "id": "PLUGIN-SMB-OLD-OS",
                    "title": "Legacy Windows SMB Detected",
                    "status": "potential",
                    "port": port,
                    "service": service,
                    "target": target,
                    "details": f"Legacy Windows version detected. {banner.strip()}",
                    "banner": banner,
                    "severity": "high",
                })

        # Try SMB negotiation
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((target, port))
            
            # SMB negotiation request (SMB 2/3 greeting)
            # This is a simplified check - real SMB testing would need more complex protocol handling
            smb_greeting = b"\x00\x00\x00\xff\xfe\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            sock.send(smb_greeting)
            
            data = sock.recv(1024)
            sock.close()
            
            if data:
                findings.append({
                    "id": "PLUGIN-SMB-INFO",
                    "title": "SMB Service Detected",
                    "status": "info",
                    "port": port,
                    "service": service,
                    "target": target,
                    "details": f"SMB service is responding on port {port}",
                    "banner": banner,
                    "severity": "info",
                })
                
                # Check for SMBv1 (vulnerable)
                if b"\xfe\xff" in data or len(data) < 4:
                    findings.append({
                        "id": "PLUGIN-SMB-V1",
                        "title": "SMBv1 Protocol Enabled",
                        "status": "potential",
                        "port": port,
                        "service": service,
                        "target": target,
                        "details": "SMBv1 may be enabled. Disable SMBv1 to prevent WannaCry/Petya attacks.",
                        "banner": banner,
                        "severity": "critical",
                    })
        except Exception:
            pass

        return findings

