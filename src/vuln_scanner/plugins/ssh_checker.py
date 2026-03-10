"""Plugin that checks for SSH vulnerabilities and weak configurations."""

import socket
from typing import Iterable

from .base import Plugin


class SSHPlugin(Plugin):
    """Checks for SSH vulnerabilities and weak configurations."""

    @property
    def name(self) -> str:
        return "SSH Security Checker"

    @property
    def description(self) -> str:
        return "Detects weak SSH configurations and known SSH vulnerabilities."

    @property
    def severity(self) -> str:
        return "high"

    def scan(self, target: str, port: int, service: str, banner: str = "") -> Iterable[dict]:
        if service != "ssh" and port != 22:
            return []

        findings = []

        # Analyze banner
        if banner:
            # Check for old SSH versions
            if "OpenSSH_7" in banner or "OpenSSH_6" in banner or "OpenSSH_5" in banner:
                findings.append({
                    "id": "PLUGIN-SSH-OLD-VERSION",
                    "title": "Old SSH Version Detected",
                    "status": "potential",
                    "port": port,
                    "service": service,
                    "target": target,
                    "details": f"Old OpenSSH version detected: {banner.strip()}. Consider upgrading.",
                    "banner": banner,
                    "severity": "medium",
                })
            
            # Check for SSHv1 (very old)
            if "SSH-1." in banner:
                findings.append({
                    "id": "PLUGIN-SSH-V1",
                    "title": "SSHv1 Protocol Enabled",
                    "status": "potential",
                    "port": port,
                    "service": service,
                    "target": target,
                    "details": "SSH protocol version 1 is enabled. This is deprecated and insecure.",
                    "banner": banner,
                    "severity": "high",
                })

        # Try to get more info via socket
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((target, port))
            data = sock.recv(1024).decode("utf-8", errors="ignore")
            sock.close()
            
            if "SSH-" in data:
                findings.append({
                    "id": "PLUGIN-SSH-INFO",
                    "title": "SSH Service Detected",
                    "status": "info",
                    "port": port,
                    "service": service,
                    "target": target,
                    "details": f"SSH Banner: {data.strip()}",
                    "banner": banner,
                    "severity": "info",
                })
        except Exception:
            pass

        return findings

