"""Plugin that checks for Basic Authentication and sensitive info exposure."""

import http.client
from typing import Iterable

from .base import Plugin


class BasicAuthPlugin(Plugin):
    """Checks for Basic Authentication and information disclosure."""

    @property
    def name(self) -> str:
        return "Basic Auth Detector"

    @property
    def description(self) -> str:
        return "Detects Basic Authentication and sensitive information exposure."

    @property
    def severity(self) -> str:
        return "medium"

    def scan(self, target: str, port: int, service: str, banner: str = "") -> Iterable[dict]:
        # Check HTTP/HTTPS services
        if service not in ("http", "https") and port not in (80, 8080, 443, 8443):
            return []

        findings = []

        scheme = "https" if port in (443, 8443) or service == "https" else "http"
        
        try:
            conn_class = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
            conn = conn_class(target, port=port, timeout=3)
            
            # Try to access root and check for auth
            conn.request("GET", "/")
            resp = conn.getresponse()
            
            # Check for 401 Unauthorized (requires auth)
            if resp.status == 401:
                # Get www-authenticate header
                auth_header = resp.getheader("www-authenticate", "")
                findings.append({
                    "id": "PLUGIN-BASIC-AUTH",
                    "title": "Basic Authentication Detected",
                    "status": "potential",
                    "port": port,
                    "service": service,
                    "target": target,
                    "details": f"Server requires authentication: {auth_header}",
                    "banner": banner,
                    "severity": "medium",
                })
            
            # Check for sensitive headers
            sensitive_headers = [
                "server", "x-powered-by", "x-aspnet-version", 
                "x-generator", "x-jenkins", "x-jenkins-session"
            ]
            
            found_headers = []
            for header in sensitive_headers:
                value = resp.getheader(header)
                if value:
                    found_headers.append(f"{header}: {value}")
            
            if found_headers:
                findings.append({
                    "id": "PLUGIN-INFO-DISCLOSURE",
                    "title": "Information Disclosure via Headers",
                    "status": "potential",
                    "port": port,
                    "service": service,
                    "target": target,
                    "details": "Server exposes version info: " + ", ".join(found_headers),
                    "banner": banner,
                    "severity": "low",
                })
            
            # Check for sensitive files/dirs
            sensitive_paths = [
                "/.git/config", "/.svn/entries", "/.env", 
                "/phpinfo.php", "/info.php", "/server-status",
                "/admin", "/administrator", "/wp-admin",
                "/.htaccess", "/.htpasswd", "/web.config"
            ]
            
            for path in sensitive_paths:
                try:
                    conn.request("GET", path)
                    resp2 = conn.getresponse()
                    if resp2.status == 200:
                        findings.append({
                            "id": "PLUGIN-SENSITIVE-FILE",
                            "title": "Sensitive File/Directory Exposed",
                            "status": "potential",
                            "port": port,
                            "service": service,
                            "target": target,
                            "details": f"Sensitive path accessible: {path}",
                            "banner": banner,
                            "severity": "medium",
                        })
                except Exception:
                    pass
            
            conn.close()
        except Exception:
            pass

        return findings

