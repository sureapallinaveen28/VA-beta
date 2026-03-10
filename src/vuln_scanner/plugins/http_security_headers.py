"""Plugin that checks for common missing HTTP security headers."""

import http.client
from typing import Iterable

from .base import Plugin


class HttpSecurityHeadersPlugin(Plugin):
    """Checks for missing security headers on HTTP(S) services."""

    @property
    def name(self) -> str:
        return "HTTP Security Headers"

    @property
    def description(self) -> str:
        return "Detects missing recommended HTTP security response headers."

    def scan(self, target: str, port: int, service: str, banner: str = "") -> Iterable[dict]:
        if service not in {"http", "https"}:
            return []

        scheme = "https" if port == 443 else "http"
        conn_class = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection

        try:
            conn = conn_class(target, port=port, timeout=2)
            conn.request("HEAD", "/")
            resp = conn.getresponse()
        except Exception:
            return []
        finally:
            try:
                conn.close()
            except Exception:
                pass

        missing = []
        for header in [
            "Strict-Transport-Security",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "Content-Security-Policy",
        ]:
            if header not in resp.headers:
                missing.append(header)

        if not missing:
            return []

        yield {
            "id": "PLUGIN-HTTP-SEC-HEADERS",
            "title": "Missing security HTTP headers",
            "status": "potential",
            "port": port,
            "service": service,
            "target": target,
            "details": f"Missing headers: {', '.join(missing)}",
            "banner": banner,
        }
