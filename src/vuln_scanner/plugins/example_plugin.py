"""Example plugin showing how to create a custom vulnerability check."""

from .base import Plugin


class ExampleSSHPlugin(Plugin):
    """Marks SSH (port 22) as vulnerable if it is open."""

    @property
    def name(self) -> str:
        return "Example SSH Check"

    @property
    def description(self) -> str:
        return "Reports a dummy finding for SSH if the port is open."

    def scan(self, target: str, port: int, service: str, banner: str = ""):
        if port == 22 and service == "ssh":
            yield {
                "id": "PLUGIN-SSH-0001",
                "title": "SSH is open (example plugin)",
                "status": "potential",
                "port": port,
                "service": service,
                "target": target,
                "details": "SSH is reachable; review for known weak ciphers and default credentials.",
                "banner": banner,
            }
