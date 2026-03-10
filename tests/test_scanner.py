import socket
from unittest.mock import patch

from vuln_scanner.scanner import scan_target


def test_scan_target_ports_open_and_vuln_matching():
    # Mock socket.connect so port 80 is open, 22 is closed
    def fake_connect(addr):
        host, port = addr
        if port == 80:
            return None
        raise socket.error("closed")

    vuln_db = [
        {"id": "CVE-1234", "title": "Example HTTP vuln", "port": "80"},
        {"id": "CVE-5678", "title": "Example SSH vuln", "port": "22"},
    ]

    with patch("vuln_scanner.scanner.socket.socket") as mock_socket:
        instance = mock_socket.return_value.__enter__.return_value
        instance.connect.side_effect = fake_connect
        instance.recv.return_value = b"HTTP/1.1 200 OK\r\n"

        results = scan_target(
            "127.0.0.1",
            vuln_db,
            ports=[22, 80],
            timeout=0.1,
            plugins=[],
        )

    # We should see an open port entry for 80, a closed entry for 22, and the matching vuln entry for 80.
    port_results = {r["id"]: r for r in results}
    assert port_results["port-80"]["status"] == "open"
    assert port_results["port-22"]["status"] == "closed"
    assert "CVE-1234" in port_results
    assert port_results["CVE-1234"]["status"] == "potential"

    # Ensure banner was captured and included in the port record.
    assert "banner" in port_results["port-80"]
