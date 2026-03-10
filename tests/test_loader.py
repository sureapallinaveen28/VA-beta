import os
import json

import requests
from unittest.mock import patch

from vuln_scanner.loader import load_vulnerabilities_from_csv, load_vulnerabilities_from_url


def test_load_vulnerabilities_from_csv(tmp_path):
    csv_path = tmp_path / "vulns.csv"
    csv_path.write_text("id,title,description\n1,Test vuln,Just a test\n")

    vulns = load_vulnerabilities_from_csv(str(csv_path))
    assert len(vulns) == 1
    assert vulns[0]["id"] == "1"
    assert vulns[0]["title"] == "Test vuln"


def test_load_vulnerabilities_from_url_json():
    sample = {"CVE_Items": [{"cve": {"CVE_data_meta": {"ID": "CVE-2026-0001"}, "description": {"description_data": [{"value": "Test vuln"}]}}}]}
    with patch("vuln_scanner.loader.requests.get") as mock_get:
        mock_resp = mock_get.return_value
        mock_resp.status_code = 200
        mock_resp.headers = {"Content-Type": "application/json"}
        mock_resp.text = json.dumps(sample)

        vulns = load_vulnerabilities_from_url("https://example.com/vulns.json")

    assert len(vulns) == 1
    assert vulns[0]["id"] == "CVE-2026-0001"
