"""Load vulnerability data from various sources."""

import csv
import json
import tempfile
from pathlib import Path
from typing import Dict, Iterable, List, Optional

import requests


# Popular exploit database URLs
EXPLOIT_DATABASES = {
    # NVD API 2.0 - National Vulnerability Database
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    # Exploit-DB CSV export (GitLab mirror)
    "exploitdb": "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
    # Backup Exploit-DB URL
    "exploitdb_backup": "https://raw.githubusercontent.com/offensive-security/exploitdb/refs/heads/master/files_exploits.csv",
    # Vulners API (requires API key, but has free tier)
    "vulners": "https://vulners.com/api/v3/search/id",
    # Known Exploited Vulnerabilities Catalog (CISA)
    "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
}


def load_vulnerabilities_from_csv(path: str) -> List[Dict[str, str]]:
    """Load vulnerabilities from a CSV file.

    CSV should have a header row with columns such as:
    id,title,description,cvss,port,service

    :param path: Path to the CSV file.
    :return: A list of vulnerability dicts.
    """

    vulns: List[Dict[str, str]] = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            # Normalize keys and strip whitespace
            cleaned = {k.strip(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if v is not None}
            vulns.append(cleaned)

    return vulns


def load_from_nvd(keyword: str = "", cve_id: str = "", timeout: int = 30) -> List[Dict[str, str]]:
    """Load vulnerabilities from NVD (National Vulnerability Database).
    
    :param keyword: Search keyword (e.g., product name)
    :param cve_id: Specific CVE ID to search (e.g., CVE-2021-44228)
    :param timeout: Request timeout in seconds
    :return: List of vulnerability dicts
    """
    vulns: List[Dict[str, str]] = []
    
    base_url = EXPLOIT_DATABASES["nvd"]
    params = {}
    
    if cve_id:
        params["cveId"] = cve_id
    elif keyword:
        params["keywordSearch"] = keyword
    
    if not params:
        return vulns
    
    try:
        resp = requests.get(base_url, params=params, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id_val = cve.get("id", "")
            
            # Get description
            descriptions = cve.get("descriptions", [])
            description = ""
            for desc in descriptions:
                if desc.get("lang") == "en":
                    description = desc.get("value", "")
                    break
            
            # Get CVSS score
            metrics = cve.get("metrics", {})
            cvss = ""
            if "cvssMetricV31" in metrics:
                cvss = metrics["cvssMetricV31"][0].get("cvssData", {}).get("baseScore", "")
            elif "cvssMetricV30" in metrics:
                cvss = metrics["cvssMetricV30"][0].get("cvssData", {}).get("baseScore", "")
            elif "cvssMetricV2" in metrics:
                cvss = metrics["cvssMetricV2"][0].get("cvssData", {}).get("baseScore", "")
            
            # Get affected configurations
            configurations = cve.get("configurations", [])
            ports = []
            for config in configurations:
                for node in config.get("nodes", []):
                    for cpe_match in node.get("cpeMatch", []):
                        # Parse CPE to get product info
                        criteria = cpe_match.get("criteria", "")
                        if ":http:" in criteria or ":https:" in criteria:
                            # Try to determine port from CPE
                            if ":port:" in criteria:
                                port_part = criteria.split(":port:")[-1].split(":")[0]
                                try:
                                    ports.append(int(port_part))
                                except ValueError:
                                    pass
            
            # Determine severity
            severity = "medium"
            if cvss:
                try:
                    cvss_float = float(cvss)
                    if cvss_float >= 9.0:
                        severity = "critical"
                    elif cvss_float >= 7.0:
                        severity = "high"
                    elif cvss_float >= 4.0:
                        severity = "medium"
                    else:
                        severity = "low"
                except ValueError:
                    pass
            
            vuln = {
                "id": cve_id_val,
                "title": cve_id_val,
                "description": description,
                "cvss": str(cvss),
                "severity": severity,
                "source": "NVD",
            }
            
            if ports:
                vuln["port"] = str(ports[0]) if ports else ""
                vuln["ports"] = ",".join(map(str, set(ports)))
            
            vulns.append(vuln)
            
    except Exception as e:
        print(f"Error fetching from NVD: {e}")
    
    return vulns


def load_from_exploitdb(keyword: str = "", timeout: int = 30) -> List[Dict[str, str]]:
    """Load exploits from Exploit-DB.
    
    :param keyword: Search keyword (e.g., product name, CVE ID)
    :param timeout: Request timeout in seconds
    :return: List of exploit dicts
    """
    vulns: List[Dict[str, str]] = []
    
    # Try primary URL first
    url = EXPLOIT_DATABASES["exploitdb"]
    
    try:
        resp = requests.get(url, timeout=timeout)
        resp.raise_for_status()
    except Exception as e:
        # Try backup URL
        print(f"Primary Exploit-DB URL failed, trying backup: {e}")
        url = EXPLOIT_DATABASES.get("exploitdb_backup", "")
        if not url:
            raise Exception("Both primary and backup Exploit-DB URLs failed")
        resp = requests.get(url, timeout=timeout)
        resp.raise_for_status()
    
    try:
        # Parse CSV content
        lines = resp.text.split("\n")
        reader = csv.reader(lines)
        
        # ExploitDB columns: id, code, description, date, author, platform, type, port
        headers = next(reader)
        
        keyword_lower = keyword.lower() if keyword else ""
        
        for row in reader:
            if not row or len(row) < 8:
                continue
            
            # Search in description, code, or author
            search_text = " ".join(row).lower()
            if keyword and keyword_lower not in search_text:
                continue
            
            try:
                exploit_id = row[0].strip() if len(row) > 0 else ""
                code = row[1].strip() if len(row) > 1 else ""
                description = row[2].strip() if len(row) > 2 else ""
                date = row[3].strip() if len(row) > 3 else ""
                author = row[4].strip() if len(row) > 4 else ""
                platform = row[5].strip() if len(row) > 5 else ""
                exploit_type = row[6].strip() if len(row) > 6 else ""
                port = row[7].strip() if len(row) > 7 else ""
                
                # Determine severity based on exploit type
                severity = "medium"
                if "remote" in exploit_type.lower() or "rce" in exploit_type.lower():
                    severity = "critical"
                elif "dos" in exploit_type.lower() or "denial" in exploit_type.lower():
                    severity = "low"
                
                vuln = {
                    "id": f"EDB-{exploit_id}",
                    "title": f"Exploit-DB {exploit_id}: {description[:80]}",
                    "description": f"{description}\nPlatform: {platform}\nType: {exploit_type}\nDate: {date}\nAuthor: {author}",
                    "severity": severity,
                    "source": "Exploit-DB",
                    "date": date,
                    "author": author,
                    "platform": platform,
                    "type": exploit_type,
                }
                
                if port:
                    try:
                        vuln["port"] = str(int(float(port)))
                    except ValueError:
                        pass
                
                vulns.append(vuln)
                
            except (IndexError, ValueError):
                continue
                
    except Exception as e:
        print(f"Error fetching from Exploit-DB: {e}")
    
    return vulns


def load_from_cisa_kev(timeout: int = 30) -> List[Dict[str, str]]:
    """Load known exploited vulnerabilities from CISA.
    
    :param timeout: Request timeout in seconds
    :return: List of vulnerability dicts
    """
    vulns: List[Dict[str, str]] = []
    
    url = EXPLOIT_DATABASES["cisa_kev"]
    
    try:
        resp = requests.get(url, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        
        for item in data.get("vulnerabilities", []):
            vuln = item.get("cve", {})
            cve_id = vuln.get("cveID", "")
            
            # Determine severity (CISA KEV are all known to be exploited)
            severity = "critical"
            
            vuln_dict = {
                "id": cve_id,
                "title": cve_id,
                "description": vuln.get("description", ""),
                "severity": severity,
                "source": "CISA KEV",
                "vendor_project": vuln.get("vendorProject", ""),
                "product": vuln.get("product", ""),
                "date_added": vuln.get("dateAdded", ""),
                "due_date": vuln.get("dueDate", ""),
                "known_ransomware_campaign": vuln.get("knownRansomwareCampaignUse", ""),
            }
            
            # Try to extract port from required action
            required_action = vuln.get("requiredAction", "")
            if ":port" in required_action.lower():
                import re
                port_match = re.search(r'port[:\s]*(\d+)', required_action, re.IGNORECASE)
                if port_match:
                    vuln_dict["port"] = port_match.group(1)
            
            vulns.append(vuln_dict)
            
    except Exception as e:
        print(f"Error fetching from CISA KEV: {e}")
    
    return vulns


def load_from_url(url: str, timeout: int = 30) -> List[Dict[str, str]]:
    """Load vulnerabilities from a remote URL.

    Supports CSV or JSON formats depending on the content-type or file extension.
    Also supports special keywords for built-in exploit databases.

    :param url: Remote URL of a vulnerability dataset, or special keyword (nvd, exploitdb, cisa)
    :param timeout: Request timeout in seconds
    :return: A list of vulnerability dicts.
    """
    
    # Check for special keywords
    url_lower = url.lower().strip()
    
    if url_lower in ["nvd", "nvd:"]:
        # Fetch from NVD
        return load_from_nvd()
    elif url_lower.startswith("nvd:"):
        # NVD with keyword or CVE
        keyword_or_cve = url[4:].strip()
        if keyword_or_cve.upper().startswith("CVE-"):
            return load_from_nvd(cve_id=keyword_or_cve)
        else:
            return load_from_nvd(keyword=keyword_or_cve)
    
    elif url_lower in ["exploitdb", "exploitdb:", "edb"]:
        # Fetch from Exploit-DB
        return load_from_exploitdb()
    elif url_lower.startswith("exploitdb:") or url_lower.startswith("edb:"):
        # ExploitDB with keyword
        keyword = url.split(":", 1)[1].strip()
        return load_from_exploitdb(keyword=keyword)
    
    elif url_lower in ["cisa", "cisa:kev", "cisa_kev"]:
        # Fetch from CISA KEV
        return load_from_cisa_kev()
    
    # Check if it's a known exploit database URL
    for name, db_url in EXPLOIT_DATABASES.items():
        if db_url in url:
            # Use special handler
            if "nvd" in url:
                return load_from_nvd()
            elif "exploitdb" in url:
                return load_from_exploitdb()
            elif "cisa" in url:
                return load_from_cisa_kev()
    
    # Regular URL loading
    resp = requests.get(url, timeout=timeout)
    resp.raise_for_status()

    content_type = resp.headers.get("Content-Type", "")
    text = resp.text

    if "application/json" in content_type or url.lower().endswith(".json"):
        data = json.loads(text)
        # NVD feed and similar structures use "CVE_Items" or "vulnerabilities".
        if isinstance(data, dict):
            if "CVE_Items" in data:
                items = data["CVE_Items"]
                return [
                    {
                        "id": item.get("cve", {}).get("CVE_data_meta", {}).get("ID", ""),
                        "title": item.get("cve", {}).get("description", {}).get("description_data", [{}])[0].get("value", ""),
                        "description": item.get("cve", {}).get("description", {}).get("description_data", [{}])[0].get("value", ""),
                    }
                    for item in items
                ]
            if "vulnerabilities" in data:
                return data["vulnerabilities"]
        # Fall back to a list of dicts.
        if isinstance(data, list):
            return data

        raise ValueError("Unsupported JSON vulnerability format")

    # Default to CSV parsing
    with tempfile.NamedTemporaryFile(delete=False, suffix=".csv") as tmp:
        tmp.write(resp.content)
        tmp.flush()
        return load_vulnerabilities_from_csv(tmp.name)


def load_vulnerabilities(path: str) -> List[Dict[str, str]]:
    """Load vulnerabilities from a supported source based on the path.

    Supports local CSV paths, remote URLs, and special keywords:
    - nvd - National Vulnerability Database (all CVEs)
    - nvd:CVE-2021-44228 - Search specific CVE in NVD
    - nvd:apache - Search by keyword in NVD
    - exploitdb - Exploit-DB exploits
    - exploitdb:wordpress - Search Exploit-DB
    - cisa - CISA Known Exploited Vulnerabilities

    :param path: Path, URL, or keyword
    :return: List of vulnerability dicts
    """

    # Check for special keywords first
    path_lower = path.lower().strip()
    
    if path_lower in ["nvd", "nvd:", "exploitdb", "exploitdb:", "edb", "edb:", 
                      "cisa", "cisa:kev", "cisa_kev"]:
        return load_from_url(path)
    
    if path_lower.startswith("nvd:") or path_lower.startswith("exploitdb:") or \
       path_lower.startswith("edb:") or path_lower.startswith("cisa:"):
        return load_from_url(path)
    
    # Check for URLs
    if path.startswith("http://") or path.startswith("https://"):
        return load_from_url(path)

    # Otherwise, treat as local CSV file
    return load_vulnerabilities_from_csv(path)
