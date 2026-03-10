# Vulnerability Scanner

A powerful, extensible vulnerability scanner framework for detecting security vulnerabilities in network services. Inspired by OpenVAS/Nessus but designed as a lightweight, open-source starting point.

![Vulnerability Scanner](https://img.shields.io/badge/Version-1.0.0-blue) ![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-green)

## Features

- **Port Scanning**: TCP port scanning with service detection
- **Vulnerability Database**: CSV-based vulnerability database with 100+ CVEs
- **Plugin System**: Extensible Nessus-style plugin architecture
- **Multiple Interfaces**: CLI, GUI (Tkinter), and Web UI (Flask)
- **Parallel Scanning**: Multi-threaded scanning for better performance
- **Multiple Output Formats**: Text, JSON, and CSV output

## Security Checks Included

### Built-in Plugins
- **HTTP Security Headers**: Detects missing security headers (HSTS, CSP, X-Frame-Options, etc.)
- **SSL/TLS Checker**: Checks for weak SSL/TLS protocols and ciphers
- **FTP Security**: Detects anonymous FTP access
- **SMTP Security**: Checks for open relay and VRFY enumeration
- **SSH Security**: Detects old SSH versions and deprecated protocols
- **Basic Auth Detector**: Finds Basic Authentication and sensitive file exposure
- **SMB Security**: Checks for SMB vulnerabilities

### Vulnerability Database
The included `data/vulns.csv` contains 100+ CVEs covering:
- Web application vulnerabilities (Apache, Nginx, WordPress, Drupal, etc.)
- Remote code execution CVEs
- Authentication bypass vulnerabilities
- Information disclosure CVEs
- Network service vulnerabilities (SMB, SSH, FTP, SMTP, etc.)

## Quick Start

### Prerequisites
- Python 3.9 or later
- pip package manager

### Installation

1. Clone or download this repository
2. Install dependencies:
```bash
pip install -r requirements.txt
```

### Usage

#### Command Line Interface (CLI)

Basic scan:
```bash
python run_scanner.py --csv data/vulns.csv --target example.com
```

Scan specific ports:
```bash
python run_scanner.py --csv data/vulns.csv --target example.com --ports 22,80,443,3306
```

Scan with JSON output:
```bash
python run_scanner.py --csv data/vulns.csv --target example.com --output-format json --output-file results.json
```

Enable specific plugins:
```bash
python run_scanner.py --csv data/vulns.csv --target example.com --enable-plugin "SSL/TLS Checker" --enable-plugin "SSH Security Checker"
```

Show service banners:
```bash
python run_scanner.py --csv data/vulns.csv --target example.com --show-banner
```

#### Web UI

Start the web interface:
```bash
python run_web.py
```

Then open http://localhost:5000 in your browser.

#### GUI (Tkinter)

Start the desktop GUI:
```bash
python -c "import sys; sys.path.insert(0, 'src'); from vuln_scanner.ui import main; main()"
```

## Project Structure

```
vuln-scanner/
├── data/
│   └── vulns.csv              # Vulnerability database
├── src/vuln_scanner/
│   ├── cli.py                 # Command-line interface
│   ├── core.py                # Core scanning logic
│   ├── scanner.py             # Port scanner
│   ├── loader.py              # Vulnerability data loader
│   ├── ui.py                  # Tkinter GUI
│   ├── web.py                 # Flask web UI
│   ├── plugins/               # Security check plugins
│   │   ├── base.py            # Plugin base class
│   │   ├── http_security_headers.py
│   │   ├── ssl_tls_checker.py
│   │   ├── ftp_checker.py
│   │   ├── smtp_checker.py
│   │   ├── ssh_checker.py
│   │   ├── basic_auth_checker.py
│   │   └── smb_checker.py
│   └── templates/
│       └── index.html         # Web UI template
├── tests/                     # Test suite
├── run_scanner.py            # CLI launcher
├── run_web.py                # Web UI launcher
└── requirements.txt          # Python dependencies
```

## Creating Custom Plugins

Create a new plugin by extending the `Plugin` base class:

```python
from vuln_scanner.plugins.base import Plugin

class MyCustomPlugin(Plugin):
    @property
    def name(self) -> str:
        return "My Custom Check"

    @property
    def description(self) -> str:
        return "Description of what this plugin checks"

    def scan(self, target: str, port: int, service: str, banner: str = ""):
        # Your security check logic here
        if service == "http":
            yield {
                "id": "MY-PLUGIN-001",
                "title": "Custom Finding",
                "status": "potential",
                "port": port,
                "service": service,
                "target": target,
                "details": "Description of the finding",
                "severity": "medium",
            }
```

Save the plugin in `src/vuln_scanner/plugins/` and it will be automatically loaded.

## Adding Vulnerabilities

Add vulnerabilities to `data/vulns.csv`:

```csv
id,title,description,cvss,port,service,severity
CVE-2024-XXXXX,New Vulnerability,Description,9.8,80,http,critical
```

## Configuration Options

### CLI Options
| Option | Description |
|--------|-------------|
| `--csv` | Path to vulnerability CSV file |
| `--db-url` | URL to remote vulnerability database |
| `--target` | Target hostname or IP (required) |
| `--ports` | Comma-separated ports to scan |
| `--timeout` | Socket timeout in seconds (default: 1.0) |
| `--threads` | Number of worker threads (default: 10) |
| `--show-banner` | Include service banners in output |
| `--output-format` | Output format: text, json, or csv |
| `--output-file` | Write output to file |
| `--enable-plugin` | Enable specific plugin by name |
| `--disable-plugin` | Disable specific plugin by name |

## License

This project is provided as-is for educational and security testing purposes.

## Disclaimer

This tool is intended for authorized security testing only. Always ensure you have permission before scanning any target that you do not own.

