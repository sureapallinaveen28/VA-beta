#!/usr/bin/env python
"""
Launcher script for the Vulnerability Scanner Web UI.
"""

import sys
import os

# Add src directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from vuln_scanner.web import main

if __name__ == "__main__":
    print("Starting Vulnerability Scanner Web UI...")
    print("Open http://localhost:5000 in your browser")
    main()

