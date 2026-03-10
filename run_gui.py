#!/usr/bin/env python
"""
Launcher script for the Vulnerability Scanner GUI.
"""

import sys
import os

# Add src directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from vuln_scanner.ui import main

if __name__ == "__main__":
    print("Starting Vulnerability Scanner GUI...")
    main()

