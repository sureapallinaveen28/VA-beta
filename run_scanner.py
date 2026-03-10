#!/usr/bin/env python
"""
Launcher script for the Vulnerability Scanner.

This script provides an easy way to run the vulnerability scanner
without worrying about Python path issues.
"""

import sys
import os

# Add src directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from vuln_scanner.cli import main

if __name__ == "__main__":
    sys.exit(main())

