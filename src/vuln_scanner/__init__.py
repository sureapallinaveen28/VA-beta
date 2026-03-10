"""Vulnerability scanner package."""

from .cli import main as cli_main
from .ui import main as ui_main

__all__ = ["cli_main", "ui_main"]
