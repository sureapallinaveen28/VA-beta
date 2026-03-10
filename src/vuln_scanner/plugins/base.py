"""Base plugin definitions for the vulnerability scanner."""

from __future__ import annotations

import importlib
import pkgutil
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterable, List


class Plugin(ABC):
    """A plugin that performs a check on an open port/service."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable name for the plugin."""

    @property
    def description(self) -> str:
        """Short description of what the plugin checks for."""
        return ""

    @property
    def severity(self) -> str:
        """Default severity for findings produced by this plugin."""
        return "medium"

    @property
    def tags(self) -> list[str]:
        """Optional tags to classify the plugin (e.g., network, web, auth)."""
        return []

    @abstractmethod
    def scan(self, target: str, port: int, service: str, banner: str = "") -> Iterable[dict]:
        """Run the check and return matched vulnerability findings.

        :param banner: Optional banner grabbed from the service.
        """


def load_plugins(package_name: str) -> List[Plugin]:
    """Load plugins from a package by importing all submodules."""

    plugins: List[Plugin] = []
    package = importlib.import_module(package_name)
    if not hasattr(package, "__path__"):
        return plugins

    for finder, name, ispkg in pkgutil.iter_modules(package.__path__):
        module_name = f"{package_name}.{name}"
        try:
            module = importlib.import_module(module_name)
        except Exception:
            continue

        for attr in dir(module):
            obj = getattr(module, attr)
            if isinstance(obj, type) and issubclass(obj, Plugin) and obj is not Plugin:
                try:
                    plugins.append(obj())
                except Exception:
                    continue

    return plugins
