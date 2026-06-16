"""Base checker class for cloud security rules."""

from abc import ABC, abstractmethod


class BaseChecker(ABC):
    """Abstract base class for all scanner checkers."""

    name = "base_checker"
    provider = "generic"
    description = "Base checker for cloud assets"

    def __init__(self, config=None):
        self.config = config or {}

    def run(self, asset):
        """Run the checker against a single asset."""
        return self.check(asset)

    @abstractmethod
    def check(self, asset):
        raise NotImplementedError("Checker subclasses must implement check()")

    def make_finding(self, asset, title, details, severity="medium"):
        return {
            "checker": self.name,
            "provider": self.provider,
            "asset_id": asset.get("id"),
            "asset_type": asset.get("type"),
            "title": title,
            "details": details,
            "severity": severity,
        }
