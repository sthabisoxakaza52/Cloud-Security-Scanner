"""Simple scanner engine for the Cloud Security Scanner."""

import logging
import os
from pathlib import Path

try:
    import yaml
except ImportError as exc:
    raise ImportError(
        "Missing dependency 'pyyaml'. Install it with: pip install -r requirements.txt"
    ) from exc

from .reports import ReportWriter
from .checkers.aws_s3_public import AwsS3PublicChecker
from .checkers.azure_storage_public import AzureStoragePublicChecker
from .providers.aws_provider import AwsProvider
from .providers.azure_provider import AzureProvider

PROVIDERS = {
    "aws": AwsProvider,
    "azure": AzureProvider,
}
CHECKERS = [AwsS3PublicChecker, AzureStoragePublicChecker]


class ScannerEngine:
    """Scan engine that loads config, collects assets, checks them, and saves a report."""

    def __init__(
        self,
        config_path,
        provider_filter="all",
        report_path="reports/scan-report.json",
        dry_run=False,
        debug=False,
    ):
        self.config_path = Path(config_path)
        self.provider_filter = provider_filter
        self.report_path = Path(report_path)
        self.dry_run = dry_run
        self.debug = debug

        self.config = {}
        self.providers = []
        self.checkers = []
        self.findings = []
        self.logger = self._configure_logger()

    def _configure_logger(self):
        logger = logging.getLogger("cloudscanner")
        logger.setLevel(logging.DEBUG if self.debug else logging.INFO)

        if not logger.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            logger.addHandler(handler)

        return logger

    def load_config(self):
        """Load the scanner configuration from YAML."""
        if not self.config_path.exists():
            raise FileNotFoundError(f"Config not found: {self.config_path}")

        with open(self.config_path, "r", encoding="utf-8") as handle:
            self.config = yaml.safe_load(handle) or {}

        providers = self.config.get("providers", ["aws", "azure"])
        if isinstance(providers, str):
            providers = [providers]
        if not isinstance(providers, list) or not all(isinstance(item, str) for item in providers):
            raise ValueError("Config 'providers' must be a provider name or a list of names")
        if not providers:
            raise ValueError("Config 'providers' must contain at least one provider")

        self.config["providers"] = providers
        self.config.setdefault("exclude", {"resources": [], "types": []})
        self.config.setdefault("regions", [])
        self.config.setdefault("report", {"format": "json"})
        for section in ("exclude", "report"):
            if not isinstance(self.config[section], dict):
                raise ValueError(f"Config '{section}' must be a mapping")

        self.logger.debug("Config loaded: %s", self.config)

    def validate_config(self):
        """Validate the loaded configuration before creating providers."""
        providers = self.config.get("providers", [])

        invalid = [provider for provider in providers if provider not in PROVIDERS]
        if invalid:
            supported = ", ".join(sorted(PROVIDERS))
            raise ValueError(
                f"Unsupported provider(s): {', '.join(invalid)}. Supported providers: {supported}"
            )

        if self.provider_filter != "all" and self.provider_filter not in PROVIDERS:
            raise ValueError(f"Unsupported provider filter: {self.provider_filter}")

        enabled_providers = self._selected_provider_names()
        aws_cfg = self.config.get("aws", {}) or {}
        if "aws" in enabled_providers:
            has_aws_creds = bool(
                os.environ.get("AWS_ACCESS_KEY_ID")
                and os.environ.get("AWS_SECRET_ACCESS_KEY")
            ) or bool(aws_cfg.get("access_key_id") and aws_cfg.get("secret_access_key"))
            if not has_aws_creds:
                raise ValueError(
                    "AWS credentials are missing. Configure AWS_ACCESS_KEY_ID and "
                    "AWS_SECRET_ACCESS_KEY or set aws.access_key_id and aws.secret_access_key."
                )

        azure_cfg = self.config.get("azure", {}) or {}
        if "azure" in enabled_providers:
            subscription_id = azure_cfg.get("subscription_id") or os.environ.get("AZURE_SUBSCRIPTION_ID")
            if not subscription_id or subscription_id == "<YOUR_AZURE_SUBSCRIPTION_ID>":
                raise ValueError(
                    "Azure subscription is not configured. Set config.azure.subscription_id or "
                    "AZURE_SUBSCRIPTION_ID."
                )

    def _selected_provider_names(self):
        """Return configured providers after applying the CLI provider filter."""
        configured = self.config.get("providers", [])
        if self.provider_filter == "all":
            return configured
        return [self.provider_filter]

    def create_providers(self):
        """Build provider objects from the configuration."""
        provider_names = self._selected_provider_names()

        self.providers = [PROVIDERS[name](self.config) for name in provider_names]
        self.logger.debug("Providers: %s", [type(p).__name__ for p in self.providers])

    def create_checkers(self):
        """Build checker objects for each provider."""
        self.checkers = [
            checker_class(self.config)
            for checker_class in CHECKERS
            if self.provider_filter == "all" or checker_class.provider == self.provider_filter
        ]
        self.logger.debug("Checkers: %s", [type(c).__name__ for c in self.checkers])

    def collect_assets(self):
        """Collect assets from all configured cloud providers."""
        assets = []
        for provider in self.providers:
            try:
                provider_assets = provider.collect_assets()
                self.logger.info(
                    "Collected %d assets from %s",
                    len(provider_assets),
                    type(provider).__name__,
                )
                assets.extend(provider_assets)
            except Exception as exc:
                self.logger.error("Provider %s failed: %s", type(provider).__name__, exc)
        exclude_config = self.config.get("exclude", {})
        excluded_resources = set(exclude_config.get("resources", []))
        excluded_types = {item.lower() for item in exclude_config.get("types", [])}
        return [
            asset
            for asset in assets
            if asset.get("id") not in excluded_resources
            and asset.get("type", "").lower() not in excluded_types
        ]

    def evaluate_assets(self, assets):
        """Run each checker against matching assets."""
        for asset in assets:
            for checker in self.checkers:
                if checker.provider != asset.get("provider"):
                    continue

                findings = checker.run(asset)
                if findings:
                    self.findings.extend(findings)
                    self.logger.info(
                        "Checker %s found %d issue(s) for %s",
                        checker.name,
                        len(findings),
                        asset.get("id"),
                    )

    def save_report(self, assets):
        """Write the scan output to a local report file."""
        if self.dry_run:
            self.logger.info("Dry run: report is not written")
            return

        report = {
            "summary": {
                "providers": [type(provider).__name__ for provider in self.providers],
                "assets_collected": len(assets),
                "findings": len(self.findings),
            },
            "assets": assets,
            "findings": self.findings,
        }

        report_format = self.config.get("report", {}).get("format", "json")
        ReportWriter(default_format=report_format).write(report, str(self.report_path))
        self.logger.info("Saved report to %s", self.report_path)

    def run(self):
        """Execute the full scan flow."""
        self.logger.info("Starting scanner")
        self.load_config()
        self.validate_config()
        self.create_providers()
        self.create_checkers()

        assets = self.collect_assets()
        self.evaluate_assets(assets)
        self.save_report(assets)

        self.logger.info("Finished scanner: %d assets, %d findings", len(assets), len(self.findings))
