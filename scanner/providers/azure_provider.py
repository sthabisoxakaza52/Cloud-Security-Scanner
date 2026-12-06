"""Azure asset collection for the Cloud Security Scanner."""

import logging
import os

from azure.core.exceptions import AzureError
from azure.identity import DefaultAzureCredential
from azure.mgmt.resource import ResourceManagementClient


class AzureProvider:
    """Collect assets from Azure for scanning."""

    def __init__(self, config):
        self.config = config.get("azure", {})
        self.logger = logging.getLogger("cloudscanner.providers.azure")
        self.subscription_id = self.config.get("subscription_id") or os.environ.get("AZURE_SUBSCRIPTION_ID")
        self.credential = DefaultAzureCredential()

    def collect_assets(self):
        """Collect storage and virtual machine resources from Azure."""
        assets = []

        if not self.subscription_id:
            self.logger.warning(
                "Azure subscription ID is not configured. "
                "Set config.azure.subscription_id or AZURE_SUBSCRIPTION_ID."
            )
            return assets

        try:
            resource_client = ResourceManagementClient(self.credential, self.subscription_id)
            for resource in resource_client.resources.list():
                resource_type = resource.type.lower()
                if resource_type not in ["microsoft.storage/storageaccounts", "microsoft.compute/virtualmachines"]:
                    continue

                assets.append(
                    {
                        "provider": "azure",
                        "type": resource.type,
                        "id": resource.id,
                        "metadata": {
                            "name": resource.name,
                            "location": resource.location,
                            "properties": self._to_dict(getattr(resource, "properties", {})),
                        },
                    }
                )
        except AzureError as exc:
            self.logger.warning("Azure asset collection failed: %s", exc)

        return assets

    @staticmethod
    def _to_dict(value):
        """Convert Azure SDK model objects to JSON-compatible dictionaries."""
        if value is None:
            return {}
        if isinstance(value, dict):
            return {key: AzureProvider._to_dict(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [AzureProvider._to_dict(item) for item in value]
        if hasattr(value, "as_dict"):
            return AzureProvider._to_dict(value.as_dict())
        return value
