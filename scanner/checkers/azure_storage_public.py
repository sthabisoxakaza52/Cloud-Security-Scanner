from .base_checker import BaseChecker


class AzureStoragePublicChecker(BaseChecker):
    """Check Azure storage accounts for public network access."""

    name = "azure_storage_public_access"
    provider = "azure"
    description = "Detect Azure storage accounts with publicly reachable network access."

    def check(self, asset):
        """Return findings for a single Azure storage asset."""
        asset_type = asset.get("type", "").lower()
        if asset_type != "microsoft.storage/storageaccounts":
            return []

        metadata = asset.get("metadata") or {}
        properties = metadata.get("properties") or {}
        if not isinstance(properties, dict):
            return []
        network_acls = properties.get("networkAcls") or {}

        if self._is_storage_public(network_acls, properties.get("publicNetworkAccess", "Enabled")):
            return [
                self.make_finding(
                    asset,
                    "Public Azure storage account",
                    "Storage account network rules allow public access.",
                    severity="medium",
                )
            ]

        return []

    def _is_storage_public(self, network_acls, public_network_access="Enabled"):
        """Return True when default network action or IP rules expose the account."""
        if not isinstance(network_acls, dict):
            return False

        default_action = network_acls.get("defaultAction")
        ip_rules = network_acls.get("ipRules") or []
        public_network_access = public_network_access.strip().lower()

        if public_network_access == "disabled":
            return False

        if default_action and default_action.lower() == "allow":
            return True

        for rule in ip_rules:
            if not isinstance(rule, dict):
                continue
            value = rule.get("value") or ""
            if value == "0.0.0.0/0" or value == "::/0":
                return True

        return False
