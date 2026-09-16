from scanner.checkers.base_checker import BaseChecker
class AzureStorageSshChecker(BaseChecker):
    """Check Azure storage accounts for public network access."""

    name = "azure_storage_ssh"
    provider = "azure"
    description = "Detect exposed Azure storage and SSH surface area."

    def check(self, asset):
        """Return findings for a single Azure storage asset."""
        asset_type = asset.get("type", "").lower()
        if asset_type != "microsoft.storage/storageaccounts":
            return []

        properties = asset.get("metadata", {}).get("properties", {})
        network_acls = properties.get("networkAcls") or {}

        if self._is_storage_public(network_acls):
            return [
                self.make_finding(
                    asset,
                    "Public Azure storage account",
                    "Storage account network rules allow public access.",
                    severity="medium",
                )
            ]

        return []

    def _is_storage_public(self, network_acls):
        """Return True when default network action or bypass settings allow public access."""
        if not isinstance(network_acls, dict):
            return False

        default_action = network_acls.get("defaultAction")
        bypass = network_acls.get("bypass")
        ip_rules = network_acls.get("ipRules") or []

        if default_action and default_action.lower() == "allow":
            return True

        if bypass and bypass.lower() == "azureservices":
            return True

        for rule in ip_rules:
            if not isinstance(rule, dict):
                continue
            value = rule.get("value") or ""
            if value == "0.0.0.0/0" or value == "::/0":
                return True

        return False
