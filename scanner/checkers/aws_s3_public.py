import json

from .base_checker import BaseChecker


class AwsS3PublicChecker(BaseChecker):
    """Check AWS S3 buckets for public access conditions."""

    name = "aws_s3_public"
    provider = "aws"
    description = "Detect public AWS S3 buckets by checking ACLs and bucket policies."

    def check(self, asset):
        """Return findings for a single S3 asset."""
        if asset.get("type") != "s3_bucket":
            return []

        metadata = asset.get("metadata", {})
        findings = []

        if self._is_acl_public(metadata.get("acl", [])):
            findings.append(
                self.make_finding(
                    asset,
                    "Public S3 bucket ACL",
                    "Bucket ACL exposes the bucket to AllUsers or AuthenticatedUsers.",
                    severity="high",
                )
            )

        policy_text = metadata.get("policy")
        if policy_text and self._is_policy_public(policy_text):
            findings.append(
                self.make_finding(
                    asset,
                    "Public S3 bucket policy",
                    "Bucket policy allows anonymous access.",
                    severity="high",
                )
            )

        return findings

    def _is_acl_public(self, grants):
        """Return True when the bucket ACL includes a public grantee."""
        if not isinstance(grants, list):
            return False
        for grant in grants:
            grantee = grant.get("Grantee", {})
            uri = grantee.get("URI", "")
            if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                return True
        return False

    def _is_policy_public(self, policy):
        """Return True when the bucket policy allows anonymous access."""
        try:
            policy_obj = json.loads(policy)
        except (TypeError, ValueError):
            return False

        if not isinstance(policy_obj, dict):
            return False
        statements = policy_obj.get("Statement", [])
        if not isinstance(statements, list):
            statements = [statements]

        for statement in statements:
            if not isinstance(statement, dict):
                continue

            effect = statement.get("Effect", "").lower()
            if effect != "allow":
                continue

            principal = statement.get("Principal")
            if principal in ("*", {"AWS": "*"}, {"Service": "*"}):
                return True

            if isinstance(principal, dict):
                aws_principal = principal.get("AWS")
                if aws_principal in ("*", ["*"]):
                    return True
                if isinstance(aws_principal, list) and "*" in aws_principal:
                    return True

            if isinstance(principal, list) and "*" in principal:
                return True

        return False
