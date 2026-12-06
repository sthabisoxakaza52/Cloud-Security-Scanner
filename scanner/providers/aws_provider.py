"""AWS asset collection for the Cloud Security Scanner."""

import logging

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

class AwsProvider:
    """Collect assets from AWS for scanning."""

    def __init__(self, config):
        self.config = config.get("aws", {})
        self.logger = logging.getLogger("cloudscanner.providers.aws")
        region = self.config.get("region")
        self.session = boto3.Session(
            region_name=region,
            aws_access_key_id=self.config.get("access_key_id"),
            aws_secret_access_key=self.config.get("secret_access_key"),
            aws_session_token=self.config.get("session_token"),
        )

    def collect_assets(self):
        """Collect S3 buckets and return them in a simple asset format."""
        assets = []
        try:
            s3 = self.session.client("s3")
            bucket_list = s3.list_buckets().get("Buckets", [])

            for bucket in bucket_list:
                bucket_name = bucket.get("Name")
                metadata = {"name": bucket_name}

                metadata.update(self._collect_bucket_acl(bucket_name, s3))
                metadata.update(self._collect_bucket_policy(bucket_name, s3))

                assets.append(
                    {
                        "provider": "aws",
                        "type": "s3_bucket",
                        "id": bucket_name,
                        "metadata": metadata,
                    }
                )
        except (NoCredentialsError, BotoCoreError, ClientError) as exc:
            self.logger.warning("AWS asset collection failed: %s", exc)

        return assets

    def _collect_bucket_acl(self, bucket_name, s3_client):
        """Read the bucket ACL if possible and return a metadata section."""
        try:
            acl = s3_client.get_bucket_acl(Bucket=bucket_name).get("Grants", [])
            return {"acl": acl}
        except ClientError as exc:
            self.logger.debug("Unable to read ACL for bucket %s: %s", bucket_name, exc)
            return {"acl_error": str(exc)}

    def _collect_bucket_policy(self, bucket_name, s3_client):
        """Read the bucket policy if possible and return a metadata section."""
        try:
            policy = s3_client.get_bucket_policy(Bucket=bucket_name).get("Policy")
            return {"policy": policy}
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in ["NoSuchBucketPolicy", "AccessDenied"]:
                self.logger.debug("Unable to read policy for bucket %s: %s", bucket_name, exc)
            return {"policy_error": str(exc)}
