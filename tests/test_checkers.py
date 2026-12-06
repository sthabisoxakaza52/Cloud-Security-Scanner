from scanner.checkers.aws_s3_public import AwsS3PublicChecker
from scanner.checkers.azure_storage_public import AzureStoragePublicChecker


def test_aws_acl_public_finding():
    checker = AwsS3PublicChecker({})
    asset = {
        "provider": "aws",
        "type": "s3_bucket",
        "id": "demo-bucket",
        "metadata": {
            "acl": [{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}}],
        },
    }

    findings = checker.check(asset)

    assert findings[0]["title"] == "Public S3 bucket ACL"
    assert findings[0]["severity"] == "high"


def test_aws_policy_public_finding():
    checker = AwsS3PublicChecker({})
    asset = {
        "provider": "aws",
        "type": "s3_bucket",
        "id": "demo-bucket",
        "metadata": {
            "policy": '{"Statement": [{"Effect": "Allow", "Principal": "*"}]}'
        },
    }

    findings = checker.check(asset)

    assert findings[0]["title"] == "Public S3 bucket policy"
    assert findings[0]["severity"] == "high"


def test_azure_storage_public_finding():
    checker = AzureStoragePublicChecker({})
    asset = {
        "provider": "azure",
        "type": "Microsoft.Storage/storageAccounts",
        "id": "/subscriptions/demo/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/demo",
        "metadata": {
            "properties": {
                "networkAcls": {"defaultAction": "Allow"}
            }
        },
    }

    findings = checker.check(asset)

    assert findings[0]["title"] == "Public Azure storage account"
    assert findings[0]["severity"] == "medium"


def test_aws_policy_public_finding_for_wildcard_principal_list():
    checker = AwsS3PublicChecker({})
    asset = {
        "provider": "aws",
        "type": "s3_bucket",
        "id": "demo-bucket",
        "metadata": {
            "policy": '{"Statement": [{"Effect": "Allow", "Principal": {"AWS": ["*"]}}]}'
        },
    }

    findings = checker.check(asset)

    assert findings[0]["title"] == "Public S3 bucket policy"


def test_azure_storage_public_finding_for_all_ips():
    checker = AzureStoragePublicChecker({})
    asset = {
        "provider": "azure",
        "type": "Microsoft.Storage/storageAccounts",
        "id": "/subscriptions/demo/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/demo",
        "metadata": {
            "properties": {
                "networkAcls": {
                    "defaultAction": "Deny",
                    "ipRules": [{"value": "0.0.0.0/0"}],
                }
            }
        },
    }

    findings = checker.check(asset)

    assert findings[0]["title"] == "Public Azure storage account"
