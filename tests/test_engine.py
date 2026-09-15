from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from scanner.engine import ScannerEngine
from scanner.providers.aws_provider import AwsProvider


def test_load_config_normalizes_single_provider_string(tmp_path):
    config_file = tmp_path / "scanner-config.yaml"
    config_file.write_text("providers: aws\n", encoding="utf-8")

    engine = ScannerEngine(config_path=config_file)
    engine.load_config()

    assert engine.config["providers"] == ["aws"]


def test_load_config_adds_default_provider_list_when_missing(tmp_path):
    config_file = tmp_path / "scanner-config.yaml"
    config_file.write_text("aws:\n  region: us-east-1\n", encoding="utf-8")

    engine = ScannerEngine(config_path=config_file)
    engine.load_config()

    assert engine.config["providers"] == ["aws", "azure"]


def test_validate_config_rejects_unsupported_provider(tmp_path):
    config_file = tmp_path / "scanner-config.yaml"
    config_file.write_text("providers: gcp\n", encoding="utf-8")

    engine = ScannerEngine(config_path=config_file)
    engine.load_config()

    with pytest.raises(ValueError, match="Unsupported provider"):
        engine.validate_config()


def test_validate_config_requires_aws_credentials_when_aws_enabled(tmp_path):
    config_file = tmp_path / "scanner-config.yaml"
    config_file.write_text("providers: [aws]\naws:\n  region: us-east-1\n", encoding="utf-8")

    engine = ScannerEngine(config_path=config_file)
    engine.load_config()

    with pytest.raises(ValueError, match="AWS credentials"):
        engine.validate_config()


def test_validate_config_requires_azure_subscription_when_azure_enabled(tmp_path):
    config_file = tmp_path / "scanner-config.yaml"
    config_file.write_text("providers: [azure]\nazure:\n  subscription_id: \"<YOUR_AZURE_SUBSCRIPTION_ID>\"\n", encoding="utf-8")

    engine = ScannerEngine(config_path=config_file)
    engine.load_config()

    with pytest.raises(ValueError, match="Azure subscription"):
        engine.validate_config()


def test_aws_provider_handles_invalid_access_key_gracefully():
    mock_session = MagicMock()
    mock_session.client.side_effect = ClientError(
        {"Error": {"Code": "InvalidAccessKeyId", "Message": "The AWS Access Key Id you provided does not exist"}},
        "ListBuckets",
    )

    with patch("scanner.providers.aws_provider.boto3.Session", return_value=mock_session):
        provider = AwsProvider({"aws": {"region": "us-east-1"}})

    result = provider.collect_assets()

    assert result == []
