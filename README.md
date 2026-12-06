# Cloud Security Scanner

A Python command-line scanner that collects AWS S3 buckets and Azure storage accounts and reports selected public access risks.

## Requirements

- Python 3.10 or newer
- AWS credentials with permission to list buckets and read bucket ACLs and policies
- Azure credentials supported by `DefaultAzureCredential` and permission to list resources

Install dependencies:

```bash
pip install -r requirements.txt
```

## Configuration

Edit `config/scanner-config.yaml` to choose providers and set provider options. AWS credentials can come from the standard AWS environment/profile chain or `aws.access_key_id` and `aws.secret_access_key`. Azure uses `azure.subscription_id` or `AZURE_SUBSCRIPTION_ID` and `DefaultAzureCredential` for authentication.

The `exclude.resources` list excludes exact resource IDs, and `exclude.types` excludes resource types case-insensitively. Reports currently support JSON only.

## Run

```bash
python -m scanner.cli
python -m scanner.cli --provider aws
python -m scanner.cli --report reports/scan-report.json
python -m scanner.cli --dry-run
python -m scanner.cli --debug
```

The `--provider` option selects just that provider even when it is not in the configured provider list. Without it, all configured providers are scanned. Results are written to `reports/scan-report.json` by default. `--dry-run` skips report writing.

## Current checks

- AWS: bucket ACLs and policies with wildcard public principals
- Azure: storage account network ACLs configured to allow all networks or all IP addresses

The scanner is an initial, read-only implementation. It does not modify cloud resources, and its current checks are not a complete assessment of either cloud environment.
