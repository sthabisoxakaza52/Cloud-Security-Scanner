# Cloud Security Scanner

Cloud Security Scanner is a Python-based starter application for discovering and reporting security risks across cloud resources. It is designed to support scanning multiple cloud providers, collecting assets, applying rule-based checks and generating local reports.

## Project Directory Structure

```text
cloud-security-scanner/
├── config/
│   └── scanner-config.yaml       <-- Global settings (regions, excluded resources)
├── docs/
│   └── architecture.md           <-- System documentation
├── reports/                      <-- Default local landing folder for scan results
├── scanner/                      <-- Main Application Package
│   ├── __init__.py
│   ├── cli.py                    <-- Command-line interface definitions (argparse)
│   ├── engine.py                 <-- Core orchestration loop
│   │
│   ├── providers/                <-- Cloud API Integration Layer
│   │   ├── __init__.py
│   │   ├── aws_provider.py       <-- AWS Boto3 connections & asset collection
│   │   └── azure_provider.py     <-- Azure SDK connections & asset collection
│   │
│   └── checkers/                 <-- Security Rules & Logic
│       ├── __init__.py
│       ├── base_checker.py       <-- Blueprint that all security rules inherit
│       ├── aws_s3_public.py      <-- Policy: Detects public S3 buckets
│       └── azure_storage_ssh.py  <-- Policy: Detects exposed ports
│
├── .gitignore
├── README.md
└── requirements.txt
```

## Description

`cloud-security-scanner` is a Python-based security scanner scaffold for cloud environments.
It is designed to support multiple cloud providers, security rule checkers and a modular command-line interface.

### `config/scanner-config.yaml`

Global scanner settings, including regions and excluded resources.

### `docs/architecture.md`

Architecture and design documentation for the scanner.

### `reports/`

Default folder for scan result output.

### `scanner/`

Main application package.

#### `scanner/cli.py`

Command-line interface definitions and startup logic.

#### `scanner/engine.py`

Core orchestration loop and scan workflow.

#### `scanner/providers/`

Cloud provider integration layer for AWS and Azure asset collection.

#### `scanner/checkers/`

Security rule implementations.

## How to run

Install dependencies first:

```bash
pip install -r requirements.txt
```

Then run the CLI once implementation is added:

```bash
pip install -r requirements.txt
python -m scanner.cli
```

Replace the Azure subscription ID in `config/scanner-config.yaml` with your own.
