# Cloud Security Scanner Architecture

## Overview

Cloud Security Scanner is a modular Python application for discovering cloud security misconfigurations across AWS and Azure.
It is structured to separate cloud provider integration, rule-based security checks, orchestration logic and configuration.

## Components

### `config/`

- `scanner-config.yaml`
- Stores global settings such as cloud regions, excluded resources, and scan options.

### `scanner/`

The main application package, broken into three layers:

#### `scanner/cli.py`

- Handles command-line arguments and user interaction.
- Starts the scan engine and controls run modes.

#### `scanner/engine.py`

- Orchestrates the scanner workflow.
- Loads configuration, collects cloud assets, runs checks, and saves results.

#### `scanner/providers/`

- Contains cloud provider integrations.
- Each provider collects assets and metadata from a specific cloud API.
- `aws_provider.py` is responsible for AWS asset collection.
- `azure_provider.py` is responsible for Azure asset collection.

#### `scanner/checkers/`

- Contains security rule implementations.
- `base_checker.py` defines the common checker interface.
- `aws_s3_public.py` checks AWS S3 bucket public access.
- `azure_storage_public.py` checks Azure storage network exposure.

### `reports/`

- Default local output folder for scan results.
- Stores generated findings and report artifacts.

### `docs/`

- Contains design documentation and architecture references.

## Flow

1. CLI parses user options.
2. Engine loads `config/scanner-config.yaml`.
3. Provider modules collect cloud assets.
4. Checker modules evaluate assets against security policies.
5. Findings are written to `reports/`.
