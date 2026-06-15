# Project Directory Structure

This document outlines the directory structure for the Cloud Security Scanner Python project.

```text
cloud-security-scanner/
├── config/
│   └── scanner-config.yaml       <-- Global settings (regions, excluded resources)
├── docs/
│   ├── architecture.md           <-- System documentation
│   └── project-dir.md            <-- Directory structure documentation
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
