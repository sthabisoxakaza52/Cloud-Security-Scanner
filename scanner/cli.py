"""Command-line interface for the Cloud Security Scanner."""

import argparse

from .engine import ScannerEngine


def parse_args():
    parser = argparse.ArgumentParser(description="Cloud Security Scanner")
    parser.add_argument("--config", default="config/scanner-config.yaml", help="Config file path")
    parser.add_argument("--provider", choices=["aws", "azure", "all"], default="all", help="Provider to scan")
    parser.add_argument("--report", default="reports/scan-report.json", help="Report file")
    parser.add_argument("--dry-run", action="store_true", help="Do not write report")
    parser.add_argument("--debug", action="store_true", help="Show debug output")
    return parser.parse_args()


def main():
    args = parse_args()
    engine = ScannerEngine(
        config_path=args.config,
        provider_filter=args.provider,
        report_path=args.report,
        dry_run=args.dry_run,
        debug=args.debug,
    )
    engine.run()


if __name__ == "__main__":
    main()
