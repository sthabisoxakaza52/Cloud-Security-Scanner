"""Simple report writer for scan results."""

import json
from pathlib import Path
from typing import Any, Dict


class ReportWriter:
    """Save scan output to a local file."""

    def __init__(self, default_format: str = "json"):
        self.default_format = default_format

    def write(self, report: Dict[str, Any], path: str) -> None:
        if self.default_format.lower() != "json":
            raise ValueError(f"Unsupported report format: {self.default_format}")
        path_obj = Path(path)
        path_obj.parent.mkdir(parents=True, exist_ok=True)

        with path_obj.open("w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
