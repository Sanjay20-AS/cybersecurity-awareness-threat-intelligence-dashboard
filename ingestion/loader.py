"""
JSON dataset loader for threat intelligence data.

Loads and validates local synthetic JSON datasets with comprehensive
error handling and sanity checks. No network access is performed.
"""

import json
from pathlib import Path
from typing import Any, List, Dict, Optional


class DatasetLoadError(Exception):
    """Raised when dataset loading fails."""
    pass


class JSONLoader:
    """Loads and validates JSON threat intelligence datasets."""

    def __init__(self, base_path: Optional[Path] = None):
        """
        Initialize JSON loader.

        Args:
            base_path: Base directory for datasets. Defaults to data/synthetic/
        """
        self.base_path = base_path or Path("data/synthetic")

    def load_dataset(self, filename: str) -> List[Dict[str, Any]]:
        """
        Load a JSON dataset file.

        Args:
            filename: Name of the dataset file (e.g., "indicators.json")

        Returns:
            List of records from the dataset

        Raises:
            DatasetLoadError: If file not found, invalid JSON, or structural issues
        """
        file_path = self.base_path / filename

        # Validate file exists
        if not file_path.exists():
            raise DatasetLoadError(f"Dataset file not found: {file_path}")

        if not file_path.is_file():
            raise DatasetLoadError(f"Path is not a file: {file_path}")

        # Load JSON
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            raise DatasetLoadError(f"Invalid JSON in {filename}: {e}")
        except IOError as e:
            raise DatasetLoadError(f"Cannot read file {filename}: {e}")

        # Validate structure
        if not isinstance(data, list):
            raise DatasetLoadError(
                f"Dataset {filename} must be a JSON array (list), got {type(data).__name__}"
            )

        # Warn if empty (but allow it)
        if len(data) == 0:
            # Empty datasets are valid but may be unexpected
            pass

        return data

    def load_indicators(self) -> List[Dict[str, Any]]:
        """Load indicators dataset."""
        return self.load_dataset("indicators.json")

    def load_threats(self) -> List[Dict[str, Any]]:
        """Load threat feed dataset."""
        return self.load_dataset("threat_feed.json")

    def load_observations(self) -> List[Dict[str, Any]]:
        """Load observations dataset."""
        return self.load_dataset("observations.json")

    def load_vulnerabilities(self) -> List[Dict[str, Any]]:
        """Load vulnerabilities dataset."""
        return self.load_dataset("vulnerabilities.json")

    def load_assets(self) -> List[Dict[str, Any]]:
        """Load assets dataset."""
        return self.load_dataset("assets.json")

    def load_awareness_questions(self) -> List[Dict[str, Any]]:
        """Load awareness questions dataset."""
        return self.load_dataset("awareness_questions.json")
