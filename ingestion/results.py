"""
Structured results from ingestion pipeline execution.

Collects and reports ingestion metrics and outcomes.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Any, Optional


@dataclass
class IngestionResult:
    """Results from an ingestion pipeline execution."""

    dataset_name: str
    """Name of the dataset processed"""

    total_records: int = 0
    """Total records in source dataset"""

    accepted_records: int = 0
    """Number of successfully validated records"""

    rejected_records: int = 0
    """Number of records that failed validation"""

    duplicate_records: int = 0
    """Number of duplicate records detected"""

    extracted_indicators: int = 0
    """Total indicators extracted from text fields"""

    processing_errors: List[str] = field(default_factory=list)
    """List of error messages during processing"""

    validation_errors: Dict[str, List[str]] = field(default_factory=dict)
    """Mapping of record ID to validation error messages"""

    duplicate_info: List[Dict[str, Any]] = field(default_factory=list)
    """Information about detected duplicates"""

    processing_timestamp: datetime = field(default_factory=datetime.utcnow)
    """Timestamp when ingestion was performed"""

    source_provenance: Optional[Dict[str, Any]] = None
    """Provenance information about the data source"""

    def add_error(self, message: str) -> None:
        """Add a processing error message."""
        self.processing_errors.append(message)

    def add_validation_error(self, record_id: str, error: str) -> None:
        """Add a validation error for a specific record."""
        if record_id not in self.validation_errors:
            self.validation_errors[record_id] = []
        self.validation_errors[record_id].append(error)

    def add_duplicate_info(self, duplicate_dict: Dict[str, Any]) -> None:
        """Add duplicate information."""
        self.duplicate_info.append(duplicate_dict)

    @property
    def is_successful(self) -> bool:
        """Whether ingestion completed without fatal errors."""
        return len(self.processing_errors) == 0

    @property
    def accuracy_percent(self) -> float:
        """Percentage of records that were accepted."""
        if self.total_records == 0:
            return 0.0
        return (self.accepted_records / self.total_records) * 100

    def summary(self) -> str:
        """Return a human-readable summary of results."""
        lines = [
            f"Ingestion Results: {self.dataset_name}",
            f"  Total records: {self.total_records}",
            f"  Accepted: {self.accepted_records}",
            f"  Rejected: {self.rejected_records}",
            f"  Duplicates: {self.duplicate_records}",
            f"  Accuracy: {self.accuracy_percent:.1f}%",
            f"  Extracted IOCs: {self.extracted_indicators}",
            f"  Processing errors: {len(self.processing_errors)}",
            f"  Validation errors: {len(self.validation_errors)}",
            f"  Timestamp: {self.processing_timestamp.isoformat()}",
        ]
        return "\n".join(lines)
