"""
Threat intelligence ingestion pipeline.

Provides modular components for loading, parsing, normalizing, extracting,
validating and deduplicating threat intelligence data from local JSON datasets.

No external network access or DNS resolution is performed.
"""

from ingestion.results import IngestionResult
from ingestion.pipeline import IngestionPipeline

__all__ = [
    "IngestionResult",
    "IngestionPipeline",
]
