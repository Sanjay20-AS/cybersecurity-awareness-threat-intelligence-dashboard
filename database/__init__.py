"""
Database module for threat intelligence persistence.

Provides SQLite connection management, schema initialization, and
repository layer for persisting threat intelligence data locally.

No external network access is performed.
"""

from database.connection import DatabaseConnection, get_connection
from database.schema import initialize_database
from database.soc_repository import (
    CorrelationRepository,
    DetectionRepository,
    InvestigationRepository,
    InvestigationEvidenceRepository,
    AnalystNoteRepository,
    MitreMappingRepository,
)

__all__ = [
    "DatabaseConnection",
    "get_connection",
    "initialize_database",
    "CorrelationRepository",
    "DetectionRepository",
    "InvestigationRepository",
    "InvestigationEvidenceRepository",
    "AnalystNoteRepository",
    "MitreMappingRepository",
]
