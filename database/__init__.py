"""
Database module for threat intelligence persistence.

Provides SQLite connection management, schema initialization, and
repository layer for persisting threat intelligence data locally.

No external network access is performed.
"""

from database.connection import DatabaseConnection, get_connection
from database.schema import initialize_database

__all__ = [
    "DatabaseConnection",
    "get_connection",
    "initialize_database",
]
