"""
SQLite database connection management.

Provides reliable connection handling with context managers,
transaction management, and resource cleanup.
"""

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Optional

from config.settings import DATABASE_DIR


class DatabaseConnection:
    """Manages SQLite database connections."""

    def __init__(self, database_path: Optional[Path] = None):
        """
        Initialize database connection manager.

        Args:
            database_path: Path to SQLite database file.
                          Defaults to DATABASE_DIR/threat_intelligence.db
        """
        if database_path is None:
            # Ensure database directory exists
            DATABASE_DIR.mkdir(parents=True, exist_ok=True)
            database_path = DATABASE_DIR / "threat_intelligence.db"

        self.database_path = Path(database_path)
        self._connection: Optional[sqlite3.Connection] = None

    @property
    def connection(self) -> sqlite3.Connection:
        """Get or create database connection."""
        if self._connection is None:
            self._connection = self._create_connection()
        return self._connection

    def _create_connection(self) -> sqlite3.Connection:
        """
        Create a new SQLite connection.

        Enables foreign key constraints and sets sensible defaults.
        Uses check_same_thread=False to support Streamlit's multi-threaded model.
        """
        conn = sqlite3.connect(str(self.database_path), check_same_thread=False)
        # Enable foreign key enforcement
        conn.execute("PRAGMA foreign_keys = ON")
        # Set row factory for dict-like access
        conn.row_factory = sqlite3.Row
        return conn

    def close(self) -> None:
        """Close database connection."""
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def commit(self) -> None:
        """Commit pending transactions."""
        self.connection.commit()

    def rollback(self) -> None:
        """Rollback pending transactions."""
        self.connection.rollback()

    @contextmanager
    def transaction(self):
        """
        Context manager for database transactions.

        Commits on success, rolls back on exception.
        """
        try:
            yield self.connection
            self.commit()
        except Exception:
            self.rollback()
            raise

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        """
        Execute a parameterized SQL query.

        Args:
            sql: SQL query with ? placeholders
            params: Query parameters (tuple)

        Returns:
            Cursor object with results
        """
        return self.connection.execute(sql, params)

    def execute_many(self, sql: str, params_list: list) -> sqlite3.Cursor:
        """
        Execute a parameterized SQL query multiple times.

        Args:
            sql: SQL query with ? placeholders
            params_list: List of parameter tuples

        Returns:
            Cursor object
        """
        return self.connection.executemany(sql, params_list)

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        if exc_type is None:
            self.commit()
        else:
            self.rollback()
        self.close()


# Global connection instance
_global_connection: Optional[DatabaseConnection] = None


def get_connection(database_path: Optional[Path] = None) -> DatabaseConnection:
    """
    Get global database connection instance.

    Args:
        database_path: Path to database (used only on first call)

    Returns:
        DatabaseConnection instance
    """
    global _global_connection
    if _global_connection is None:
        _global_connection = DatabaseConnection(database_path)
    return _global_connection


def reset_connection() -> None:
    """Reset global connection (for testing)."""
    global _global_connection
    if _global_connection is not None:
        _global_connection.close()
    _global_connection = None
