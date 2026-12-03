"""
Data parsing for threat intelligence records.

Parses raw records from JSON datasets into Pydantic model instances.
Uses existing Phase 1 schemas. Preserves relationships via identifiers.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional, Type
from pydantic import ValidationError

from schemas import (
    Indicator,
    Threat,
    Observation,
    Vulnerability,
    Asset,
    AwarenessQuestion,
)
from schemas.base import ProvenanceMetadata


class ParsingError(Exception):
    """Raised when record parsing fails."""
    pass


class RecordParser:
    """Parses threat intelligence records into Pydantic models."""

    @staticmethod
    def parse_indicator(record: Dict[str, Any]) -> Indicator:
        """
        Parse an indicator record.

        Args:
            record: Raw record dictionary

        Returns:
            Indicator model instance

        Raises:
            ParsingError: If parsing or validation fails
        """
        try:
            # Extract provenance if present
            if "provenance" not in record and "source" in record:
                record["provenance"] = {
                    "source": record["source"],
                    "collected_at": record.get("created_at", datetime.utcnow().isoformat()),
                    "feed_name": record.get("feed_name"),
                    "analyst": None,
                    "confidence_level": None,
                }

            return Indicator(**record)
        except ValidationError as e:
            raise ParsingError(f"Failed to parse indicator: {e}")
        except Exception as e:
            raise ParsingError(f"Unexpected error parsing indicator: {e}")

    @staticmethod
    def parse_threat(record: Dict[str, Any]) -> Threat:
        """
        Parse a threat record.

        Args:
            record: Raw record dictionary

        Returns:
            Threat model instance

        Raises:
            ParsingError: If parsing or validation fails
        """
        try:
            # Extract provenance if present
            if "provenance" not in record and "source" in record:
                record["provenance"] = {
                    "source": record["source"],
                    "collected_at": record.get("created_at", datetime.utcnow().isoformat()),
                    "feed_name": record.get("feed_name"),
                    "analyst": None,
                    "confidence_level": None,
                }

            return Threat(**record)
        except ValidationError as e:
            raise ParsingError(f"Failed to parse threat: {e}")
        except Exception as e:
            raise ParsingError(f"Unexpected error parsing threat: {e}")

    @staticmethod
    def parse_observation(record: Dict[str, Any]) -> Observation:
        """
        Parse an observation record.

        Args:
            record: Raw record dictionary

        Returns:
            Observation model instance

        Raises:
            ParsingError: If parsing or validation fails
        """
        try:
            # Extract provenance if present
            if "provenance" not in record and "source" in record:
                record["provenance"] = {
                    "source": record["source"],
                    "collected_at": record.get("created_at", datetime.utcnow().isoformat()),
                    "feed_name": record.get("feed_name"),
                    "analyst": None,
                    "confidence_level": None,
                }

            return Observation(**record)
        except ValidationError as e:
            raise ParsingError(f"Failed to parse observation: {e}")
        except Exception as e:
            raise ParsingError(f"Unexpected error parsing observation: {e}")

    @staticmethod
    def parse_vulnerability(record: Dict[str, Any]) -> Vulnerability:
        """
        Parse a vulnerability record.

        Args:
            record: Raw record dictionary

        Returns:
            Vulnerability model instance

        Raises:
            ParsingError: If parsing or validation fails
        """
        try:
            # Extract provenance if present
            if "provenance" not in record and "source" in record:
                record["provenance"] = {
                    "source": record["source"],
                    "collected_at": record.get("created_at", datetime.utcnow().isoformat()),
                    "feed_name": record.get("feed_name"),
                    "analyst": None,
                    "confidence_level": None,
                }

            return Vulnerability(**record)
        except ValidationError as e:
            raise ParsingError(f"Failed to parse vulnerability: {e}")
        except Exception as e:
            raise ParsingError(f"Unexpected error parsing vulnerability: {e}")

    @staticmethod
    def parse_asset(record: Dict[str, Any]) -> Asset:
        """
        Parse an asset record.

        Args:
            record: Raw record dictionary

        Returns:
            Asset model instance

        Raises:
            ParsingError: If parsing or validation fails
        """
        try:
            # Extract provenance if present
            if "provenance" not in record and "source" in record:
                record["provenance"] = {
                    "source": record["source"],
                    "collected_at": record.get("created_at", datetime.utcnow().isoformat()),
                    "feed_name": record.get("feed_name"),
                    "analyst": None,
                    "confidence_level": None,
                }

            return Asset(**record)
        except ValidationError as e:
            raise ParsingError(f"Failed to parse asset: {e}")
        except Exception as e:
            raise ParsingError(f"Unexpected error parsing asset: {e}")
