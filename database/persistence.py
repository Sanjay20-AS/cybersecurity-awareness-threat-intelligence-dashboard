"""
Ingestion to database persistence integration.

Bridges the Phase 2 ingestion pipeline with Phase 3 database persistence.
Handles validation, duplicate detection, and transaction management.
"""

from typing import Dict, Any

from ingestion.pipeline import IngestionPipeline
from ingestion.results import IngestionResult
from database.connection import DatabaseConnection
from database.repositories import (
    IndicatorRepository,
    VulnerabilityRepository,
    ObservationRepository,
    ThreatRepository,
    AlertRepository,
    IncidentRepository,
    AssetRepository,
)


class PersistenceManager:
    """Manages ingestion and persistence workflows."""

    def __init__(self, conn: DatabaseConnection):
        """
        Initialize persistence manager.

        Args:
            conn: DatabaseConnection instance
        """
        self.conn = conn
        self.indicators_repo = IndicatorRepository(conn)
        self.vulnerabilities_repo = VulnerabilityRepository(conn)
        self.observations_repo = ObservationRepository(conn)
        self.threats_repo = ThreatRepository(conn)
        self.alerts_repo = AlertRepository(conn)
        self.incidents_repo = IncidentRepository(conn)
        self.assets_repo = AssetRepository(conn)

    def ingest_and_persist_indicators(self) -> Dict[str, Any]:
        """
        Load, validate and persist indicators.

        Returns:
            Dictionary with ingestion and persistence results
        """
        pipeline = IngestionPipeline()
        result = pipeline.ingest_indicators()

        # Track persistence results
        persistence_result = {
            'ingestion': result,
            'inserted': 0,
            'skipped_duplicates': 0,
            'errors': [],
        }

        # Note: Pipeline already deduplicates; we insert all deduplicated records
        # The database UNIQUE constraint will prevent true duplicates
        with self.conn.transaction():
            from ingestion.loader import JSONLoader
            loader = JSONLoader()
            raw_records = loader.load_indicators()

            # Deduplicate at ingestion level
            from ingestion.deduplicator import Deduplicator
            deduplicated, duplicate_info = Deduplicator.find_duplicate_indicators(raw_records)

            # Parse and persist deduplicated records
            from ingestion.parser import RecordParser, ParsingError
            for record in deduplicated:
                try:
                    indicator = RecordParser.parse_indicator(record)
                    self.indicators_repo.insert(indicator)
                    persistence_result['inserted'] += 1
                except ParsingError as e:
                    persistence_result['errors'].append(str(e))
                except Exception as e:
                    # Could be duplicate error from INSERT OR IGNORE
                    persistence_result['skipped_duplicates'] += 1

        persistence_result['duplicates_detected'] = len(duplicate_info)
        return persistence_result

    def ingest_and_persist_vulnerabilities(self) -> Dict[str, Any]:
        """Load, validate and persist vulnerabilities."""
        pipeline = IngestionPipeline()
        result = pipeline.ingest_vulnerabilities()

        persistence_result = {
            'ingestion': result,
            'inserted': 0,
            'skipped_duplicates': 0,
            'errors': [],
        }

        with self.conn.transaction():
            from ingestion.loader import JSONLoader
            loader = JSONLoader()
            raw_records = loader.load_vulnerabilities()

            from ingestion.parser import RecordParser, ParsingError
            for record in raw_records:
                try:
                    vulnerability = RecordParser.parse_vulnerability(record)
                    self.vulnerabilities_repo.insert(vulnerability)
                    persistence_result['inserted'] += 1
                except ParsingError as e:
                    persistence_result['errors'].append(str(e))
                except Exception as e:
                    persistence_result['skipped_duplicates'] += 1

        return persistence_result

    def ingest_and_persist_observations(self) -> Dict[str, Any]:
        """Load, validate and persist observations."""
        pipeline = IngestionPipeline()
        result = pipeline.ingest_observations()

        persistence_result = {
            'ingestion': result,
            'inserted': 0,
            'skipped_duplicates': 0,
            'errors': [],
        }

        with self.conn.transaction():
            from ingestion.loader import JSONLoader
            loader = JSONLoader()
            raw_records = loader.load_observations()

            from ingestion.parser import RecordParser, ParsingError
            for record in raw_records:
                try:
                    observation = RecordParser.parse_observation(record)
                    self.observations_repo.insert(observation)
                    persistence_result['inserted'] += 1
                except ParsingError as e:
                    persistence_result['errors'].append(str(e))
                except Exception as e:
                    persistence_result['skipped_duplicates'] += 1

        return persistence_result

    def ingest_and_persist_threats(self) -> Dict[str, Any]:
        """Load, validate and persist threats."""
        pipeline = IngestionPipeline()
        result = pipeline.ingest_threats()

        persistence_result = {
            'ingestion': result,
            'inserted': 0,
            'skipped_duplicates': 0,
            'errors': [],
        }

        with self.conn.transaction():
            from ingestion.loader import JSONLoader
            loader = JSONLoader()
            raw_records = loader.load_threats()

            from ingestion.parser import RecordParser, ParsingError
            for record in raw_records:
                try:
                    threat = RecordParser.parse_threat(record)
                    self.threats_repo.insert(threat)
                    persistence_result['inserted'] += 1
                except ParsingError as e:
                    persistence_result['errors'].append(str(e))
                except Exception as e:
                    persistence_result['skipped_duplicates'] += 1

        return persistence_result

    def ingest_and_persist_assets(self) -> Dict[str, Any]:
        """Load, validate and persist assets."""
        pipeline = IngestionPipeline()
        result = pipeline.ingest_assets()

        persistence_result = {
            'ingestion': result,
            'inserted': 0,
            'skipped_duplicates': 0,
            'errors': [],
        }

        with self.conn.transaction():
            from ingestion.loader import JSONLoader
            loader = JSONLoader()
            raw_records = loader.load_assets()

            from ingestion.parser import RecordParser, ParsingError
            for record in raw_records:
                try:
                    asset = RecordParser.parse_asset(record)
                    self.assets_repo.insert(asset)
                    persistence_result['inserted'] += 1
                except ParsingError as e:
                    persistence_result['errors'].append(str(e))
                except Exception as e:
                    persistence_result['skipped_duplicates'] += 1

        return persistence_result

    def ingest_and_persist_all(self) -> Dict[str, Dict[str, Any]]:
        """Load, validate and persist all entity types."""
        return {
            'indicators': self.ingest_and_persist_indicators(),
            'vulnerabilities': self.ingest_and_persist_vulnerabilities(),
            'observations': self.ingest_and_persist_observations(),
            'threats': self.ingest_and_persist_threats(),
            'assets': self.ingest_and_persist_assets(),
        }

    def get_summary(self) -> Dict[str, int]:
        """Get summary statistics from database."""
        return {
            'indicators': self.indicators_repo.count(),
            'vulnerabilities': self.vulnerabilities_repo.count(),
            'observations': self.observations_repo.count(),
            'threats': self.threats_repo.count(),
            'alerts': self.alerts_repo.count(),
            'incidents': self.incidents_repo.count(),
            'assets': self.assets_repo.count(),
        }
