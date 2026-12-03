"""
Threat intelligence ingestion pipeline.

Orchestrates loading, parsing, normalizing, extracting, validating, and
deduplicating threat intelligence data from local JSON datasets.
"""

from datetime import datetime
from typing import Dict, Any, List, Optional

from ingestion.loader import JSONLoader, DatasetLoadError
from ingestion.parser import RecordParser, ParsingError
from ingestion.normalizer import Normalizer, NormalizationError
from ingestion.extractor import IOCExtractor
from ingestion.deduplicator import Deduplicator, DuplicateInfo
from ingestion.results import IngestionResult


class IngestionPipeline:
    """Main ingestion pipeline orchestrator."""

    def __init__(self):
        """Initialize pipeline components."""
        self.loader = JSONLoader()
        self.parser = RecordParser()
        self.normalizer = Normalizer()
        self.extractor = IOCExtractor()
        self.deduplicator = Deduplicator()

    def ingest_indicators(self) -> IngestionResult:
        """
        Ingest indicators from local dataset.

        Returns:
            IngestionResult with processing outcomes
        """
        result = IngestionResult(dataset_name="indicators")

        try:
            # Load dataset
            raw_records = self.loader.load_indicators()
            result.total_records = len(raw_records)
        except DatasetLoadError as e:
            result.add_error(f"Failed to load indicators: {e}")
            return result

        # Deduplicate at raw level
        deduplicated, duplicate_info = self.deduplicator.find_duplicate_indicators(raw_records)
        result.duplicate_records = len(duplicate_info)
        for dup in duplicate_info:
            result.add_duplicate_info({
                'original_id': dup.original_id,
                'duplicate_ids': dup.duplicate_ids,
                'value': dup.value,
                'type': dup.indicator_type,
                'count': dup.count,
            })

        # Parse and validate each record
        for record in deduplicated:
            try:
                indicator = self.parser.parse_indicator(record)
                result.accepted_records += 1
            except ParsingError as e:
                record_id = record.get('id', 'unknown')
                result.add_validation_error(record_id, str(e))
                result.rejected_records += 1
            except Exception as e:
                record_id = record.get('id', 'unknown')
                result.add_validation_error(record_id, f"Unexpected error: {e}")
                result.rejected_records += 1

        return result

    def ingest_threats(self) -> IngestionResult:
        """
        Ingest threats from local dataset.

        Returns:
            IngestionResult with processing outcomes
        """
        result = IngestionResult(dataset_name="threat_feed")

        try:
            raw_records = self.loader.load_threats()
            result.total_records = len(raw_records)
        except DatasetLoadError as e:
            result.add_error(f"Failed to load threats: {e}")
            return result

        # Parse and validate each record
        for record in raw_records:
            try:
                threat = self.parser.parse_threat(record)
                result.accepted_records += 1

                # Extract IOCs from description
                if 'description' in record:
                    extracted = self.extractor.extract_all_iocs(record['description'])
                    total_extracted = sum(len(v) for v in extracted.values())
                    result.extracted_indicators += total_extracted
            except ParsingError as e:
                record_id = record.get('id', 'unknown')
                result.add_validation_error(record_id, str(e))
                result.rejected_records += 1
            except Exception as e:
                record_id = record.get('id', 'unknown')
                result.add_validation_error(record_id, f"Unexpected error: {e}")
                result.rejected_records += 1

        return result

    def ingest_observations(self) -> IngestionResult:
        """
        Ingest observations from local dataset.

        Returns:
            IngestionResult with processing outcomes
        """
        result = IngestionResult(dataset_name="observations")

        try:
            raw_records = self.loader.load_observations()
            result.total_records = len(raw_records)
        except DatasetLoadError as e:
            result.add_error(f"Failed to load observations: {e}")
            return result

        # Parse and validate each record
        for record in raw_records:
            try:
                observation = self.parser.parse_observation(record)
                result.accepted_records += 1

                # Extract IOCs from description
                if 'description' in record:
                    extracted = self.extractor.extract_all_iocs(record['description'])
                    total_extracted = sum(len(v) for v in extracted.values())
                    result.extracted_indicators += total_extracted
            except ParsingError as e:
                record_id = record.get('id', 'unknown')
                result.add_validation_error(record_id, str(e))
                result.rejected_records += 1
            except Exception as e:
                record_id = record.get('id', 'unknown')
                result.add_validation_error(record_id, f"Unexpected error: {e}")
                result.rejected_records += 1

        return result

    def ingest_vulnerabilities(self) -> IngestionResult:
        """
        Ingest vulnerabilities from local dataset.

        Returns:
            IngestionResult with processing outcomes
        """
        result = IngestionResult(dataset_name="vulnerabilities")

        try:
            raw_records = self.loader.load_vulnerabilities()
            result.total_records = len(raw_records)
        except DatasetLoadError as e:
            result.add_error(f"Failed to load vulnerabilities: {e}")
            return result

        # Parse and validate each record
        for record in raw_records:
            try:
                vulnerability = self.parser.parse_vulnerability(record)
                result.accepted_records += 1

                # Extract IOCs from description
                if 'description' in record:
                    extracted = self.extractor.extract_all_iocs(record['description'])
                    total_extracted = sum(len(v) for v in extracted.values())
                    result.extracted_indicators += total_extracted
            except ParsingError as e:
                record_id = record.get('id', 'unknown')
                result.add_validation_error(record_id, str(e))
                result.rejected_records += 1
            except Exception as e:
                record_id = record.get('id', 'unknown')
                result.add_validation_error(record_id, f"Unexpected error: {e}")
                result.rejected_records += 1

        return result

    def ingest_assets(self) -> IngestionResult:
        """
        Ingest assets from local dataset.

        Returns:
            IngestionResult with processing outcomes
        """
        result = IngestionResult(dataset_name="assets")

        try:
            raw_records = self.loader.load_assets()
            result.total_records = len(raw_records)
        except DatasetLoadError as e:
            result.add_error(f"Failed to load assets: {e}")
            return result

        # Parse and validate each record
        for record in raw_records:
            try:
                asset = self.parser.parse_asset(record)
                result.accepted_records += 1
            except ParsingError as e:
                record_id = record.get('id', 'unknown')
                result.add_validation_error(record_id, str(e))
                result.rejected_records += 1
            except Exception as e:
                record_id = record.get('id', 'unknown')
                result.add_validation_error(record_id, f"Unexpected error: {e}")
                result.rejected_records += 1

        return result

    def ingest_all_datasets(self) -> Dict[str, IngestionResult]:
        """
        Ingest all available datasets.

        Returns:
            Dictionary mapping dataset names to IngestionResult objects
        """
        return {
            'indicators': self.ingest_indicators(),
            'threats': self.ingest_threats(),
            'observations': self.ingest_observations(),
            'vulnerabilities': self.ingest_vulnerabilities(),
            'assets': self.ingest_assets(),
        }
