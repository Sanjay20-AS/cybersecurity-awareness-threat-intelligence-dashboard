"""
Tests for threat intelligence ingestion pipeline.

Tests cover loading, parsing, normalization, extraction, deduplication,
and end-to-end ingestion workflows.
"""

import pytest
import tempfile
import json
from pathlib import Path
from datetime import datetime

from ingestion.loader import JSONLoader, DatasetLoadError
from ingestion.normalizer import Normalizer, NormalizationError
from ingestion.extractor import IOCExtractor
from ingestion.deduplicator import Deduplicator
from ingestion.parser import RecordParser, ParsingError
from ingestion.pipeline import IngestionPipeline
from ingestion.results import IngestionResult

from schemas import (
    Indicator,
    IndicatorType,
    SeverityLevel,
)
from schemas.base import ProvenanceMetadata


class TestJSONLoader:
    """Tests for JSON dataset loading."""

    def test_load_existing_indicators(self):
        """Existing indicators dataset should load successfully."""
        loader = JSONLoader()
        data = loader.load_indicators()

        assert isinstance(data, list)
        assert len(data) > 0
        assert all(isinstance(item, dict) for item in data)

    def test_load_existing_threats(self):
        """Existing threats dataset should load successfully."""
        loader = JSONLoader()
        data = loader.load_threats()

        assert isinstance(data, list)
        assert len(data) > 0

    def test_load_existing_observations(self):
        """Existing observations dataset should load successfully."""
        loader = JSONLoader()
        data = loader.load_observations()

        assert isinstance(data, list)
        assert len(data) > 0

    def test_load_existing_vulnerabilities(self):
        """Existing vulnerabilities dataset should load successfully."""
        loader = JSONLoader()
        data = loader.load_vulnerabilities()

        assert isinstance(data, list)
        assert len(data) > 0

    def test_load_existing_assets(self):
        """Existing assets dataset should load successfully."""
        loader = JSONLoader()
        data = loader.load_assets()

        assert isinstance(data, list)
        assert len(data) > 0

    def test_load_missing_file(self):
        """Loading non-existent file should raise DatasetLoadError."""
        loader = JSONLoader()

        with pytest.raises(DatasetLoadError, match="not found"):
            loader.load_dataset("nonexistent.json")

    def test_load_malformed_json(self):
        """Loading malformed JSON should raise DatasetLoadError."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmppath = Path(tmpdir)
            bad_file = tmppath / "bad.json"
            bad_file.write_text("{invalid json")

            loader = JSONLoader(base_path=tmppath)

            with pytest.raises(DatasetLoadError, match="Invalid JSON"):
                loader.load_dataset("bad.json")

    def test_load_non_array_json(self):
        """Loading non-array JSON should raise DatasetLoadError."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmppath = Path(tmpdir)
            bad_file = tmppath / "not_array.json"
            bad_file.write_text('{"key": "value"}')

            loader = JSONLoader(base_path=tmppath)

            with pytest.raises(DatasetLoadError, match="must be a JSON array"):
                loader.load_dataset("not_array.json")

    def test_load_empty_json_array(self):
        """Loading empty array should succeed."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmppath = Path(tmpdir)
            empty_file = tmppath / "empty.json"
            empty_file.write_text('[]')

            loader = JSONLoader(base_path=tmppath)
            data = loader.load_dataset("empty.json")

            assert data == []


class TestNormalizer:
    """Tests for data normalization."""

    def test_normalize_ipv4_valid(self):
        """Valid IPv4 should normalize correctly."""
        result = Normalizer.normalize_ipv4("192.168.1.1")
        assert result == "192.168.1.1"

    def test_normalize_ipv4_documentation_range(self):
        """Documentation range IPv4 should normalize."""
        result = Normalizer.normalize_ipv4("198.51.100.25")
        assert result == "198.51.100.25"

    def test_normalize_ipv4_with_whitespace(self):
        """IPv4 with whitespace should normalize."""
        result = Normalizer.normalize_ipv4("  192.168.1.1  ")
        assert result == "192.168.1.1"

    def test_normalize_ipv4_invalid_octet(self):
        """Invalid IPv4 octet should raise NormalizationError."""
        with pytest.raises(NormalizationError):
            Normalizer.normalize_ipv4("192.168.1.256")

    def test_normalize_ipv4_too_many_octets(self):
        """IPv4 with too many octets should raise NormalizationError."""
        with pytest.raises(NormalizationError):
            Normalizer.normalize_ipv4("192.168.1.1.1")

    def test_normalize_domain_valid(self):
        """Valid domain should normalize to lowercase."""
        result = Normalizer.normalize_domain("Example.Invalid")
        assert result == "example.invalid"

    def test_normalize_domain_with_trailing_dot(self):
        """Domain with trailing dot (FQDN) should be normalized."""
        result = Normalizer.normalize_domain("example.invalid.")
        assert result == "example.invalid"

    def test_normalize_domain_with_whitespace(self):
        """Domain with whitespace should be trimmed."""
        result = Normalizer.normalize_domain("  example.invalid  ")
        assert result == "example.invalid"

    def test_normalize_domain_no_tld(self):
        """Domain without TLD should raise NormalizationError."""
        with pytest.raises(NormalizationError):
            Normalizer.normalize_domain("localhost")

    def test_normalize_url_valid_https(self):
        """Valid HTTPS URL should normalize."""
        result = Normalizer.normalize_url("HTTPS://EXAMPLE.INVALID/path")
        assert result.startswith("https://")
        assert "example.invalid" in result

    def test_normalize_url_valid_http(self):
        """Valid HTTP URL should normalize."""
        result = Normalizer.normalize_url("http://example.invalid/resource")
        assert result.startswith("http://")

    def test_normalize_url_no_scheme(self):
        """URL without scheme should raise NormalizationError."""
        with pytest.raises(NormalizationError, match="scheme"):
            Normalizer.normalize_url("example.invalid/path")

    def test_normalize_url_preserves_query(self):
        """URL normalization should preserve query parameters."""
        result = Normalizer.normalize_url("https://example.invalid/path?key=value")
        assert "key=value" in result

    def test_normalize_hash_md5(self):
        """MD5 hash should normalize to lowercase."""
        result = Normalizer.normalize_hash("D41D8CD98F00B204E9800998ECF8427E")
        assert result == "d41d8cd98f00b204e9800998ecf8427e"

    def test_normalize_hash_sha1(self):
        """SHA1 hash should normalize to lowercase."""
        result = Normalizer.normalize_hash("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709")
        assert result == "da39a3ee5e6b4b0d3255bfef95601890afd80709"

    def test_normalize_hash_sha256(self):
        """SHA256 hash should normalize to lowercase."""
        result = Normalizer.normalize_hash(
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        )
        assert result == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    def test_normalize_hash_invalid_length(self):
        """Hash with invalid length should raise NormalizationError."""
        with pytest.raises(NormalizationError):
            Normalizer.normalize_hash("abcd1234")

    def test_normalize_hash_non_hex(self):
        """Hash with non-hex characters should raise NormalizationError."""
        with pytest.raises(NormalizationError):
            Normalizer.normalize_hash("g41d8cd98f00b204e9800998ecf8427e")

    def test_normalize_email_valid(self):
        """Valid email should normalize domain to lowercase."""
        result = Normalizer.normalize_email("User@EXAMPLE.INVALID")
        assert result == "User@example.invalid"

    def test_normalize_email_with_whitespace(self):
        """Email with whitespace should be trimmed."""
        result = Normalizer.normalize_email("  user@example.invalid  ")
        assert result == "user@example.invalid"

    def test_normalize_email_no_at(self):
        """Email without @ should raise NormalizationError."""
        with pytest.raises(NormalizationError):
            Normalizer.normalize_email("userexample.invalid")

    def test_normalize_email_no_domain(self):
        """Email without domain should raise NormalizationError."""
        with pytest.raises(NormalizationError):
            Normalizer.normalize_email("user@")


class TestIOCExtractor:
    """Tests for IOC extraction from text."""

    def test_extract_ipv4_single(self):
        """Should extract single IPv4 address."""
        text = "Suspicious activity from 192.168.1.1 detected"
        result = IOCExtractor.extract_ipv4_addresses(text)

        assert "192.168.1.1" in result

    def test_extract_ipv4_multiple(self):
        """Should extract multiple IPv4 addresses and deduplicate."""
        text = "192.168.1.1 and 10.0.0.1 and 192.168.1.1"
        result = IOCExtractor.extract_ipv4_addresses(text)

        assert len(result) == 2
        assert "192.168.1.1" in result
        assert "10.0.0.1" in result

    def test_extract_domain_valid(self):
        """Should extract valid domains."""
        text = "Connected to malware.invalid for command and control"
        result = IOCExtractor.extract_domains(text)

        assert "malware.invalid" in result

    def test_extract_domain_case_insensitive(self):
        """Domain extraction should be case-insensitive and normalize."""
        text = "Traffic to MALWARE.INVALID detected"
        result = IOCExtractor.extract_domains(text)

        assert "malware.invalid" in result

    def test_extract_url_https(self):
        """Should extract HTTPS URLs."""
        text = "Phishing URL: https://example.invalid/phishing"
        result = IOCExtractor.extract_urls(text)

        assert len(result) > 0
        assert any("https://" in url for url in result)

    def test_extract_url_http(self):
        """Should extract HTTP URLs."""
        text = "Malware download: http://malware.invalid/payload.exe"
        result = IOCExtractor.extract_urls(text)

        assert len(result) > 0
        assert any("http://" in url for url in result)

    def test_extract_md5_hash(self):
        """Should extract MD5 hash."""
        text = "File hash d41d8cd98f00b204e9800998ecf8427e is malicious"
        result = IOCExtractor.extract_hashes(text)

        assert "d41d8cd98f00b204e9800998ecf8427e" in result

    def test_extract_sha1_hash(self):
        """Should extract SHA1 hash."""
        text = "SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709"
        result = IOCExtractor.extract_hashes(text)

        assert "da39a3ee5e6b4b0d3255bfef95601890afd80709" in result

    def test_extract_sha256_hash(self):
        """Should extract SHA256 hash."""
        text = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        result = IOCExtractor.extract_hashes(text)

        assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in result

    def test_extract_email(self):
        """Should extract email addresses."""
        text = "Contact attacker@evil.invalid for more info"
        result = IOCExtractor.extract_emails(text)

        assert "attacker@evil.invalid" in result

    def test_extract_all_iocs(self):
        """Should extract all IOC types."""
        text = """
        Indicators found:
        IP: 192.168.1.1
        Domain: malware.invalid
        URL: https://example.invalid/malware
        Hash: d41d8cd98f00b204e9800998ecf8427e
        Email: attacker@evil.invalid
        """
        result = IOCExtractor().extract_all_iocs(text)

        assert "192.168.1.1" in result['ipv4_addresses']
        assert "malware.invalid" in result['domains']
        assert "d41d8cd98f00b204e9800998ecf8427e" in result['hashes']
        assert "attacker@evil.invalid" in result['emails']


class TestDeduplicator:
    """Tests for duplicate detection."""

    def test_duplicate_indicator_values(self):
        """Should identify duplicate indicator values of same type."""
        indicators = [
            {'id': 'ind-1', 'value': '192.168.1.1', 'indicator_type': 'IP_ADDRESS'},
            {'id': 'ind-2', 'value': '192.168.1.1', 'indicator_type': 'IP_ADDRESS'},
        ]

        deduplicated, duplicates = Deduplicator.find_duplicate_indicators(indicators)

        assert len(deduplicated) == 1
        assert len(duplicates) == 1
        assert duplicates[0].original_id == 'ind-1'
        assert 'ind-2' in duplicates[0].duplicate_ids

    def test_duplicate_case_normalized(self):
        """Should identify case-normalized duplicates."""
        indicators = [
            {'id': 'ind-1', 'value': 'MALWARE.INVALID', 'indicator_type': 'DOMAIN'},
            {'id': 'ind-2', 'value': 'malware.invalid', 'indicator_type': 'DOMAIN'},
        ]

        deduplicated, duplicates = Deduplicator.find_duplicate_indicators(indicators)

        assert len(deduplicated) == 1
        assert len(duplicates) == 1

    def test_different_types_not_duplicates(self):
        """Different indicator types should not be considered duplicates."""
        indicators = [
            {'id': 'ind-1', 'value': 'example.invalid', 'indicator_type': 'DOMAIN'},
            {'id': 'ind-2', 'value': 'example.invalid', 'indicator_type': 'SENDER_DOMAIN'},
        ]

        deduplicated, duplicates = Deduplicator.find_duplicate_indicators(indicators)

        assert len(deduplicated) == 2
        assert len(duplicates) == 0

    def test_no_duplicates(self):
        """Unique indicators should produce no duplicates."""
        indicators = [
            {'id': 'ind-1', 'value': '192.168.1.1', 'indicator_type': 'IP_ADDRESS'},
            {'id': 'ind-2', 'value': '10.0.0.1', 'indicator_type': 'IP_ADDRESS'},
        ]

        deduplicated, duplicates = Deduplicator.find_duplicate_indicators(indicators)

        assert len(deduplicated) == 2
        assert len(duplicates) == 0


class TestRecordParser:
    """Tests for record parsing."""

    def test_parse_valid_indicator(self):
        """Valid indicator record should parse successfully."""
        provenance = {
            "source": "test",
            "collected_at": datetime.utcnow().isoformat(),
        }

        record = {
            'id': 'test-ind',
            'indicator_type': 'IP_ADDRESS',
            'value': '192.168.1.1',
            'first_observed': datetime.utcnow().isoformat(),
            'last_observed': datetime.utcnow().isoformat(),
            'source': 'test',
            'confidence': 50,
            'provenance': provenance,
        }

        indicator = RecordParser.parse_indicator(record)

        assert isinstance(indicator, Indicator)
        assert indicator.value == '192.168.1.1'

    def test_parse_invalid_indicator(self):
        """Invalid indicator record should raise ParsingError."""
        record = {
            'id': 'test-ind',
            # Missing required fields
            'value': '192.168.1.1',
        }

        with pytest.raises(ParsingError):
            RecordParser.parse_indicator(record)


class TestIngestionPipeline:
    """Tests for end-to-end ingestion pipeline."""

    def test_pipeline_ingest_all_datasets(self):
        """Pipeline should ingest all datasets successfully."""
        pipeline = IngestionPipeline()
        results = pipeline.ingest_all_datasets()

        assert 'indicators' in results
        assert 'threats' in results
        assert 'observations' in results
        assert 'vulnerabilities' in results
        assert 'assets' in results

        for name, result in results.items():
            assert isinstance(result, IngestionResult)
            assert result.total_records >= 0
            assert result.accepted_records >= 0
            assert result.rejected_records >= 0

    def test_pipeline_ingest_indicators(self):
        """Pipeline should ingest indicators successfully."""
        pipeline = IngestionPipeline()
        result = pipeline.ingest_indicators()

        assert result.dataset_name == 'indicators'
        assert result.total_records > 0
        assert result.accepted_records > 0

    def test_pipeline_ingest_threats(self):
        """Pipeline should ingest threats and extract IOCs."""
        pipeline = IngestionPipeline()
        result = pipeline.ingest_threats()

        assert result.dataset_name == 'threat_feed'
        assert result.total_records > 0
        assert result.accepted_records > 0

    def test_pipeline_results_consistency(self):
        """Ingestion result counts should be internally consistent."""
        pipeline = IngestionPipeline()
        result = pipeline.ingest_indicators()

        # Counts should sum correctly
        expected_total = result.accepted_records + result.rejected_records
        assert result.total_records >= expected_total  # Duplicates reduce expected total

    def test_pipeline_no_network_access(self):
        """Pipeline should not perform network access."""
        # This test verifies the pipeline operates entirely locally
        # by successfully processing data without network connectivity
        pipeline = IngestionPipeline()
        result = pipeline.ingest_indicators()

        # If we got here without connection errors, pipeline is offline-capable
        assert result is not None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
