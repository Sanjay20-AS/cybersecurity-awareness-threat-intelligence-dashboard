"""
Comprehensive tests for data models and validation.

Tests cover indicator validation, vulnerability records, enum validation,
timestamp handling, confidence ranges, and data model separation.
"""

import json
import pytest
from datetime import datetime
from pathlib import Path

from schemas import (
    Indicator,
    Vulnerability,
    Observation,
    Threat,
    Alert,
    Incident,
    Asset,
    AwarenessQuestion,
    IndicatorType,
    ThreatCategory,
    SeverityLevel,
    ConfidenceLevel,
    ObservationType,
    AssessmentStatus,
    AlertStatus,
    IncidentStatus,
    AwarenessCategory,
    AwarenessDifficulty,
)
from schemas.base import ProvenanceMetadata


class TestEnumValidation:
    """Test enumeration validation."""

    def test_indicator_types_exist(self):
        """Verify all required indicator types are defined."""
        assert IndicatorType.IP_ADDRESS
        assert IndicatorType.DOMAIN
        assert IndicatorType.URL
        assert IndicatorType.FILE_HASH
        assert IndicatorType.EMAIL
        assert IndicatorType.SENDER_DOMAIN

    def test_threat_categories_exist(self):
        """Verify all required threat categories are defined."""
        assert ThreatCategory.PHISHING
        assert ThreatCategory.MALWARE
        assert ThreatCategory.RANSOMWARE
        assert ThreatCategory.CREDENTIAL_THREATS
        assert ThreatCategory.WEB_THREATS
        assert ThreatCategory.NETWORK_THREATS
        assert ThreatCategory.VULNERABILITY_EXPOSURE
        assert ThreatCategory.SOCIAL_ENGINEERING
        assert ThreatCategory.DATA_EXPOSURE
        assert ThreatCategory.ACCOUNT_SECURITY

    def test_severity_levels_exist(self):
        """Verify all required severity levels are defined."""
        assert SeverityLevel.INFORMATIONAL
        assert SeverityLevel.LOW
        assert SeverityLevel.MEDIUM
        assert SeverityLevel.HIGH
        assert SeverityLevel.CRITICAL


class TestIPIndicator:
    """Test IP address indicator validation."""

    def test_valid_ip_indicator(self):
        """Valid IP address should be accepted."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        indicator = Indicator(
            id="test-ip-001",
            indicator_type=IndicatorType.IP_ADDRESS,
            value="192.168.1.1",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )
        assert indicator.value == "192.168.1.1"

    def test_valid_ip_documentation_range(self):
        """Test IP from documentation range."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        indicator = Indicator(
            id="test-ip-002",
            indicator_type=IndicatorType.IP_ADDRESS,
            value="198.51.100.25",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=75,
            provenance=provenance,
        )
        assert indicator.value == "198.51.100.25"

    def test_invalid_ip_too_many_octets(self):
        """Invalid IP with too many octets should be rejected."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        with pytest.raises(ValueError):
            Indicator(
                id="test-ip-invalid-1",
                indicator_type=IndicatorType.IP_ADDRESS,
                value="192.168.1.1.1",
                first_observed=datetime.utcnow(),
                last_observed=datetime.utcnow(),
                source="test",
                confidence=50,
                provenance=provenance,
            )

    def test_invalid_ip_octet_out_of_range(self):
        """Invalid IP with out-of-range octet should be rejected."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        with pytest.raises(ValueError):
            Indicator(
                id="test-ip-invalid-2",
                indicator_type=IndicatorType.IP_ADDRESS,
                value="192.168.1.256",
                first_observed=datetime.utcnow(),
                last_observed=datetime.utcnow(),
                source="test",
                confidence=50,
                provenance=provenance,
            )


class TestDomainIndicator:
    """Test domain indicator validation."""

    def test_valid_domain(self):
        """Valid domain should be accepted."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        indicator = Indicator(
            id="test-domain-001",
            indicator_type=IndicatorType.DOMAIN,
            value="example.invalid",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )
        assert indicator.value == "example.invalid"

    def test_invalid_domain_no_tld(self):
        """Domain without TLD should be rejected."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        with pytest.raises(ValueError):
            Indicator(
                id="test-domain-invalid-1",
                indicator_type=IndicatorType.DOMAIN,
                value="localhost",
                first_observed=datetime.utcnow(),
                last_observed=datetime.utcnow(),
                source="test",
                confidence=50,
                provenance=provenance,
            )


class TestURLIndicator:
    """Test URL indicator validation."""

    def test_valid_https_url(self):
        """Valid HTTPS URL should be accepted."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        indicator = Indicator(
            id="test-url-001",
            indicator_type=IndicatorType.URL,
            value="https://example.invalid/path/to/resource",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )
        assert indicator.value == "https://example.invalid/path/to/resource"

    def test_valid_http_url(self):
        """Valid HTTP URL should be accepted."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        indicator = Indicator(
            id="test-url-002",
            indicator_type=IndicatorType.URL,
            value="http://example.invalid/resource",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )
        assert indicator.value == "http://example.invalid/resource"

    def test_invalid_url_no_scheme(self):
        """URL without http/https scheme should be rejected."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        with pytest.raises(ValueError):
            Indicator(
                id="test-url-invalid-1",
                indicator_type=IndicatorType.URL,
                value="example.invalid/resource",
                first_observed=datetime.utcnow(),
                last_observed=datetime.utcnow(),
                source="test",
                confidence=50,
                provenance=provenance,
            )


class TestHashIndicator:
    """Test file hash indicator validation."""

    def test_valid_md5_hash(self):
        """Valid MD5 hash should be accepted."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        indicator = Indicator(
            id="test-hash-md5",
            indicator_type=IndicatorType.FILE_HASH,
            value="d41d8cd98f00b204e9800998ecf8427e",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )
        assert indicator.value == "d41d8cd98f00b204e9800998ecf8427e"

    def test_valid_sha1_hash(self):
        """Valid SHA1 hash should be accepted."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        indicator = Indicator(
            id="test-hash-sha1",
            indicator_type=IndicatorType.FILE_HASH,
            value="da39a3ee5e6b4b0d3255bfef95601890afd80709",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )
        assert indicator.value == "da39a3ee5e6b4b0d3255bfef95601890afd80709"

    def test_valid_sha256_hash(self):
        """Valid SHA256 hash should be accepted."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        indicator = Indicator(
            id="test-hash-sha256",
            indicator_type=IndicatorType.FILE_HASH,
            value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )
        assert indicator.value == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    def test_invalid_hash_format(self):
        """Invalid hash format should be rejected."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        with pytest.raises(ValueError):
            Indicator(
                id="test-hash-invalid",
                indicator_type=IndicatorType.FILE_HASH,
                value="invalid_hash_format",
                first_observed=datetime.utcnow(),
                last_observed=datetime.utcnow(),
                source="test",
                confidence=50,
                provenance=provenance,
            )


class TestEmailIndicator:
    """Test email indicator validation."""

    def test_valid_email(self):
        """Valid email should be accepted."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        indicator = Indicator(
            id="test-email-001",
            indicator_type=IndicatorType.EMAIL,
            value="user@example.invalid",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )
        assert indicator.value == "user@example.invalid"

    def test_email_normalized_to_lowercase(self):
        """Email should be normalized to lowercase."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        indicator = Indicator(
            id="test-email-002",
            indicator_type=IndicatorType.EMAIL,
            value="USER@EXAMPLE.INVALID",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )
        assert indicator.value == "user@example.invalid"

    def test_invalid_email_no_domain(self):
        """Email without domain should be rejected."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        with pytest.raises(ValueError):
            Indicator(
                id="test-email-invalid",
                indicator_type=IndicatorType.EMAIL,
                value="user@invalid",
                first_observed=datetime.utcnow(),
                last_observed=datetime.utcnow(),
                source="test",
                confidence=50,
                provenance=provenance,
            )


class TestConfidenceValidation:
    """Test confidence range validation."""

    def test_confidence_zero_accepted(self):
        """Confidence of 0 should be accepted."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        indicator = Indicator(
            id="test-conf-0",
            indicator_type=IndicatorType.IP_ADDRESS,
            value="192.168.1.1",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=0,
            provenance=provenance,
        )
        assert indicator.confidence == 0

    def test_confidence_hundred_accepted(self):
        """Confidence of 100 should be accepted."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        indicator = Indicator(
            id="test-conf-100",
            indicator_type=IndicatorType.IP_ADDRESS,
            value="192.168.1.1",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=100,
            provenance=provenance,
        )
        assert indicator.confidence == 100

    def test_confidence_negative_rejected(self):
        """Negative confidence should be rejected."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        with pytest.raises(ValueError):
            Indicator(
                id="test-conf-neg",
                indicator_type=IndicatorType.IP_ADDRESS,
                value="192.168.1.1",
                first_observed=datetime.utcnow(),
                last_observed=datetime.utcnow(),
                source="test",
                confidence=-1,
                provenance=provenance,
            )

    def test_confidence_over_hundred_rejected(self):
        """Confidence over 100 should be rejected."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        with pytest.raises(ValueError):
            Indicator(
                id="test-conf-over",
                indicator_type=IndicatorType.IP_ADDRESS,
                value="192.168.1.1",
                first_observed=datetime.utcnow(),
                last_observed=datetime.utcnow(),
                source="test",
                confidence=101,
                provenance=provenance,
            )


class TestVulnerabilityValidation:
    """Test vulnerability record validation."""

    def test_synthetic_cve_accepted(self):
        """Synthetic CVE with SYNTH- prefix should be accepted."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        vuln = Vulnerability(
            id="vuln-syn-001",
            cve_id="SYNTH-CVE-0001",
            title="Test Vulnerability",
            description="Test description",
            cvss_score=7.5,
            severity=SeverityLevel.HIGH,
            affected_product="TestProduct",
            reference_source="SYNTHETIC",
            is_synthetic=True,
            provenance=provenance,
        )
        assert vuln.cve_id == "SYNTH-CVE-0001"
        assert vuln.is_synthetic is True

    def test_cvss_score_validation(self):
        """CVSS score must be 0.0-10.0."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        with pytest.raises(ValueError):
            Vulnerability(
                id="vuln-cvss-invalid",
                cve_id="SYNTH-CVE-0002",
                title="Test",
                description="Test",
                cvss_score=11.0,
                severity=SeverityLevel.CRITICAL,
                affected_product="TestProduct",
                reference_source="SYNTHETIC",
                provenance=provenance,
            )


class TestObservationModel:
    """Test observation model validation."""

    def test_observation_not_a_threat(self):
        """Observation should be separate from threat assessment."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        obs = Observation(
            id="obs-001",
            timestamp=datetime.utcnow(),
            observation_type=ObservationType.NETWORK_TRAFFIC,
            source="test-source",
            description="Test observation",
            provenance=provenance,
        )
        # Observation does not have threat_category or severity
        assert not hasattr(obs, "threat_category")
        assert not hasattr(obs, "severity")


class TestThreatModel:
    """Test threat model validation."""

    def test_threat_includes_assessment_status(self):
        """Threat must include assessment status."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        threat = Threat(
            id="threat-001",
            threat_name="Test Threat",
            threat_category=ThreatCategory.MALWARE,
            description="Test description",
            severity=SeverityLevel.HIGH,
            confidence=75,
            assessment_status=AssessmentStatus.ANALYST_REVIEWED,
            provenance=provenance,
        )
        assert threat.assessment_status == AssessmentStatus.ANALYST_REVIEWED


class TestAlertModel:
    """Test alert model - alerts don't auto-become incidents."""

    def test_alert_has_status_not_severity_alone(self):
        """Alert should have alert status."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        alert = Alert(
            id="alert-001",
            alert_title="Test Alert",
            description="Test alert description",
            severity=SeverityLevel.HIGH,
            alert_status=AlertStatus.NEW,
            detection_time=datetime.utcnow(),
            source="test-source",
            provenance=provenance,
        )
        assert alert.alert_status == AlertStatus.NEW


class TestIncidentModel:
    """Test incident model - incidents require validation."""

    def test_incident_requires_start_time(self):
        """Incident should have start time."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        incident = Incident(
            id="inc-001",
            incident_title="Test Incident",
            description="Test incident",
            status=IncidentStatus.INVESTIGATING,
            severity=SeverityLevel.HIGH,
            start_time=datetime.utcnow(),
            provenance=provenance,
        )
        assert incident.start_time is not None


class TestAssetModel:
    """Test asset model - fictional assets only."""

    def test_fictional_asset_names(self):
        """Assets should use fictional names."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        asset = Asset(
            id="asset-001",
            asset_name="DEMO-WEB-01",
            asset_type="web-server",
            environment="production",
            criticality="critical",
            owner_team="Platform Engineering",
            provenance=provenance,
        )
        assert asset.asset_name == "DEMO-WEB-01"
        assert "DEMO" in asset.asset_name or "TEST" in asset.asset_name or "FICTIONAL" in asset.asset_name or asset.asset_name.startswith("DEMO")


class TestAwarenessQuestionModel:
    """Test awareness question validation."""

    def test_awareness_question_requires_multiple_choices(self):
        """Awareness questions need multiple answer choices."""
        from schemas.awareness import AnswerChoice

        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )

        choice1 = AnswerChoice(
            id="choice-1",
            text="Correct answer",
            is_correct=True,
            created_at=datetime.utcnow(),
            provenance=provenance,
        )
        choice2 = AnswerChoice(
            id="choice-2",
            text="Incorrect answer",
            is_correct=False,
            created_at=datetime.utcnow(),
            provenance=provenance,
        )

        question = AwarenessQuestion(
            id="q-001",
            question_text="What is a phishing email?",
            category=AwarenessCategory.PHISHING,
            difficulty=AwarenessDifficulty.BEGINNER,
            answer_choices=[choice1, choice2],
            explanation="Phishing is...",
            created_at=datetime.utcnow(),
            provenance=provenance,
        )

        assert len(question.answer_choices) >= 2


class TestSyntheticDatasetLoading:
    """Test loading of synthetic JSON datasets."""

    def test_indicators_dataset_loads(self):
        """Synthetic indicators dataset should load successfully."""
        dataset_path = Path("data/synthetic/indicators.json")
        assert dataset_path.exists(), "indicators.json not found"

        with open(dataset_path, "r") as f:
            data = json.load(f)

        assert len(data) > 0, "indicators.json is empty"
        assert isinstance(data, list), "indicators.json should be a list"

    def test_vulnerabilities_dataset_loads(self):
        """Synthetic vulnerabilities dataset should load successfully."""
        dataset_path = Path("data/synthetic/vulnerabilities.json")
        assert dataset_path.exists(), "vulnerabilities.json not found"

        with open(dataset_path, "r") as f:
            data = json.load(f)

        assert len(data) > 0, "vulnerabilities.json is empty"
        assert isinstance(data, list), "vulnerabilities.json should be a list"

    def test_observations_dataset_loads(self):
        """Synthetic observations dataset should load successfully."""
        dataset_path = Path("data/synthetic/observations.json")
        assert dataset_path.exists(), "observations.json not found"

        with open(dataset_path, "r") as f:
            data = json.load(f)

        assert len(data) > 0, "observations.json is empty"
        assert isinstance(data, list), "observations.json should be a list"

    def test_assets_dataset_loads(self):
        """Synthetic assets dataset should load successfully."""
        dataset_path = Path("data/synthetic/assets.json")
        assert dataset_path.exists(), "assets.json not found"

        with open(dataset_path, "r") as f:
            data = json.load(f)

        assert len(data) > 0, "assets.json is empty"
        assert isinstance(data, list), "assets.json should be a list"

    def test_awareness_questions_dataset_loads(self):
        """Synthetic awareness questions dataset should load successfully."""
        dataset_path = Path("data/synthetic/awareness_questions.json")
        assert dataset_path.exists(), "awareness_questions.json not found"

        with open(dataset_path, "r") as f:
            data = json.load(f)

        assert len(data) > 0, "awareness_questions.json is empty"
        assert isinstance(data, list), "awareness_questions.json should be a list"


class TestInvalidFixtures:
    """Test that invalid fixture records are properly rejected."""

    def test_invalid_indicators_fixture_loads(self):
        """Invalid indicators fixture file should be loadable."""
        fixture_path = Path("tests/fixtures/invalid_indicators.json")
        assert fixture_path.exists(), "invalid_indicators.json not found"

        with open(fixture_path, "r") as f:
            data = json.load(f)

        assert len(data) > 0, "invalid_indicators.json is empty"
        assert isinstance(data, list), "Should be a list"

    def test_invalid_ip_rejected(self):
        """Invalid IP (octet > 255) should be rejected."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        with pytest.raises(ValueError):
            Indicator(
                id="test-invalid-ip",
                indicator_type=IndicatorType.IP_ADDRESS,
                value="192.168.1.256",
                first_observed=datetime.utcnow(),
                last_observed=datetime.utcnow(),
                source="test",
                confidence=50,
                provenance=provenance,
            )

    def test_invalid_domain_rejected(self):
        """Invalid domain (no TLD) should be rejected."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        with pytest.raises(ValueError):
            Indicator(
                id="test-invalid-domain",
                indicator_type=IndicatorType.DOMAIN,
                value="localhost",
                first_observed=datetime.utcnow(),
                last_observed=datetime.utcnow(),
                source="test",
                confidence=50,
                provenance=provenance,
            )

    def test_invalid_url_rejected(self):
        """Invalid URL (no scheme) should be rejected."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        with pytest.raises(ValueError):
            Indicator(
                id="test-invalid-url",
                indicator_type=IndicatorType.URL,
                value="example.invalid/path",
                first_observed=datetime.utcnow(),
                last_observed=datetime.utcnow(),
                source="test",
                confidence=50,
                provenance=provenance,
            )

    def test_invalid_hash_rejected(self):
        """Invalid hash format should be rejected."""
        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )
        with pytest.raises(ValueError):
            Indicator(
                id="test-invalid-hash",
                indicator_type=IndicatorType.FILE_HASH,
                value="not_a_valid_hash",
                first_observed=datetime.utcnow(),
                last_observed=datetime.utcnow(),
                source="test",
                confidence=50,
                provenance=provenance,
            )


class TestDuplicateFixtures:
    """Test duplicate fixture records for future deduplication."""

    def test_duplicate_indicators_fixture_loads(self):
        """Duplicate indicators fixture should be loadable."""
        fixture_path = Path("tests/fixtures/duplicate_indicators.json")
        assert fixture_path.exists(), "duplicate_indicators.json not found"

        with open(fixture_path, "r") as f:
            data = json.load(f)

        assert len(data) > 0, "duplicate_indicators.json is empty"
        assert isinstance(data, list), "Should be a list"

    def test_duplicate_values_identifiable(self):
        """Duplicate fixture should have identifiable duplicate values."""
        with open(Path("tests/fixtures/duplicate_indicators.json"), "r") as f:
            data = json.load(f)

        # Extract indicator values
        values = [item["value"] for item in data]

        # Check for duplicates
        value_counts = {}
        for value in values:
            value_counts[value] = value_counts.get(value, 0) + 1

        # Should have at least some duplicates for testing
        duplicates = [v for v, count in value_counts.items() if count > 1]
        assert len(duplicates) > 0, "Fixture should contain duplicate values"


class TestThreatDataset:
    """Test threat dataset loading and validation."""

    def test_threat_feed_dataset_loads(self):
        """Threat feed dataset should load successfully."""
        dataset_path = Path("data/synthetic/threat_feed.json")
        assert dataset_path.exists(), "threat_feed.json not found"

        with open(dataset_path, "r") as f:
            data = json.load(f)

        assert len(data) > 0, "threat_feed.json is empty"
        assert isinstance(data, list), "threat_feed.json should be a list"

    def test_threat_records_have_required_fields(self):
        """Threat records should have all required fields."""
        with open(Path("data/synthetic/threat_feed.json"), "r") as f:
            data = json.load(f)

        required_fields = [
            "id", "threat_name", "threat_category", "description",
            "severity", "confidence", "assessment_status", "provenance"
        ]

        for record in data:
            for field in required_fields:
                assert field in record, f"Record {record.get('id')} missing field: {field}"

    def test_threat_categories_are_valid(self):
        """All threat categories in dataset should be valid."""
        with open(Path("data/synthetic/threat_feed.json"), "r") as f:
            data = json.load(f)

        valid_categories = [cat.value for cat in ThreatCategory]

        for record in data:
            assert record["threat_category"] in valid_categories, \
                f"Invalid threat category: {record['threat_category']}"

    def test_severity_levels_are_valid(self):
        """All severity levels in dataset should be valid."""
        with open(Path("data/synthetic/threat_feed.json"), "r") as f:
            data = json.load(f)

        valid_severities = [sev.value for sev in SeverityLevel]

        for record in data:
            assert record["severity"] in valid_severities, \
                f"Invalid severity level: {record['severity']}"

    def test_assessment_status_values_valid(self):
        """All assessment status values should be valid."""
        with open(Path("data/synthetic/threat_feed.json"), "r") as f:
            data = json.load(f)

        valid_statuses = [status.value for status in AssessmentStatus]

        for record in data:
            assert record["assessment_status"] in valid_statuses, \
                f"Invalid assessment status: {record['assessment_status']}"


class TestAwarenessQuestionsExpanded:
    """Test expanded awareness questions dataset."""

    def test_awareness_questions_minimum_count(self):
        """Should have at least 10 awareness questions."""
        dataset_path = Path("data/synthetic/awareness_questions.json")
        with open(dataset_path, "r") as f:
            data = json.load(f)

        assert len(data) >= 10, f"Need at least 10 questions, found {len(data)}"

    def test_awareness_questions_cover_multiple_categories(self):
        """Questions should cover multiple awareness categories."""
        dataset_path = Path("data/synthetic/awareness_questions.json")
        with open(dataset_path, "r") as f:
            data = json.load(f)

        categories = set(q["category"] for q in data)
        assert len(categories) >= 5, \
            f"Should have multiple categories, found {len(categories)}: {categories}"

    def test_awareness_questions_have_all_difficulty_levels(self):
        """Questions should include multiple difficulty levels."""
        dataset_path = Path("data/synthetic/awareness_questions.json")
        with open(dataset_path, "r") as f:
            data = json.load(f)

        difficulties = set(q["difficulty"] for q in data)
        assert len(difficulties) >= 2, \
            f"Should have multiple difficulty levels, found {len(difficulties)}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
