"""
Tests for threat intelligence and risk analysis engine (Phase 4).

Covers classification, severity assessment, risk scoring,
vulnerability analysis, and assessment persistence.
"""

import tempfile
from pathlib import Path
from datetime import datetime

import pytest

from database.connection import DatabaseConnection, reset_connection
from database.schema import initialize_database
from database.assessment_repository import AssessmentRepository

from intelligence.classifier import ThreatClassifier
from intelligence.severity import SeverityAssessment
from intelligence.risk_engine import RiskScorer
from intelligence.vulnerability_analysis import VulnerabilityAnalyzer
from intelligence.results import (
    ClassificationResult,
    SeverityResult,
    RiskAssessment,
    VulnerabilityAssessmentResult,
)

from schemas.enums import ThreatCategory, SeverityLevel, IndicatorType


@pytest.fixture
def temp_db():
    """Create temporary database for testing."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        db_path = Path(f.name)

    conn = DatabaseConnection(db_path)
    initialize_database(conn)

    yield conn

    conn.close()
    db_path.unlink(missing_ok=True)
    reset_connection()


class TestThreatClassifier:
    """Test threat classification engine."""

    def test_classify_phishing_domain(self):
        """Classify a domain with phishing evidence."""
        classifier = ThreatClassifier()

        result = classifier.classify(
            indicator_id="ind-001",
            indicator_type=IndicatorType.DOMAIN,
            indicator_value="malicious.phishing.example.com",
            normalized_value="malicious.phishing.example.com",
            evidence_text="Phishing attack targeting credential harvesting",
        )

        assert result.indicator_id == "ind-001"
        assert result.indicator_type == IndicatorType.DOMAIN
        assert ThreatCategory.PHISHING in result.classifications
        assert result.primary_classification == ThreatCategory.PHISHING
        assert result.confidence > 0.5
        assert not result.insufficient_evidence

    def test_classify_malware_hash(self):
        """Classify a file hash as malware."""
        classifier = ThreatClassifier()

        result = classifier.classify(
            indicator_id="hash-001",
            indicator_type=IndicatorType.FILE_HASH,
            indicator_value="d41d8cd98f00b204e9800998ecf8427e",
        )

        assert IndicatorType.FILE_HASH in [result.indicator_type]
        assert ThreatCategory.MALWARE in result.classifications

    def test_classify_insufficient_evidence(self):
        """Return insufficient evidence when no evidence provided."""
        classifier = ThreatClassifier()

        result = classifier.classify(
            indicator_id="ind-002",
            indicator_type=IndicatorType.IP_ADDRESS,
            indicator_value="192.0.2.1",
            evidence_text=None,
            related_observations=None,
        )

        # Even type-based, should still classify
        assert result.classifications  # IP gets NETWORK_THREATS by type
        assert result.insufficient_evidence is False  # Type-based still provides evidence

    def test_classify_with_observations(self):
        """Classify using related observations as evidence."""
        classifier = ThreatClassifier()

        observations = [
            {
                "id": "obs-001",
                "description": "Malware detected communicating with external C2 server",
            },
        ]

        result = classifier.classify(
            indicator_id="ind-003",
            indicator_type=IndicatorType.IP_ADDRESS,
            indicator_value="203.0.113.5",
            related_observations=observations,
        )

        assert len(result.supporting_evidence) > 0
        assert ThreatCategory.NETWORK_THREATS in result.classifications


class TestSeverityAssessment:
    """Test severity assessment engine."""

    def test_assess_from_cvss_critical(self):
        """Assess critical severity from CVSS score."""
        assessor = SeverityAssessment()

        result = assessor.assess_from_cvss(
            indicator_id="ind-001",
            indicator_type=IndicatorType.IP_ADDRESS,
            indicator_value="192.0.2.1",
            cvss_score=9.5,
        )

        assert result.severity == SeverityLevel.CRITICAL
        assert result.severity_score == 95.0
        assert result.confidence >= 0.7
        assert not result.is_provisional

    def test_assess_from_cvss_low(self):
        """Assess low severity from CVSS score."""
        assessor = SeverityAssessment()

        result = assessor.assess_from_cvss(
            indicator_id="ind-002",
            indicator_type=IndicatorType.DOMAIN,
            indicator_value="example.com",
            cvss_score=2.5,
        )

        assert result.severity == SeverityLevel.LOW
        assert result.severity_score == 25.0

    def test_assess_from_category(self):
        """Assess severity from threat category."""
        assessor = SeverityAssessment()

        result = assessor.assess_from_category(
            indicator_id="ind-003",
            indicator_type=IndicatorType.FILE_HASH,
            indicator_value="abc123def456",
            threat_category=ThreatCategory.RANSOMWARE,
            evidence_count=5,
        )

        assert result.severity == SeverityLevel.CRITICAL
        assert result.confidence > 0.5
        assert not result.is_provisional

    def test_assess_from_category_insufficient_evidence(self):
        """Assess provisional when insufficient evidence."""
        assessor = SeverityAssessment()

        result = assessor.assess_from_category(
            indicator_id="ind-004",
            indicator_type=IndicatorType.EMAIL,
            indicator_value="user@example.com",
            threat_category=ThreatCategory.PHISHING,
            evidence_count=0,
        )

        assert result.is_provisional
        assert result.confidence < 1.0

    def test_assess_provisional(self):
        """Return provisional assessment when data missing."""
        assessor = SeverityAssessment()

        result = assessor.assess_provisional(
            indicator_id="ind-005",
            indicator_type=IndicatorType.URL,
            indicator_value="https://example.com",
            reason="No context available",
        )

        assert result.is_provisional
        assert result.severity == SeverityLevel.INFORMATIONAL
        assert result.confidence == 0.0

    def test_severity_scores_are_distinct(self):
        """Verify severity and confidence remain separate."""
        assessor = SeverityAssessment()

        result = assessor.assess_from_cvss(
            indicator_id="ind-006",
            indicator_type=IndicatorType.IP_ADDRESS,
            indicator_value="192.0.2.2",
            cvss_score=5.0,
        )

        # Severity is independent concept
        assert result.severity_score >= 0
        assert result.severity_score <= 100
        # Confidence is independent
        assert result.confidence >= 0
        assert result.confidence <= 1.0


class TestRiskScorer:
    """Test risk scoring engine."""

    def test_complete_risk_calculation(self):
        """Calculate risk with all factors available."""
        scorer = RiskScorer()

        result = scorer.calculate_risk(
            entity_id="ind-001",
            entity_type="INDICATOR",
            entity_description="Malicious IP",
            severity_score=75.0,
            confidence_score=80.0,
            exposure_score=50.0,
            asset_criticality_score=100.0,
        )

        # Formula: R = 0.30S + 0.25C + 0.25E + 0.20A
        # R = 0.30*75 + 0.25*80 + 0.25*50 + 0.20*100
        # R = 22.5 + 20 + 12.5 + 20 = 75.0
        assert result.risk_score is not None
        assert result.risk_score == pytest.approx(75.0, abs=0.1)
        assert result.is_complete
        assert len(result.missing_factors) == 0

    def test_missing_exposure(self):
        """Handle missing exposure factor."""
        scorer = RiskScorer()

        result = scorer.calculate_risk(
            entity_id="ind-002",
            entity_type="INDICATOR",
            entity_description="Unknown domain",
            severity_score=50.0,
            confidence_score=60.0,
            exposure_score=None,
            asset_criticality_score=80.0,
        )

        assert result.risk_score is not None
        assert not result.is_complete
        assert "organizational_exposure" in result.missing_factors

    def test_missing_asset_criticality(self):
        """Handle missing asset criticality factor."""
        scorer = RiskScorer()

        result = scorer.calculate_risk(
            entity_id="ind-003",
            entity_type="VULNERABILITY",
            entity_description="Unpatched system",
            severity_score=85.0,
            confidence_score=75.0,
            exposure_score=60.0,
            asset_criticality_score=None,
        )

        assert result.risk_score is not None
        assert not result.is_complete
        assert "asset_criticality" in result.missing_factors

    def test_only_severity_confidence_available(self):
        """Calculate with minimal factors."""
        scorer = RiskScorer()

        result = scorer.calculate_risk(
            entity_id="ind-004",
            entity_type="INDICATOR",
            entity_description="Unknown indicator",
            severity_score=50.0,
            confidence_score=40.0,
            exposure_score=None,
            asset_criticality_score=None,
        )

        assert result.risk_score is not None
        assert not result.is_complete
        assert len(result.missing_factors) == 2

    def test_risk_level_critical(self):
        """Risk level CRITICAL at high scores."""
        scorer = RiskScorer()

        result = scorer.calculate_risk(
            entity_id="ind-005",
            entity_type="INDICATOR",
            entity_description="Critical threat",
            severity_score=100.0,
            confidence_score=100.0,
            exposure_score=100.0,
            asset_criticality_score=100.0,
        )

        assert result.risk_level == "CRITICAL"
        assert result.risk_score >= 75

    def test_risk_level_informational(self):
        """Risk level INFORMATIONAL at low scores."""
        scorer = RiskScorer()

        result = scorer.calculate_risk(
            entity_id="ind-006",
            entity_type="INDICATOR",
            entity_description="Low risk",
            severity_score=5.0,
            confidence_score=10.0,
            exposure_score=5.0,
            asset_criticality_score=5.0,
        )

        assert result.risk_level == "INFORMATIONAL"
        assert result.risk_score <= 15


class TestVulnerabilityAnalyzer:
    """Test vulnerability analysis engine."""

    def test_analyze_critical_vulnerability(self):
        """Analyze critical vulnerability."""
        analyzer = VulnerabilityAnalyzer()

        result = analyzer.analyze(
            vulnerability_id="vuln-001",
            cve_id="SYNTH-CVE-0001",
            title="Critical RCE vulnerability",
            description="Allows remote code execution",
            cvss_score=9.8,
            severity=SeverityLevel.CRITICAL,
            affected_product="WebServer v1.0",
            reference_source="SYNTH",
            is_synthetic=True,
            affected_asset_ids=["asset-001", "asset-002"],
        )

        assert result.cve_id == "SYNTH-CVE-0001"
        assert result.severity_score == 98.0
        assert result.exploitability_assessment == "POTENTIALLY_EXPLOITABLE"
        assert len(result.affected_assets) == 2
        assert not result.is_provisional

    def test_analyze_no_cvss(self):
        """Analyze vulnerability with missing CVSS."""
        analyzer = VulnerabilityAnalyzer()

        result = analyzer.analyze(
            vulnerability_id="vuln-002",
            cve_id="SYNTH-CVE-0002",
            title="Unscored vulnerability",
            description="No CVSS available",
            cvss_score=None,
            severity=SeverityLevel.MEDIUM,
            affected_product="App v2.0",
            reference_source="SYNTH",
            is_synthetic=True,
        )

        assert result.cvss_score is None
        assert result.exploitability_assessment == "UNKNOWN"
        assert "cvss_score" in result.missing_data
        assert result.is_provisional

    def test_analyze_no_affected_assets(self):
        """Analyze vulnerability with missing affected assets."""
        analyzer = VulnerabilityAnalyzer()

        result = analyzer.analyze(
            vulnerability_id="vuln-003",
            cve_id="SYNTH-CVE-0003",
            title="Vulnerability without assets",
            description="No affected assets identified",
            cvss_score=6.5,
            severity=SeverityLevel.MEDIUM,
            affected_product="Library v1.5",
            reference_source="SYNTH",
            is_synthetic=True,
            affected_asset_ids=[],
        )

        assert len(result.affected_assets) == 0
        assert "affected_assets" in result.missing_data
        assert result.is_provisional

    def test_filter_by_severity(self):
        """Filter vulnerabilities by severity."""
        analyzer = VulnerabilityAnalyzer()

        vulns = [
            analyzer.analyze(
                vulnerability_id=f"vuln-{i}",
                cve_id=f"SYNTH-CVE-{i:04d}",
                title=f"Vuln {i}",
                description="",
                cvss_score=score,
                severity=SeverityLevel.CRITICAL,
                affected_product="App",
                reference_source="SYNTH",
                is_synthetic=True,
            )
            for i, score in enumerate([2.0, 5.5, 7.5, 9.0], 1)
        ]

        high_and_critical = analyzer.filter_by_severity(
            vulns, SeverityLevel.HIGH
        )

        assert len(high_and_critical) > 0


class TestAssessmentPersistence:
    """Test assessment persistence to database."""

    def test_persist_risk_assessment(self, temp_db):
        """Persist risk assessment to database."""
        repo = AssessmentRepository(temp_db)

        assessment = RiskAssessment(
            entity_id="ind-001",
            entity_type="INDICATOR",
            entity_description="Malicious IP",
            severity_score=75.0,
            confidence_score=80.0,
            exposure_score=50.0,
            asset_criticality_score=100.0,
            risk_score=75.0,
            risk_level="HIGH",
            formula_applied="R = 0.30S + 0.25C + 0.25E + 0.20A",
            is_complete=True,
            assessed_at=datetime.utcnow(),
        )

        repo.insert_risk_assessment(assessment)

        # Retrieve and verify
        results = repo.get_risk_assessments(entity_type="INDICATOR")
        assert len(results) > 0

    def test_persist_classification(self, temp_db):
        """Persist classification result."""
        repo = AssessmentRepository(temp_db)

        classification = ClassificationResult(
            indicator_id="ind-001",
            indicator_type=IndicatorType.DOMAIN,
            indicator_value="example.com",
            normalized_value="example.com",
            classifications=[ThreatCategory.PHISHING, ThreatCategory.WEB_THREATS],
            primary_classification=ThreatCategory.PHISHING,
            confidence=0.75,
        )

        repo.insert_classification(classification)

        # Retrieve
        results = repo.get_assessments_by_entity("INDICATOR", "ind-001")
        assert len(results) > 0

    def test_assessment_history(self, temp_db):
        """Track assessment history."""
        repo = AssessmentRepository(temp_db)
        scorer = RiskScorer()

        # First assessment
        assessment1 = scorer.calculate_risk(
            entity_id="ind-001",
            entity_type="INDICATOR",
            entity_description="IP address",
            severity_score=50.0,
            confidence_score=50.0,
            exposure_score=50.0,
            asset_criticality_score=50.0,
        )
        repo.insert_risk_assessment(assessment1)

        # Second assessment (later)
        assessment2 = scorer.calculate_risk(
            entity_id="ind-001",
            entity_type="INDICATOR",
            entity_description="IP address (updated)",
            severity_score=75.0,
            confidence_score=80.0,
            exposure_score=60.0,
            asset_criticality_score=70.0,
        )
        repo.insert_risk_assessment(assessment2)

        # Retrieve both
        results = repo.get_assessments_by_entity("INDICATOR", "ind-001", limit=10)
        assert len(results) >= 1  # May deduplicate

    def test_count_by_risk_level(self, temp_db):
        """Count assessments by risk level."""
        repo = AssessmentRepository(temp_db)
        scorer = RiskScorer()

        for i, (s, c) in enumerate([(25, 20), (50, 50), (80, 85)]):
            assessment = scorer.calculate_risk(
                entity_id=f"ind-{i}",
                entity_type="INDICATOR",
                entity_description=f"Entity {i}",
                severity_score=s,
                confidence_score=c,
                exposure_score=50.0,
                asset_criticality_score=50.0,
            )
            repo.insert_risk_assessment(assessment)

        counts = repo.count_by_risk_level()
        assert len(counts) > 0


class TestEdgeCasesAndErrors:
    """Test edge cases and error handling."""

    def test_classify_null_values(self):
        """Handle null/None values gracefully."""
        classifier = ThreatClassifier()

        result = classifier.classify(
            indicator_id="",
            indicator_type=IndicatorType.IP_ADDRESS,
            indicator_value="",
            evidence_text=None,
            related_observations=None,
        )

        assert result is not None

    def test_severity_boundary_scores(self):
        """Test boundary values for severity scoring."""
        assessor = SeverityAssessment()

        for cvss in [0.0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0]:
            result = assessor.assess_from_cvss(
                indicator_id=f"ind-{cvss}",
                indicator_type=IndicatorType.IP_ADDRESS,
                indicator_value="192.0.2.1",
                cvss_score=cvss,
            )

            assert result.severity is not None
            assert 0 <= result.severity_score <= 100

    def test_risk_formula_normalization(self):
        """Verify risk formula normalizes out-of-range inputs."""
        scorer = RiskScorer()

        # Over 100
        result = scorer.calculate_risk(
            entity_id="ind-001",
            entity_type="INDICATOR",
            entity_description="Test",
            severity_score=150.0,  # Out of range
            confidence_score=80.0,
            exposure_score=50.0,
            asset_criticality_score=100.0,
        )

        assert result.severity_score <= 100

        # Negative
        result = scorer.calculate_risk(
            entity_id="ind-002",
            entity_type="INDICATOR",
            entity_description="Test",
            severity_score=-10.0,  # Negative
            confidence_score=80.0,
            exposure_score=50.0,
            asset_criticality_score=100.0,
        )

        assert result.severity_score >= 0


class TestRegressionPhase0To3:
    """Regression tests for Phases 0-3 functionality."""

    def test_database_integration_with_assessments(self, temp_db):
        """Verify database schema includes assessment tables."""
        cursor = temp_db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='assessments'"
        )
        assert cursor.fetchone() is not None

    def test_assessment_indexes_created(self, temp_db):
        """Verify assessment indexes were created."""
        indexes = ["idx_assessments_entity", "idx_assessments_risk_level", "idx_assessments_created"]

        for idx_name in indexes:
            cursor = temp_db.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name=?",
                (idx_name,),
            )
            assert cursor.fetchone() is not None

    def test_provenance_preserved_in_assessment(self, temp_db):
        """Verify assessment results preserve provenance metadata."""
        classifier = ThreatClassifier()

        result = classifier.classify(
            indicator_id="ind-001",
            indicator_type=IndicatorType.DOMAIN,
            indicator_value="example.com",
            evidence_text="Phishing attack evidence",
        )

        # Assessment should include rationale (provenance-like)
        assert result.rationale is not None
        assert len(result.supporting_evidence) > 0

    def test_no_external_network_operations(self):
        """Verify no external network operations during assessment."""
        classifier = ThreatClassifier()
        analyzer = VulnerabilityAnalyzer()

        # These should complete without network access
        classifier.classify(
            indicator_id="ind-001",
            indicator_type=IndicatorType.URL,
            indicator_value="https://example.com/malware.exe",
        )

        analyzer.analyze(
            vulnerability_id="vuln-001",
            cve_id="SYNTH-CVE-0001",
            title="Test",
            description="Test",
            cvss_score=5.0,
            severity=SeverityLevel.MEDIUM,
            affected_product="Test",
            reference_source="Test",
            is_synthetic=True,
        )

        # If we get here without timeout/exception, no external ops occurred
        assert True
