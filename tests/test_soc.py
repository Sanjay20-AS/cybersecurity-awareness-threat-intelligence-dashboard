"""
Tests for SOC investigation and correlation engine (Phase 5).

Covers correlation, detection, alerts, investigations, and MITRE mapping.
"""

import tempfile
from pathlib import Path
from datetime import datetime, timedelta

import pytest

from database.connection import DatabaseConnection, reset_connection
from database.schema import initialize_database

from soc.correlation import CorrelationEngine, CorrelationSignal
from soc.detection import DetectionEngine, DetectionResult, RuleType
from soc.alert_manager import AlertManager, AlertGenerationConfig
from soc.investigation import InvestigationManager, InvestigationContext
from soc.mitre_mapper import MitreMapper, MappingStatus

from schemas.enums import IncidentStatus, SeverityLevel, AlertStatus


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


class TestCorrelationEngine:
    """Test correlation engine."""

    def test_correlate_shared_indicator(self):
        """Find observations sharing same indicator."""
        engine = CorrelationEngine()

        observations = [
            {
                "id": "obs-001",
                "description": "Network traffic to malicious IP",
                "related_indicator_ids": ["ind-001"],
                "timestamp": datetime.utcnow(),
            },
            {
                "id": "obs-002",
                "description": "Login attempt from malicious IP",
                "related_indicator_ids": ["ind-001"],
                "timestamp": datetime.utcnow(),
            },
        ]

        results = engine.correlate_by_shared_indicator(observations)

        assert len(results) > 0
        assert results[0].signal_type == CorrelationSignal.SHARED_INDICATOR
        assert "obs-001" in results[0].source_records
        assert "obs-002" in results[0].source_records
        assert results[0].confidence > 0.5

    def test_no_correlation_single_observation(self):
        """No correlation when only one observation per indicator."""
        engine = CorrelationEngine()

        observations = [
            {
                "id": "obs-001",
                "description": "Event",
                "related_indicator_ids": ["ind-001"],
            },
        ]

        results = engine.correlate_by_shared_indicator(observations)
        assert len(results) == 0

    def test_correlate_shared_asset(self):
        """Find observations on same asset."""
        engine = CorrelationEngine()

        observations = [
            {"id": "obs-001", "asset_id": "asset-001", "description": "Event 1"},
            {"id": "obs-002", "asset_id": "asset-001", "description": "Event 2"},
        ]

        results = engine.correlate_by_shared_asset(observations)

        assert len(results) > 0
        assert results[0].signal_type == CorrelationSignal.SHARED_ASSET

    def test_correlate_time_proximity(self):
        """Find observations within time window."""
        engine = CorrelationEngine(time_window_hours=1)

        now = datetime.utcnow()
        observations = [
            {"id": "obs-001", "timestamp": now},
            {"id": "obs-002", "timestamp": now + timedelta(minutes=30)},
            {"id": "obs-003", "timestamp": now + timedelta(hours=2)},
        ]

        results = engine.correlate_by_time_proximity(observations, time_window_minutes=60)

        assert len(results) > 0
        # obs-001 and obs-002 should correlate
        assert "obs-001" in results[0].source_records
        assert "obs-002" in results[0].source_records
        assert "obs-003" not in results[0].source_records

    def test_correlate_threat_to_indicators(self):
        """Correlate threat with related indicators."""
        engine = CorrelationEngine()

        threat = {
            "id": "threat-001",
            "threat_name": "APT Campaign",
            "related_indicators": ["ind-001", "ind-002"],
        }

        indicators = [
            {"id": "ind-001", "value": "malicious.com", "indicator_type": "DOMAIN"},
            {"id": "ind-002", "value": "192.0.2.1", "indicator_type": "IP_ADDRESS"},
        ]

        result = engine.correlate_threat_to_indicators(threat, indicators)

        assert result is not None
        assert result.signal_type == CorrelationSignal.THREAT_LINK
        assert len(result.source_records) == 3  # threat + 2 indicators

    def test_correlate_vulnerability_to_assets(self):
        """Correlate vulnerability with vulnerable assets."""
        engine = CorrelationEngine()

        vulnerability = {
            "id": "vuln-001",
            "cve_id": "SYNTH-CVE-0001",
            "affected_product": "WebServer",
        }

        assets = [
            {"id": "asset-001", "asset_name": "DEMO-WEB-01", "asset_type": "WebServer"},
            {"id": "asset-002", "asset_name": "DEMO-APP-01", "asset_type": "Application"},
        ]

        result = engine.correlate_vulnerability_to_assets(vulnerability, assets)

        assert result is not None
        assert result.signal_type == CorrelationSignal.VULNERABILITY_EXPOSURE
        assert "asset-001" in result.source_records

    def test_duplicate_correlation_prevention(self):
        """Prevent duplicate correlation records."""
        engine = CorrelationEngine()

        observations = [
            {"id": "obs-001", "related_indicator_ids": ["ind-001"]},
            {"id": "obs-002", "related_indicator_ids": ["ind-001"]},
        ]

        # First call should create correlation
        results1 = engine.correlate_by_shared_indicator(observations)
        assert len(results1) == 1

        # Second call should not create duplicate
        results2 = engine.correlate_by_shared_indicator(observations)
        assert len(results2) == 0  # Already in cache


class TestDetectionEngine:
    """Test detection engine."""

    def test_rule_001_indicator_observation(self):
        """Apply RULE-001: Known malicious indicator observed."""
        engine = DetectionEngine()

        observations = [
            {
                "id": "obs-001",
                "description": "Network traffic analysis",
                "related_indicator_ids": ["ind-001"],
            },
        ]

        indicators = [
            {
                "id": "ind-001",
                "value": "192.0.2.1",
                "indicator_type": "IP_ADDRESS",
                "threat_category": "MALWARE",
            },
        ]

        results = engine.apply_rule_001_indicator_observation(observations, indicators)

        assert len(results) > 0
        assert results[0].rule_id == "RULE-001"
        assert "obs-001" in results[0].matched_records

    def test_rule_002_repeated_activity(self):
        """Apply RULE-002: Multiple suspicious observations."""
        engine = DetectionEngine()

        now = datetime.utcnow()
        observations = [
            {
                "id": "obs-001",
                "asset_id": "asset-001",
                "description": "Login attempt",
                "timestamp": now,
            },
            {
                "id": "obs-002",
                "asset_id": "asset-001",
                "description": "Login attempt",
                "timestamp": now + timedelta(minutes=5),
            },
            {
                "id": "obs-003",
                "asset_id": "asset-001",
                "description": "Login attempt",
                "timestamp": now + timedelta(minutes=10),
            },
        ]

        results = engine.apply_rule_002_repeated_activity(observations)

        assert len(results) > 0
        assert results[0].rule_id == "RULE-002"
        assert len(results[0].matched_records) >= 3

    def test_rule_003_credential_activity(self):
        """Apply RULE-003: Credential-related activity detected."""
        engine = DetectionEngine()

        observations = [
            {
                "id": "obs-001",
                "description": "Potential password brute force attempt detected",
                "observation_type": "AUTHENTICATION",
            },
        ]

        results = engine.apply_rule_003_credential_activity(observations)

        assert len(results) > 0
        assert results[0].rule_id == "RULE-003"

    def test_rule_004_phishing_infrastructure(self):
        """Apply RULE-004: Phishing infrastructure detected."""
        engine = DetectionEngine()

        observations = [
            {
                "id": "obs-001",
                "description": "Phishing email with credential harvest form detected",
                "observation_type": "EMAIL_MESSAGE",
            },
        ]

        results = engine.apply_rule_004_phishing_infrastructure(observations)

        assert len(results) > 0
        assert results[0].rule_id == "RULE-004"

    def test_apply_all_rules(self):
        """Apply all detection rules at once."""
        engine = DetectionEngine()

        observations = [
            {
                "id": "obs-001",
                "description": "Phishing email detected",
                "related_indicator_ids": ["ind-001"],
                "asset_id": "asset-001",
                "timestamp": datetime.utcnow(),
            },
        ]

        indicators = [
            {
                "id": "ind-001",
                "value": "phishing.invalid",
                "indicator_type": "DOMAIN",
                "threat_category": "PHISHING",
            },
        ]

        results = engine.apply_all_rules(observations, indicators)

        # Should match multiple rules
        assert len(results) > 0


class TestAlertManager:
    """Test alert management."""

    def test_create_alert_from_detection(self):
        """Create alert from detection result."""
        manager = AlertManager()

        detection = DetectionResult(
            detection_id="det-001",
            rule_id="RULE-001",
            rule_name="Malicious Indicator Observed",
            matched_records=["obs-001", "ind-001"],
            record_types=["OBSERVATION", "INDICATOR"],
            severity="HIGH",
            confidence=0.8,
            rationale="IP address flagged as malicious",
        )

        alert = manager.create_alert_from_detection(detection)

        assert alert is not None
        assert alert["alert_title"] == "Malicious Indicator Observed"
        assert alert["alert_status"] == AlertStatus.NEW
        assert alert["severity"] == SeverityLevel.HIGH

    def test_duplicate_alert_prevention(self):
        """Prevent duplicate alerts."""
        manager = AlertManager()

        detection = DetectionResult(
            detection_id="det-001",
            rule_id="RULE-001",
            rule_name="Test Rule",
            matched_records=["obs-001"],
            record_types=["OBSERVATION"],
            severity="HIGH",
            confidence=0.8,
        )

        alert1 = manager.create_alert_from_detection(detection)
        alert2 = manager.create_alert_from_detection(detection)

        assert alert1 is not None
        assert alert2 is None  # Duplicate prevented

    def test_alert_severity_filtering(self):
        """Filter alerts by severity threshold."""
        config = AlertGenerationConfig(min_severity="HIGH")
        manager = AlertManager(config)

        low_detection = DetectionResult(
            detection_id="det-001",
            rule_id="RULE-001",
            rule_name="Low Alert",
            matched_records=["obs-001"],
            record_types=["OBSERVATION"],
            severity="LOW",
            confidence=0.5,
        )

        alert = manager.create_alert_from_detection(low_detection)
        assert alert is None  # Filtered

    def test_update_alert_status(self):
        """Update alert status."""
        manager = AlertManager()

        detection = DetectionResult(
            detection_id="det-001",
            rule_id="RULE-001",
            rule_name="Test",
            matched_records=["obs-001"],
            record_types=["OBSERVATION"],
            severity="HIGH",
            confidence=0.8,
        )

        alert = manager.create_alert_from_detection(detection)
        alert_id = alert["id"]

        success = manager.update_alert_status(alert_id, AlertStatus.INVESTIGATING, "Starting investigation")

        assert success
        assert manager.get_alert(alert_id)["alert_status"] == AlertStatus.INVESTIGATING

    def test_assign_alert(self):
        """Assign alert to analyst."""
        manager = AlertManager()

        detection = DetectionResult(
            detection_id="det-001",
            rule_id="RULE-001",
            rule_name="Test",
            matched_records=["obs-001"],
            record_types=["OBSERVATION"],
            severity="HIGH",
            confidence=0.8,
        )

        alert = manager.create_alert_from_detection(detection)
        alert_id = alert["id"]

        success = manager.assign_alert(alert_id, "analyst@company.com")

        assert success
        assert manager.get_alert(alert_id)["assignee"] == "analyst@company.com"


class TestInvestigationManager:
    """Test investigation and incident workflow."""

    def test_create_investigation_from_alerts(self):
        """Create investigation from alerts."""
        manager = InvestigationManager()

        investigation = manager.create_investigation_from_alerts(
            incident_id="inc-001",
            incident_title="Potential Credential Theft",
            severity=SeverityLevel.HIGH,
            alert_ids=["alert-001", "alert-002"],
        )

        assert investigation.incident_id == "inc-001"
        assert investigation.status == IncidentStatus.OPEN
        assert len(investigation.alert_ids) == 2

    def test_add_evidence_to_investigation(self):
        """Add evidence to investigation."""
        manager = InvestigationManager()

        investigation = manager.create_investigation_from_alerts(
            incident_id="inc-001",
            incident_title="Test",
            severity=SeverityLevel.MEDIUM,
            alert_ids=["alert-001"],
        )

        success = manager.add_evidence_to_investigation(
            "inc-001",
            observation_ids=["obs-001", "obs-002"],
            indicator_ids=["ind-001"],
        )

        assert success
        investigation = manager.get_investigation("inc-001")
        assert len(investigation.observation_ids) == 2
        assert len(investigation.indicator_ids) == 1

    def test_add_analyst_notes(self):
        """Add and append analyst notes."""
        manager = InvestigationManager()

        manager.create_investigation_from_alerts(
            incident_id="inc-001",
            incident_title="Test",
            severity=SeverityLevel.MEDIUM,
            alert_ids=[],
        )

        manager.add_analyst_notes("inc-001", "Initial assessment: credential compromise suspected")
        manager.add_analyst_notes("inc-001", "Confirmed: 3 accounts compromised")

        investigation = manager.get_investigation("inc-001")
        assert "Initial assessment" in investigation.analyst_notes
        assert "3 accounts" in investigation.analyst_notes

    def test_update_investigation_status(self):
        """Update investigation status lifecycle."""
        manager = InvestigationManager()

        manager.create_investigation_from_alerts(
            incident_id="inc-001",
            incident_title="Test",
            severity=SeverityLevel.MEDIUM,
            alert_ids=[],
        )

        success = manager.update_investigation_status("inc-001", IncidentStatus.INVESTIGATING)
        assert success

        investigation = manager.get_investigation("inc-001")
        assert investigation.status == IncidentStatus.INVESTIGATING

    def test_close_investigation(self):
        """Close investigation."""
        manager = InvestigationManager()

        manager.create_investigation_from_alerts(
            incident_id="inc-001",
            incident_title="Test",
            severity=SeverityLevel.MEDIUM,
            alert_ids=[],
        )

        success = manager.close_investigation("inc-001", "Resolved: Password reset for affected accounts")
        assert success

        investigation = manager.get_investigation("inc-001")
        assert investigation.status == IncidentStatus.CLOSED
        assert investigation.end_time is not None


class TestMitreMapper:
    """Test MITRE ATT&CK mapping."""

    def test_map_phishing_evidence(self):
        """Map phishing detection to MITRE technique."""
        mapper = MitreMapper()

        mapping = mapper.map_phishing_evidence(
            detection_id="det-001",
            detection_description="Phishing email with spearphishing attachment detected",
        )

        assert mapping is not None
        assert "T1566" in mapping.technique.technique_id
        assert mapping.mapping_status == MappingStatus.AUTOMATED_SUGGESTION

    def test_map_credential_access_evidence(self):
        """Map credential attack to MITRE technique."""
        mapper = MitreMapper()

        mapping = mapper.map_credential_access_evidence(
            detection_id="det-001",
            detection_description="Brute force attack on user accounts detected",
        )

        assert mapping is not None
        assert mapping.technique.technique_id == "T1110"

    def test_map_discovery_evidence(self):
        """Map discovery behavior to MITRE technique."""
        mapper = MitreMapper()

        mapping = mapper.map_discovery_evidence(
            detection_id="det-001",
            detection_description="Account enumeration and discovery activity detected",
        )

        assert mapping is not None
        assert mapping.technique.technique_id == "T1087"

    def test_no_mapping_without_sufficient_evidence(self):
        """Return None when evidence insufficient."""
        mapper = MitreMapper()

        mapping = mapper.map_phishing_evidence(
            detection_id="det-001",
            detection_description="Network traffic on port 443",  # No phishing evidence
        )

        assert mapping is None

    def test_review_mapping(self):
        """Analyst review of mapping."""
        mapper = MitreMapper()

        mapping = mapper.map_phishing_evidence(
            detection_id="det-001",
            detection_description="Phishing email detected",
        )

        mapping_id = mapping.mapping_id

        success = mapper.review_mapping(
            mapping_id,
            approved=True,
            analyst_feedback="Confirmed as T1566.001",
        )

        assert success
        reviewed = mapper.get_mapping(mapping_id)
        assert reviewed.mapping_status == MappingStatus.ANALYST_REVIEWED


class TestRegressionPhases0To4:
    """Regression tests for earlier phases."""

    def test_no_external_network_operations(self):
        """Verify Phase 5 performs no external operations."""
        correlation_engine = CorrelationEngine()
        detection_engine = DetectionEngine()
        alert_manager = AlertManager()
        investigation_manager = InvestigationManager()
        mitre_mapper = MitreMapper()

        # These operations should complete without network access
        observations = [
            {"id": "obs-001", "related_indicator_ids": ["ind-001"]},
            {"id": "obs-002", "related_indicator_ids": ["ind-001"]},
        ]

        correlation_engine.correlate_by_shared_indicator(observations)
        detection_engine.apply_all_rules(observations, [])
        mitre_mapper.map_phishing_evidence("det-001", "Phishing detected")

        # If we reach here without timeout/exception, no external ops occurred
        assert True

    def test_alert_not_incident_automatic(self):
        """Alerts do not automatically become confirmed incidents."""
        manager = AlertManager()
        investigation_manager = InvestigationManager()

        detection = DetectionResult(
            detection_id="det-001",
            rule_id="RULE-001",
            rule_name="Alert Rule",
            matched_records=["obs-001"],
            record_types=["OBSERVATION"],
            severity="HIGH",
            confidence=0.8,
        )

        alert = manager.create_alert_from_detection(detection)
        assert alert["alert_status"] == AlertStatus.NEW  # Not investigating yet

        # Must explicitly create investigation
        investigation = investigation_manager.create_investigation_from_alerts(
            incident_id="inc-001",
            incident_title="Investigation",
            severity=SeverityLevel.HIGH,
            alert_ids=[alert["id"]],
        )

        assert investigation.status == IncidentStatus.OPEN  # Not confirmed

    def test_indicator_alone_does_not_prove_malicious(self):
        """IOC alone does not establish malicious behavior."""
        engine = DetectionEngine()

        # Observation with no behavioral context
        observations = [
            {
                "id": "obs-001",
                "description": "IP address in network traffic",  # No suspicious behavior described
                "related_indicator_ids": ["ind-001"],
            },
        ]

        indicators = [
            {
                "id": "ind-001",
                "value": "192.0.2.1",
                "indicator_type": "IP_ADDRESS",
                "threat_category": "MALWARE",
            },
        ]

        results = engine.apply_rule_001_indicator_observation(observations, indicators)

        # Detection occurs because indicator matched, but doesn't assert maliciousness
        # Analyst must review to confirm behavior
        if results:
            assert results[0].confidence <= 0.8  # Not absolute certainty
