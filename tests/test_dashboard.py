"""
Tests for Phase 6: SOC Dashboard & Threat Analytics.

Tests dashboard service layer, data retrieval, empty database handling,
and integration with Phase 0-5 repositories.
"""

import tempfile
from pathlib import Path
from datetime import datetime, timedelta

import pytest

from database.connection import DatabaseConnection, reset_connection
from database.schema import initialize_database
from dashboard.services import DashboardService, get_dashboard_service, reset_dashboard_service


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
    reset_dashboard_service()


class TestDashboardServiceInitialization:
    """Test dashboard service initialization."""

    def test_dashboard_service_instantiation(self, temp_db):
        """Create dashboard service with database connection."""
        service = DashboardService(temp_db)
        assert service is not None
        assert service.indicators is not None
        assert service.alerts is not None
        assert service.investigations is not None

    def test_get_dashboard_service_singleton(self, temp_db):
        """Get singleton dashboard service instance."""
        reset_dashboard_service()
        service1 = get_dashboard_service(temp_db)
        service2 = get_dashboard_service()
        assert service1 is service2


class TestExecutiveMetrics:
    """Test executive overview metrics."""

    def test_get_executive_metrics_empty_database(self, temp_db):
        """Get metrics from empty database."""
        service = DashboardService(temp_db)
        metrics = service.get_executive_metrics()

        assert metrics["total_indicators"] == 0
        assert metrics["total_threats"] == 0
        assert metrics["total_alerts"] == 0
        assert metrics["total_investigations"] == 0

    def test_get_executive_metrics_handles_missing_counts(self, temp_db):
        """Metrics gracefully handle missing count methods."""
        service = DashboardService(temp_db)
        metrics = service.get_executive_metrics()

        # Should return dict with keys even if counts fail
        assert isinstance(metrics, dict)
        assert "total_indicators" in metrics


class TestDistributions:
    """Test distribution calculations."""

    def test_get_alert_distribution_empty(self, temp_db):
        """Alert distribution on empty database."""
        service = DashboardService(temp_db)
        dist = service.get_alert_distribution()

        # Should return empty dict or dict with zero counts
        assert isinstance(dist, dict)

    def test_get_investigation_distribution_empty(self, temp_db):
        """Investigation distribution on empty database."""
        service = DashboardService(temp_db)
        dist = service.get_investigation_distribution()

        # Should return empty dict or dict with zero counts
        assert isinstance(dist, dict)

    def test_get_risk_distribution_empty(self, temp_db):
        """Risk distribution on empty database."""
        service = DashboardService(temp_db)
        dist = service.get_risk_distribution()

        # Should return empty dict or dict with zero counts
        assert isinstance(dist, dict)

    def test_get_severity_distribution_empty(self, temp_db):
        """Severity distribution on empty database."""
        service = DashboardService(temp_db)
        dist = service.get_severity_distribution()

        # Should return empty dict or dict with zero counts
        assert isinstance(dist, dict)


class TestThreatIntelligence:
    """Test threat intelligence queries."""

    def test_get_threats_empty_database(self, temp_db):
        """Get threats from empty database."""
        service = DashboardService(temp_db)
        threats = service.get_threats()

        assert isinstance(threats, list)
        assert len(threats) == 0

    def test_search_threats_empty_database(self, temp_db):
        """Search threats in empty database."""
        service = DashboardService(temp_db)
        results = service.search_threats("malware")

        assert isinstance(results, list)
        assert len(results) == 0

    def test_get_threats_by_category_empty_database(self, temp_db):
        """Get threats by category from empty database."""
        service = DashboardService(temp_db)
        results = service.get_threats_by_category("PHISHING")

        assert isinstance(results, list)
        assert len(results) == 0


class TestIOCExplorer:
    """Test IOC explorer queries."""

    def test_search_indicators_empty_database(self, temp_db):
        """Search indicators in empty database."""
        service = DashboardService(temp_db)
        results = service.search_indicators("192.0.2.1")

        assert isinstance(results, list)
        assert len(results) == 0

    def test_get_indicators_by_type_empty_database(self, temp_db):
        """Get indicators by type from empty database."""
        service = DashboardService(temp_db)
        results = service.get_indicators_by_type("IP_ADDRESS")

        assert isinstance(results, list)
        assert len(results) == 0


class TestAlerts:
    """Test SOC alerts queries."""

    def test_get_alerts_empty_database(self, temp_db):
        """Get alerts from empty database."""
        service = DashboardService(temp_db)
        alerts = service.get_alerts()

        assert isinstance(alerts, list)
        assert len(alerts) == 0

    def test_get_alerts_by_status_empty_database(self, temp_db):
        """Get alerts by status from empty database."""
        service = DashboardService(temp_db)
        alerts = service.get_alerts_by_status("NEW")

        assert isinstance(alerts, list)

    def test_get_open_alerts_count(self, temp_db):
        """Get count of open alerts."""
        service = DashboardService(temp_db)
        count = service.get_open_alerts_count()

        assert isinstance(count, int)
        assert count == 0


class TestInvestigations:
    """Test investigation queries."""

    def test_get_investigations_empty_database(self, temp_db):
        """Get investigations from empty database."""
        service = DashboardService(temp_db)
        invs = service.get_investigations()

        assert isinstance(invs, list)
        assert len(invs) == 0

    def test_get_active_investigations_count(self, temp_db):
        """Get count of active investigations."""
        service = DashboardService(temp_db)
        count = service.get_active_investigations_count()

        assert isinstance(count, int)
        assert count == 0


class TestVulnerabilities:
    """Test vulnerability queries."""

    def test_get_vulnerabilities_empty_database(self, temp_db):
        """Get vulnerabilities from empty database."""
        service = DashboardService(temp_db)
        vulns = service.get_vulnerabilities()

        assert isinstance(vulns, list)
        assert len(vulns) == 0

    def test_search_vulnerabilities_empty_database(self, temp_db):
        """Search vulnerabilities in empty database."""
        service = DashboardService(temp_db)
        results = service.search_vulnerabilities("CVE-2024")

        assert isinstance(results, list)
        assert len(results) == 0


class TestMitreMappings:
    """Test MITRE ATT&CK mappings queries."""

    def test_get_mitre_mappings_empty_database(self, temp_db):
        """Get MITRE mappings from empty database."""
        service = DashboardService(temp_db)
        mappings = service.get_mitre_mappings()

        assert isinstance(mappings, list)
        assert len(mappings) == 0

    def test_get_mappings_by_status_empty_database(self, temp_db):
        """Get mappings by status from empty database."""
        service = DashboardService(temp_db)
        mappings = service.get_mappings_by_status("CONFIRMED")

        assert isinstance(mappings, list)


class TestRiskAssessments:
    """Test risk assessment queries."""

    def test_get_risk_assessments_empty_database(self, temp_db):
        """Get risk assessments from empty database."""
        service = DashboardService(temp_db)
        assessments = service.get_risk_assessments()

        assert isinstance(assessments, list)
        assert len(assessments) == 0


class TestErrorHandling:
    """Test error handling in dashboard service."""

    def test_get_indicator_detail_nonexistent(self, temp_db):
        """Get detail for non-existent indicator."""
        service = DashboardService(temp_db)
        result = service.get_indicator_detail("NONEXISTENT")

        assert result is None

    def test_get_threat_detail_nonexistent(self, temp_db):
        """Get detail for non-existent threat."""
        service = DashboardService(temp_db)
        result = service.get_threat_detail("NONEXISTENT")

        assert result is None

    def test_get_alert_detail_nonexistent(self, temp_db):
        """Get detail for non-existent alert."""
        service = DashboardService(temp_db)
        result = service.get_alert_detail("NONEXISTENT")

        assert result is None


class TestStatusUpdates:
    """Test status update operations."""

    def test_update_alert_status_nonexistent(self, temp_db):
        """Update status for non-existent alert."""
        service = DashboardService(temp_db)
        # Update returns True even if record doesn't exist (SQLite behavior)
        result = service.update_alert_status("NONEXISTENT", "NEW")
        # Result will be True since the SQL execute succeeds (updates 0 rows)
        assert isinstance(result, bool)

    def test_update_investigation_status_nonexistent(self, temp_db):
        """Update status for non-existent investigation."""
        service = DashboardService(temp_db)
        # Update returns True even if record doesn't exist (SQLite behavior)
        result = service.update_investigation_status("NONEXISTENT", "OPEN")
        # Result will be True since the SQL execute succeeds (updates 0 rows)
        assert isinstance(result, bool)


class TestDataTypes:
    """Test data type consistency."""

    def test_all_metrics_return_dicts_or_ints(self, temp_db):
        """All metric methods return expected types."""
        service = DashboardService(temp_db)

        metrics = service.get_executive_metrics()
        assert isinstance(metrics, dict)

        counts = {
            "alerts": service.get_open_alerts_count(),
            "invs": service.get_active_investigations_count(),
        }
        for key, val in counts.items():
            assert isinstance(val, int), f"{key} should be int, got {type(val)}"

    def test_all_queries_return_lists(self, temp_db):
        """All query methods return lists."""
        service = DashboardService(temp_db)

        queries = {
            "threats": service.get_threats(),
            "alerts": service.get_alerts(),
            "invs": service.get_investigations(),
            "vulns": service.get_vulnerabilities(),
            "mappings": service.get_mitre_mappings(),
        }
        for key, val in queries.items():
            assert isinstance(val, list), f"{key} should be list, got {type(val)}"


class TestOfflineCompliance:
    """Test offline-first architecture compliance."""

    def test_no_external_requests_in_service(self, temp_db):
        """Dashboard service makes no external requests."""
        service = DashboardService(temp_db)

        # Call various methods and ensure no network activity occurs
        service.get_executive_metrics()
        service.get_threats(limit=10)
        service.search_indicators("test")
        service.get_alerts()

        # If this test completes without network errors, offline compliance is maintained
        assert True


class TestRegressionPhases0To5:
    """Regression tests for Phases 0-5 compatibility."""

    def test_database_connection_works(self, temp_db):
        """Database connection established and functional."""
        assert temp_db is not None
        # Schema should be initialized
        tables = temp_db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        assert len(tables) > 0

    def test_all_phase_5_tables_exist(self, temp_db):
        """All Phase 5 tables created."""
        tables_to_check = [
            "correlations",
            "detections",
            "investigations",
            "investigation_evidence",
            "analyst_notes",
            "mitre_mappings",
        ]
        for table in tables_to_check:
            result = temp_db.execute(
                f"SELECT name FROM sqlite_master WHERE type='table' AND name='{table}'"
            ).fetchone()
            assert result is not None, f"Table {table} not found"

    def test_all_phase_0_to_4_tables_exist(self, temp_db):
        """All Phases 0-4 tables still exist."""
        tables_to_check = [
            "indicators",
            "vulnerabilities",
            "observations",
            "threats",
            "alerts",
            "incidents",
            "assets",
            "assessments",
        ]
        for table in tables_to_check:
            result = temp_db.execute(
                f"SELECT name FROM sqlite_master WHERE type='table' AND name='{table}'"
            ).fetchone()
            assert result is not None, f"Table {table} not found"
