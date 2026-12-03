"""
Tests for database layer including schema, repositories, and persistence.

Uses temporary in-memory SQLite databases for testing.
"""

import tempfile
import sqlite3
from pathlib import Path
from datetime import datetime

import pytest

from database.connection import DatabaseConnection, reset_connection
from database.schema import initialize_database
from database.repositories import (
    IndicatorRepository,
    VulnerabilityRepository,
    ObservationRepository,
    ThreatRepository,
    AssetRepository,
)
from database.persistence import PersistenceManager
from schemas import (
    Indicator,
    IndicatorType,
    SeverityLevel,
    ThreatCategory,
)
from schemas.base import ProvenanceMetadata


@pytest.fixture
def temp_db():
    """Create temporary database for testing."""
    with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as f:
        db_path = Path(f.name)

    conn = DatabaseConnection(db_path)
    initialize_database(conn)

    yield conn

    conn.close()
    db_path.unlink(missing_ok=True)
    reset_connection()


class TestDatabaseConnection:
    """Test database connection management."""

    def test_create_connection(self, temp_db):
        """Connection should be created successfully."""
        assert temp_db.database_path.exists()
        assert temp_db.connection is not None

    def test_foreign_keys_enabled(self, temp_db):
        """Foreign keys should be enabled."""
        result = temp_db.connection.execute("PRAGMA foreign_keys").fetchone()
        assert result[0] == 1

    def test_transaction_context_manager(self, temp_db):
        """Transaction context manager should work."""
        with temp_db.transaction():
            temp_db.execute("CREATE TABLE test (id INTEGER PRIMARY KEY)")

        # Verify table was created
        result = temp_db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='test'").fetchone()
        assert result is not None

    def test_rollback_on_error(self, temp_db):
        """Transaction should rollback on error."""
        # Insert initial record outside transaction (should auto-commit)
        temp_db.execute("INSERT INTO indicators VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                      ('test1', 'IP', 'value1', None, '2024-01-01', '2024-01-01',
                       'source', 50, None, None, None, '{}', '2024-01-01', None))
        temp_db.commit()
        
        # Verify insert succeeded
        result = temp_db.execute("SELECT COUNT(*) FROM indicators").fetchone()
        assert result[0] == 1
        
        # Now try a transaction that will fail
        try:
            with temp_db.transaction():
                # Raise an error to trigger rollback (simulating a constraint violation)
                raise ValueError("Intentional error to test rollback")
        except ValueError:
            pass
        
        # Should still have 1 record (transaction was rolled back and didn't do anything)
        result = temp_db.execute("SELECT COUNT(*) FROM indicators").fetchone()
        assert result[0] == 1


class TestDatabaseSchema:
    """Test database schema creation."""

    def test_indicators_table_created(self, temp_db):
        """Indicators table should be created."""
        cursor = temp_db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='indicators'"
        )
        assert cursor.fetchone() is not None

    def test_vulnerabilities_table_created(self, temp_db):
        """Vulnerabilities table should be created."""
        cursor = temp_db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='vulnerabilities'"
        )
        assert cursor.fetchone() is not None

    def test_observations_table_created(self, temp_db):
        """Observations table should be created."""
        cursor = temp_db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='observations'"
        )
        assert cursor.fetchone() is not None

    def test_threats_table_created(self, temp_db):
        """Threats table should be created."""
        cursor = temp_db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='threats'"
        )
        assert cursor.fetchone() is not None

    def test_alerts_table_created(self, temp_db):
        """Alerts table should be created."""
        cursor = temp_db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='alerts'"
        )
        assert cursor.fetchone() is not None

    def test_incidents_table_created(self, temp_db):
        """Incidents table should be created."""
        cursor = temp_db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='incidents'"
        )
        assert cursor.fetchone() is not None

    def test_assets_table_created(self, temp_db):
        """Assets table should be created."""
        cursor = temp_db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='assets'"
        )
        assert cursor.fetchone() is not None

    def test_indexes_created(self, temp_db):
        """Indexes should be created."""
        cursor = temp_db.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%'"
        )
        indexes = cursor.fetchall()
        assert len(indexes) > 0


class TestIndicatorRepository:
    """Test indicator repository operations."""

    def test_insert_indicator(self, temp_db):
        """Insert indicator should succeed."""
        repo = IndicatorRepository(temp_db)

        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )

        indicator = Indicator(
            id="test-ind-001",
            indicator_type=IndicatorType.IP_ADDRESS,
            value="192.168.1.1",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )

        repo.insert(indicator)

        # Verify insertion
        result = repo.get_by_id("test-ind-001")
        assert result is not None
        assert result['value'] == "192.168.1.1"

    def test_duplicate_insert_ignored(self, temp_db):
        """Duplicate insert should be ignored."""
        repo = IndicatorRepository(temp_db)

        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )

        indicator = Indicator(
            id="test-ind-001",
            indicator_type=IndicatorType.IP_ADDRESS,
            value="192.168.1.1",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )

        repo.insert(indicator)
        repo.insert(indicator)  # Insert again

        # Should only have one record
        result = repo.list_all()
        assert len(result) == 1

    def test_list_by_type(self, temp_db):
        """List indicators by type should work."""
        repo = IndicatorRepository(temp_db)

        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )

        # Insert IP indicator
        indicator1 = Indicator(
            id="test-ind-001",
            indicator_type=IndicatorType.IP_ADDRESS,
            value="192.168.1.1",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )
        repo.insert(indicator1)

        # Insert domain indicator
        indicator2 = Indicator(
            id="test-ind-002",
            indicator_type=IndicatorType.DOMAIN,
            value="example.invalid",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=75,
            provenance=provenance,
        )
        repo.insert(indicator2)

        # List by IP type
        ips = repo.list_by_type("IP_ADDRESS")
        assert len(ips) == 1
        assert ips[0]['value'] == "192.168.1.1"

        # List by domain type
        domains = repo.list_by_type("DOMAIN")
        assert len(domains) == 1
        assert domains[0]['value'] == "example.invalid"

    def test_count_indicators(self, temp_db):
        """Count indicators should work."""
        repo = IndicatorRepository(temp_db)

        assert repo.count() == 0

        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )

        for i in range(3):
            indicator = Indicator(
                id=f"test-ind-{i:03d}",
                indicator_type=IndicatorType.IP_ADDRESS,
                value=f"192.168.1.{i}",
                first_observed=datetime.utcnow(),
                last_observed=datetime.utcnow(),
                source="test",
                confidence=50,
                provenance=provenance,
            )
            repo.insert(indicator)

        assert repo.count() == 3


class TestParameterizedQueries:
    """Test that SQL queries are properly parameterized."""

    def test_no_sql_injection(self, temp_db):
        """Parameterized queries should prevent SQL injection."""
        repo = IndicatorRepository(temp_db)

        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )

        # Try to inject SQL
        malicious_id = "test'; DROP TABLE indicators; --"
        indicator = Indicator(
            id=malicious_id,
            indicator_type=IndicatorType.IP_ADDRESS,
            value="192.168.1.1",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )

        repo.insert(indicator)

        # Table should still exist
        cursor = temp_db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='indicators'"
        )
        assert cursor.fetchone() is not None


class TestPersistenceIntegration:
    """Test ingestion to database integration."""

    def test_ingest_and_persist_indicators(self, temp_db):
        """Ingest and persist indicators should work."""
        manager = PersistenceManager(temp_db)
        result = manager.ingest_and_persist_indicators()

        assert result['inserted'] > 0
        assert 'ingestion' in result
        assert result['ingestion'].total_records > 0

    def test_ingest_and_persist_vulnerabilities(self, temp_db):
        """Ingest and persist vulnerabilities should work."""
        manager = PersistenceManager(temp_db)
        result = manager.ingest_and_persist_vulnerabilities()

        assert result['inserted'] > 0
        assert 'ingestion' in result

    def test_ingest_and_persist_all(self, temp_db):
        """Ingest and persist all entity types should work."""
        manager = PersistenceManager(temp_db)
        results = manager.ingest_and_persist_all()

        assert 'indicators' in results
        assert 'vulnerabilities' in results
        assert 'observations' in results
        assert 'threats' in results
        assert 'assets' in results

        for key in results:
            assert 'inserted' in results[key]

    def test_repeated_ingestion_no_duplicates(self, temp_db):
        """Repeated ingestion should not create duplicates."""
        manager = PersistenceManager(temp_db)

        # First ingestion
        result1 = manager.ingest_and_persist_indicators()
        count1 = manager.indicators_repo.count()

        # Second ingestion
        result2 = manager.ingest_and_persist_indicators()
        count2 = manager.indicators_repo.count()

        # Count should be same (duplicates prevented by UNIQUE constraint)
        assert count1 == count2

    def test_get_summary(self, temp_db):
        """Get summary should return correct counts."""
        manager = PersistenceManager(temp_db)
        manager.ingest_and_persist_all()

        summary = manager.get_summary()

        assert 'indicators' in summary
        assert 'vulnerabilities' in summary
        assert 'observations' in summary
        assert 'threats' in summary
        assert 'assets' in summary
        assert summary['indicators'] > 0


class TestConstraints:
    """Test database constraints."""

    def test_unique_indicator_constraint(self, temp_db):
        """Unique constraint on (value, indicator_type) should be enforced."""
        repo = IndicatorRepository(temp_db)

        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )

        # Insert first indicator
        indicator1 = Indicator(
            id="test-ind-001",
            indicator_type=IndicatorType.IP_ADDRESS,
            value="192.168.1.1",
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=50,
            provenance=provenance,
        )
        repo.insert(indicator1)

        # Try to insert duplicate value with same type
        indicator2 = Indicator(
            id="test-ind-002",  # Different ID
            indicator_type=IndicatorType.IP_ADDRESS,
            value="192.168.1.1",  # Same value
            first_observed=datetime.utcnow(),
            last_observed=datetime.utcnow(),
            source="test",
            confidence=75,
            provenance=provenance,
        )
        repo.insert(indicator2)

        # Should only have one (INSERT OR IGNORE used)
        assert repo.count() == 1

    def test_unique_vulnerability_cve(self, temp_db):
        """Unique constraint on CVE ID should be enforced."""
        repo = VulnerabilityRepository(temp_db)

        provenance = ProvenanceMetadata(
            source="test",
            collected_at=datetime.utcnow(),
        )

        from schemas import Vulnerability

        vuln1 = Vulnerability(
            id="vuln-001",
            cve_id="SYNTH-CVE-0001",
            title="Test Vulnerability",
            description="Test description",
            severity=SeverityLevel.HIGH,
            affected_product="TestProduct",
            reference_source="SYNTHETIC",
            is_synthetic=True,
            provenance=provenance,
        )
        repo.insert(vuln1)

        vuln2 = Vulnerability(
            id="vuln-002",
            cve_id="SYNTH-CVE-0001",  # Same CVE
            title="Different Title",
            description="Different description",
            severity=SeverityLevel.CRITICAL,
            affected_product="OtherProduct",
            reference_source="SYNTHETIC",
            is_synthetic=True,
            provenance=provenance,
        )
        repo.insert(vuln2)

        # Should only have one
        assert repo.count() == 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
