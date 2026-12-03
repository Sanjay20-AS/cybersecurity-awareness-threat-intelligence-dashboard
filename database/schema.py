"""
Database schema definition and initialization.

Creates all necessary tables, relationships, indexes and constraints
for threat intelligence data persistence.
"""

from database.connection import DatabaseConnection


def initialize_database(conn: DatabaseConnection) -> None:
    """
    Initialize database schema.

    Creates all tables, indexes, and constraints for threat intelligence.

    Args:
        conn: DatabaseConnection instance
    """
    with conn.transaction():
        _create_indicators_table(conn)
        _create_vulnerabilities_table(conn)
        _create_observations_table(conn)
        _create_threats_table(conn)
        _create_alerts_table(conn)
        _create_incidents_table(conn)
        _create_assets_table(conn)
        _create_assessments_table(conn)

        # Create indexes for common queries
        _create_indexes(conn)


def _create_indicators_table(conn: DatabaseConnection) -> None:
    """Create indicators table."""
    sql = """
    CREATE TABLE IF NOT EXISTS indicators (
        id TEXT PRIMARY KEY,
        indicator_type TEXT NOT NULL,
        value TEXT NOT NULL,
        description TEXT,
        first_observed TEXT NOT NULL,
        last_observed TEXT NOT NULL,
        source TEXT NOT NULL,
        confidence INTEGER NOT NULL,
        threat_category TEXT,
        severity TEXT,
        tags TEXT,
        provenance TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT,
        UNIQUE(value, indicator_type)
    )
    """
    conn.execute(sql)


def _create_vulnerabilities_table(conn: DatabaseConnection) -> None:
    """Create vulnerabilities table."""
    sql = """
    CREATE TABLE IF NOT EXISTS vulnerabilities (
        id TEXT PRIMARY KEY,
        cve_id TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        cvss_score REAL,
        severity TEXT NOT NULL,
        affected_product TEXT NOT NULL,
        reference_source TEXT NOT NULL,
        published_date TEXT,
        is_synthetic BOOLEAN DEFAULT 0,
        provenance TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT
    )
    """
    conn.execute(sql)


def _create_observations_table(conn: DatabaseConnection) -> None:
    """Create observations table."""
    sql = """
    CREATE TABLE IF NOT EXISTS observations (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        observation_type TEXT NOT NULL,
        related_indicator_ids TEXT,
        source TEXT NOT NULL,
        description TEXT NOT NULL,
        evidence_reference TEXT,
        details TEXT,
        provenance TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT
    )
    """
    conn.execute(sql)


def _create_threats_table(conn: DatabaseConnection) -> None:
    """Create threats table."""
    sql = """
    CREATE TABLE IF NOT EXISTS threats (
        id TEXT PRIMARY KEY,
        threat_name TEXT NOT NULL,
        threat_category TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence INTEGER NOT NULL,
        assessment_status TEXT NOT NULL,
        related_indicators TEXT,
        evidence_references TEXT,
        mitre_mappings TEXT,
        analyst_notes TEXT,
        provenance TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT
    )
    """
    conn.execute(sql)


def _create_alerts_table(conn: DatabaseConnection) -> None:
    """Create alerts table."""
    sql = """
    CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,
        alert_title TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL,
        alert_status TEXT NOT NULL,
        related_observation_ids TEXT,
        related_indicator_ids TEXT,
        detection_time TEXT NOT NULL,
        source TEXT NOT NULL,
        assignee TEXT,
        provenance TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT
    )
    """
    conn.execute(sql)


def _create_incidents_table(conn: DatabaseConnection) -> None:
    """Create incidents table."""
    sql = """
    CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY,
        incident_title TEXT NOT NULL,
        description TEXT NOT NULL,
        status TEXT NOT NULL,
        severity TEXT NOT NULL,
        start_time TEXT NOT NULL,
        end_time TEXT,
        related_alerts TEXT,
        assigned_to TEXT,
        provenance TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT
    )
    """
    conn.execute(sql)


def _create_assets_table(conn: DatabaseConnection) -> None:
    """Create assets table."""
    sql = """
    CREATE TABLE IF NOT EXISTS assets (
        id TEXT PRIMARY KEY,
        asset_name TEXT NOT NULL,
        asset_type TEXT NOT NULL,
        environment TEXT NOT NULL,
        criticality TEXT NOT NULL,
        description TEXT,
        owner_team TEXT NOT NULL,
        tags TEXT,
        provenance TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT
    )
    """
    conn.execute(sql)


def _create_indexes(conn: DatabaseConnection) -> None:
    """Create indexes for common queries."""
    indexes = [
        # Indicator indexes
        "CREATE INDEX IF NOT EXISTS idx_indicators_type ON indicators(indicator_type)",
        "CREATE INDEX IF NOT EXISTS idx_indicators_value ON indicators(value)",
        "CREATE INDEX IF NOT EXISTS idx_indicators_created ON indicators(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_indicators_source ON indicators(source)",

        # Vulnerability indexes
        "CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cve ON vulnerabilities(cve_id)",
        "CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity)",

        # Observation indexes
        "CREATE INDEX IF NOT EXISTS idx_observations_type ON observations(observation_type)",
        "CREATE INDEX IF NOT EXISTS idx_observations_timestamp ON observations(timestamp)",

        # Threat indexes
        "CREATE INDEX IF NOT EXISTS idx_threats_category ON threats(threat_category)",
        "CREATE INDEX IF NOT EXISTS idx_threats_status ON threats(assessment_status)",

        # Alert indexes
        "CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(alert_status)",
        "CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)",

        # Incident indexes
        "CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status)",

        # Asset indexes
        "CREATE INDEX IF NOT EXISTS idx_assets_name ON assets(asset_name)",
        # Assessment indexes
        "CREATE INDEX IF NOT EXISTS idx_assessments_entity ON assessments(entity_type, entity_id)",
        "CREATE INDEX IF NOT EXISTS idx_assessments_risk_level ON assessments(risk_level)",
        "CREATE INDEX IF NOT EXISTS idx_assessments_created ON assessments(assessed_at)",
    ]

    for sql in indexes:
        conn.execute(sql)


def _create_assessments_table(conn: DatabaseConnection) -> None:
    """Create assessments table for risk and threat analysis results."""
    sql = """
    CREATE TABLE IF NOT EXISTS assessments (
        assessment_id TEXT PRIMARY KEY,
        entity_type TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        entity_description TEXT NOT NULL,
        assessment_type TEXT NOT NULL,

        classifications TEXT,
        primary_classification TEXT,
        classification_confidence REAL,

        severity TEXT,
        severity_score REAL NOT NULL,

        confidence_score REAL,
        exposure_score REAL,
        asset_criticality_score REAL,
        risk_score REAL,
        risk_level TEXT,
        is_complete BOOLEAN DEFAULT 0,
        missing_factors TEXT,

        rationale TEXT NOT NULL,
        supporting_evidence TEXT,
        assessment_status TEXT DEFAULT 'PROVISIONAL',

        assessed_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT,
        UNIQUE(entity_type, entity_id, assessment_type, assessed_at)
    )
    """
    conn.execute(sql)
