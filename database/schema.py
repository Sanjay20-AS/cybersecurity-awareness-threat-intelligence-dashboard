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
        _create_correlations_table(conn)
        _create_detections_table(conn)
        _create_investigations_table(conn)
        _create_investigation_evidence_table(conn)
        _create_analyst_notes_table(conn)
        _create_mitre_mappings_table(conn)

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

        # Phase 5 (SOC) indexes
        "CREATE INDEX IF NOT EXISTS idx_correlations_signal ON correlations(signal_type)",
        "CREATE INDEX IF NOT EXISTS idx_correlations_created ON correlations(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_detections_rule ON detections(rule_type)",
        "CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity)",
        "CREATE INDEX IF NOT EXISTS idx_detections_created ON detections(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_investigations_status ON investigations(investigation_status)",
        "CREATE INDEX IF NOT EXISTS idx_investigations_incident ON investigations(incident_id)",
        "CREATE INDEX IF NOT EXISTS idx_investigations_created ON investigations(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_investigation_evidence_inv ON investigation_evidence(investigation_id)",
        "CREATE INDEX IF NOT EXISTS idx_analyst_notes_inv ON analyst_notes(investigation_id)",
        "CREATE INDEX IF NOT EXISTS idx_mitre_mappings_inv ON mitre_mappings(investigation_id)",
        "CREATE INDEX IF NOT EXISTS idx_mitre_mappings_status ON mitre_mappings(mapping_status)",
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


def _create_correlations_table(conn: DatabaseConnection) -> None:
    """Create correlations table for correlation analysis results (Phase 5)."""
    sql = """
    CREATE TABLE IF NOT EXISTS correlations (
        correlation_id TEXT PRIMARY KEY,
        signal_type TEXT NOT NULL,
        source_records TEXT NOT NULL,
        record_types TEXT NOT NULL,
        confidence REAL NOT NULL,
        severity TEXT,
        supporting_evidence TEXT,
        entity_ids TEXT,
        time_window_hours INTEGER,
        correlation_signature TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        updated_at TEXT
    )
    """
    conn.execute(sql)


def _create_detections_table(conn: DatabaseConnection) -> None:
    """Create detections table for detection engine results (Phase 5)."""
    sql = """
    CREATE TABLE IF NOT EXISTS detections (
        detection_id TEXT PRIMARY KEY,
        rule_type TEXT NOT NULL,
        rule_name TEXT NOT NULL,
        matched_records TEXT NOT NULL,
        record_types TEXT NOT NULL,
        confidence REAL NOT NULL,
        severity TEXT NOT NULL,
        evidence_description TEXT NOT NULL,
        supporting_evidence TEXT,
        entity_ids TEXT,
        detection_time TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT
    )
    """
    conn.execute(sql)


def _create_investigations_table(conn: DatabaseConnection) -> None:
    """Create investigations table for incident investigation workflow (Phase 5)."""
    sql = """
    CREATE TABLE IF NOT EXISTS investigations (
        investigation_id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL,
        incident_title TEXT NOT NULL,
        incident_description TEXT,
        status TEXT NOT NULL,
        severity TEXT NOT NULL,
        created_from_alert_ids TEXT,
        created_by TEXT,
        assigned_to TEXT,
        investigation_start_time TEXT NOT NULL,
        investigation_close_time TEXT,
        investigation_status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT
    )
    """
    conn.execute(sql)


def _create_investigation_evidence_table(conn: DatabaseConnection) -> None:
    """Create investigation evidence table for evidence tracking (Phase 5)."""
    sql = """
    CREATE TABLE IF NOT EXISTS investigation_evidence (
        evidence_id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL,
        evidence_type TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        entity_type TEXT NOT NULL,
        entity_description TEXT,
        confidence REAL,
        notes TEXT,
        added_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id)
    )
    """
    conn.execute(sql)


def _create_analyst_notes_table(conn: DatabaseConnection) -> None:
    """Create analyst notes table for investigation documentation (Phase 5)."""
    sql = """
    CREATE TABLE IF NOT EXISTS analyst_notes (
        note_id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL,
        analyst_name TEXT NOT NULL,
        note_text TEXT NOT NULL,
        note_type TEXT,
        timestamp TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id)
    )
    """
    conn.execute(sql)


def _create_mitre_mappings_table(conn: DatabaseConnection) -> None:
    """Create MITRE ATT&CK mappings table (Phase 5)."""
    sql = """
    CREATE TABLE IF NOT EXISTS mitre_mappings (
        mapping_id TEXT PRIMARY KEY,
        investigation_id TEXT NOT NULL,
        mitre_technique_id TEXT NOT NULL,
        mitre_technique_name TEXT NOT NULL,
        tactic TEXT,
        evidence_summary TEXT NOT NULL,
        mapping_status TEXT NOT NULL,
        analyst_notes TEXT,
        confidence_score REAL,
        mapped_at TEXT NOT NULL,
        reviewed_at TEXT,
        reviewed_by TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT,
        FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id)
    )
    """
    conn.execute(sql)
