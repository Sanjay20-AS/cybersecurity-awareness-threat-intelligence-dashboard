"""
Repository layer for threat intelligence entities.

Provides CRUD operations and queries using parameterized SQL.
Preserves provenance and source information.
"""

import json
from datetime import datetime
from typing import Optional, List, Dict, Any

from database.connection import DatabaseConnection
from schemas import (
    Indicator,
    Vulnerability,
    Observation,
    Threat,
    Alert,
    Incident,
    Asset,
)


def _serialize_for_json(obj: Any) -> Any:
    """
    Recursively convert datetime objects to ISO format strings for JSON serialization.
    
    Handles dictionaries, lists, and datetime objects. Used to prepare Pydantic models
    for json.dumps() without custom encoders.
    """
    if isinstance(obj, datetime):
        return obj.isoformat()
    elif isinstance(obj, dict):
        return {key: _serialize_for_json(value) for key, value in obj.items()}
    elif isinstance(obj, (list, tuple)):
        return [_serialize_for_json(item) for item in obj]
    else:
        return obj


class IndicatorRepository:
    """Repository for indicator operations."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert(self, indicator: Indicator) -> None:
        """
        Insert indicator into database.

        Uses parameterized query to prevent SQL injection.
        """
        sql = """
        INSERT OR IGNORE INTO indicators
        (id, indicator_type, value, description, first_observed,
         last_observed, source, confidence, threat_category, severity,
         tags, provenance, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            indicator.id,
            indicator.indicator_type.value,
            indicator.value,
            indicator.description,
            indicator.first_observed.isoformat(),
            indicator.last_observed.isoformat(),
            indicator.source,
            indicator.confidence,
            indicator.threat_category.value if indicator.threat_category else None,
            indicator.severity.value if indicator.severity else None,
            json.dumps(indicator.tags) if indicator.tags else None,
            json.dumps(_serialize_for_json(indicator.provenance.dict())),
            indicator.created_at.isoformat(),
            indicator.updated_at.isoformat() if indicator.updated_at else None,
        )

        self.conn.execute(sql, params)

    def get_by_id(self, indicator_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve indicator by ID."""
        sql = "SELECT * FROM indicators WHERE id = ?"
        cursor = self.conn.execute(sql, (indicator_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

    def list_all(self, limit: int = 1000) -> List[Dict[str, Any]]:
        """List all indicators."""
        sql = "SELECT * FROM indicators LIMIT ?"
        cursor = self.conn.execute(sql, (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def list_by_type(self, indicator_type: str) -> List[Dict[str, Any]]:
        """List indicators by type."""
        sql = "SELECT * FROM indicators WHERE indicator_type = ? ORDER BY created_at DESC"
        cursor = self.conn.execute(sql, (indicator_type,))
        return [dict(row) for row in cursor.fetchall()]

    def list_by_source(self, source: str) -> List[Dict[str, Any]]:
        """List indicators by source."""
        sql = "SELECT * FROM indicators WHERE source = ? ORDER BY created_at DESC"
        cursor = self.conn.execute(sql, (source,))
        return [dict(row) for row in cursor.fetchall()]

    def count(self) -> int:
        """Count total indicators."""
        sql = "SELECT COUNT(*) as count FROM indicators"
        cursor = self.conn.execute(sql)
        return cursor.fetchone()['count']

    def search(self, query: str) -> List[Dict[str, Any]]:
        """Search indicators by value."""
        sql = """
        SELECT * FROM indicators
        WHERE value LIKE ? OR description LIKE ?
        ORDER BY created_at DESC
        LIMIT 100
        """
        cursor = self.conn.execute(sql, (f"%{query}%", f"%{query}%"))
        return [dict(row) for row in cursor.fetchall()]

    def count_by_type(self) -> Dict[str, int]:
        """Count indicators by type."""
        sql = """
        SELECT indicator_type, COUNT(*) as count
        FROM indicators
        GROUP BY indicator_type
        """
        cursor = self.conn.execute(sql)
        return {row["indicator_type"]: row["count"] for row in cursor.fetchall()}

    def delete_by_id(self, indicator_id: str) -> int:
        """Delete indicator by ID."""
        sql = "DELETE FROM indicators WHERE id = ?"
        cursor = self.conn.execute(sql, (indicator_id,))
        return cursor.rowcount


class VulnerabilityRepository:
    """Repository for vulnerability operations."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert(self, vulnerability: Vulnerability) -> None:
        """Insert vulnerability into database."""
        sql = """
        INSERT OR IGNORE INTO vulnerabilities
        (id, cve_id, title, description, cvss_score, severity,
         affected_product, reference_source, published_date, is_synthetic,
         provenance, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            vulnerability.id,
            vulnerability.cve_id,
            vulnerability.title,
            vulnerability.description,
            vulnerability.cvss_score,
            vulnerability.severity.value,
            vulnerability.affected_product,
            vulnerability.reference_source,
            vulnerability.published_date.isoformat() if vulnerability.published_date else None,
            1 if vulnerability.is_synthetic else 0,
            json.dumps(_serialize_for_json(vulnerability.provenance.dict())),
            vulnerability.created_at.isoformat(),
            vulnerability.updated_at.isoformat() if vulnerability.updated_at else None,
        )

        self.conn.execute(sql, params)

    def get_by_id(self, vulnerability_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve vulnerability by ID."""
        sql = "SELECT * FROM vulnerabilities WHERE id = ?"
        cursor = self.conn.execute(sql, (vulnerability_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

    def get_by_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve vulnerability by CVE ID."""
        sql = "SELECT * FROM vulnerabilities WHERE cve_id = ?"
        cursor = self.conn.execute(sql, (cve_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

    def list_all(self, limit: int = 1000) -> List[Dict[str, Any]]:
        """List all vulnerabilities."""
        sql = "SELECT * FROM vulnerabilities LIMIT ?"
        cursor = self.conn.execute(sql, (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def count(self) -> int:
        """Count total vulnerabilities."""
        sql = "SELECT COUNT(*) as count FROM vulnerabilities"
        cursor = self.conn.execute(sql)
        return cursor.fetchone()['count']

    def search(self, query: str) -> List[Dict[str, Any]]:
        """Search vulnerabilities by CVE, title or description."""
        sql = """
        SELECT * FROM vulnerabilities
        WHERE cve_id LIKE ? OR title LIKE ? OR description LIKE ?
        ORDER BY published_date DESC
        LIMIT 100
        """
        cursor = self.conn.execute(sql, (f"%{query}%", f"%{query}%", f"%{query}%"))
        return [dict(row) for row in cursor.fetchall()]

    def list_by_severity(self, severity: str) -> List[Dict[str, Any]]:
        """List vulnerabilities by severity."""
        sql = """
        SELECT * FROM vulnerabilities
        WHERE severity = ?
        ORDER BY published_date DESC
        LIMIT 1000
        """
        cursor = self.conn.execute(sql, (severity,))
        return [dict(row) for row in cursor.fetchall()]


class ObservationRepository:
    """Repository for observation operations."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert(self, observation: Observation) -> None:
        """Insert observation into database."""
        sql = """
        INSERT OR IGNORE INTO observations
        (id, timestamp, observation_type, related_indicator_ids, source,
         description, evidence_reference, details, provenance, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            observation.id,
            observation.timestamp.isoformat(),
            observation.observation_type.value,
            json.dumps(observation.related_indicator_ids) if observation.related_indicator_ids else None,
            observation.source,
            observation.description,
            observation.evidence_reference,
            json.dumps(observation.details) if observation.details else None,
            json.dumps(_serialize_for_json(observation.provenance.dict())),
            observation.created_at.isoformat(),
            observation.updated_at.isoformat() if observation.updated_at else None,
        )

        self.conn.execute(sql, params)

    def get_by_id(self, observation_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve observation by ID."""
        sql = "SELECT * FROM observations WHERE id = ?"
        cursor = self.conn.execute(sql, (observation_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

    def list_all(self, limit: int = 1000) -> List[Dict[str, Any]]:
        """List all observations."""
        sql = "SELECT * FROM observations ORDER BY timestamp DESC LIMIT ?"
        cursor = self.conn.execute(sql, (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def count(self) -> int:
        """Count total observations."""
        sql = "SELECT COUNT(*) as count FROM observations"
        cursor = self.conn.execute(sql)
        return cursor.fetchone()['count']

    def search(self, query: str) -> List[Dict[str, Any]]:
        """Search observations by description."""
        sql = """
        SELECT * FROM observations
        WHERE description LIKE ?
        ORDER BY timestamp DESC
        LIMIT 100
        """
        cursor = self.conn.execute(sql, (f"%{query}%",))
        return [dict(row) for row in cursor.fetchall()]

    def list_since(self, since_timestamp: str) -> List[Dict[str, Any]]:
        """List observations since timestamp."""
        sql = """
        SELECT * FROM observations
        WHERE timestamp >= ?
        ORDER BY timestamp DESC
        """
        cursor = self.conn.execute(sql, (since_timestamp,))
        return [dict(row) for row in cursor.fetchall()]


class ThreatRepository:
    """Repository for threat operations."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert(self, threat: Threat) -> None:
        """Insert threat into database."""
        sql = """
        INSERT OR IGNORE INTO threats
        (id, threat_name, threat_category, description, severity, confidence,
         assessment_status, related_indicators, evidence_references, mitre_mappings,
         analyst_notes, provenance, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            threat.id,
            threat.threat_name,
            threat.threat_category.value,
            threat.description,
            threat.severity.value,
            threat.confidence,
            threat.assessment_status.value,
            json.dumps(threat.related_indicators) if threat.related_indicators else None,
            json.dumps(threat.evidence_references) if threat.evidence_references else None,
            json.dumps(_serialize_for_json([m.dict() for m in threat.mitre_mappings])) if threat.mitre_mappings else None,
            threat.analyst_notes,
            json.dumps(_serialize_for_json(threat.provenance.dict())),
            threat.created_at.isoformat(),
            threat.updated_at.isoformat() if threat.updated_at else None,
        )

        self.conn.execute(sql, params)

    def get_by_id(self, threat_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve threat by ID."""
        sql = "SELECT * FROM threats WHERE id = ?"
        cursor = self.conn.execute(sql, (threat_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

    def list_all(self, limit: int = 1000) -> List[Dict[str, Any]]:
        """List all threats."""
        sql = "SELECT * FROM threats ORDER BY created_at DESC LIMIT ?"
        cursor = self.conn.execute(sql, (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def count(self) -> int:
        """Count total threats."""
        sql = "SELECT COUNT(*) as count FROM threats"
        cursor = self.conn.execute(sql)
        return cursor.fetchone()['count']

    def search(self, query: str) -> List[Dict[str, Any]]:
        """Search threats by name or description."""
        sql = """
        SELECT * FROM threats
        WHERE threat_name LIKE ? OR description LIKE ?
        ORDER BY created_at DESC
        LIMIT 100
        """
        cursor = self.conn.execute(sql, (f"%{query}%", f"%{query}%"))
        return [dict(row) for row in cursor.fetchall()]

    def list_by_category(self, category: str) -> List[Dict[str, Any]]:
        """List threats by category."""
        sql = """
        SELECT * FROM threats
        WHERE threat_category = ?
        ORDER BY created_at DESC
        LIMIT 1000
        """
        cursor = self.conn.execute(sql, (category,))
        return [dict(row) for row in cursor.fetchall()]

    def list_by_severity(self, severity: str) -> List[Dict[str, Any]]:
        """List threats by severity."""
        sql = """
        SELECT * FROM threats
        WHERE severity = ?
        ORDER BY created_at DESC
        LIMIT 1000
        """
        cursor = self.conn.execute(sql, (severity,))
        return [dict(row) for row in cursor.fetchall()]

    def count_by_category(self) -> Dict[str, int]:
        """Count threats by category."""
        sql = """
        SELECT threat_category, COUNT(*) as count
        FROM threats
        GROUP BY threat_category
        """
        cursor = self.conn.execute(sql)
        return {row["threat_category"]: row["count"] for row in cursor.fetchall()}

    def count_by_severity(self) -> Dict[str, int]:
        """Count threats by severity."""
        sql = """
        SELECT severity, COUNT(*) as count
        FROM threats
        GROUP BY severity
        """
        cursor = self.conn.execute(sql)
        return {row["severity"]: row["count"] for row in cursor.fetchall()}

    def list_since(self, since_timestamp: str) -> List[Dict[str, Any]]:
        """List threats since timestamp."""
        sql = """
        SELECT * FROM threats
        WHERE created_at >= ?
        ORDER BY created_at DESC
        """
        cursor = self.conn.execute(sql, (since_timestamp,))
        return [dict(row) for row in cursor.fetchall()]


class AlertRepository:
    """Repository for alert operations."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert(self, alert: Alert) -> None:
        """Insert alert into database."""
        sql = """
        INSERT OR IGNORE INTO alerts
        (id, alert_title, description, severity, alert_status,
         related_observation_ids, related_indicator_ids, detection_time,
         source, assignee, provenance, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            alert.id,
            alert.alert_title,
            alert.description,
            alert.severity.value,
            alert.alert_status.value,
            json.dumps(alert.related_observation_ids) if alert.related_observation_ids else None,
            json.dumps(alert.related_indicator_ids) if alert.related_indicator_ids else None,
            alert.detection_time.isoformat(),
            alert.source,
            alert.assignee,
            json.dumps(_serialize_for_json(alert.provenance.dict())),
            alert.created_at.isoformat(),
            alert.updated_at.isoformat() if alert.updated_at else None,
        )

        self.conn.execute(sql, params)

    def get_by_id(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve alert by ID."""
        sql = "SELECT * FROM alerts WHERE id = ?"
        cursor = self.conn.execute(sql, (alert_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

    def list_all(self, limit: int = 1000) -> List[Dict[str, Any]]:
        """List all alerts."""
        sql = "SELECT * FROM alerts ORDER BY detection_time DESC LIMIT ?"
        cursor = self.conn.execute(sql, (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def count(self) -> int:
        """Count total alerts."""
        sql = "SELECT COUNT(*) as count FROM alerts"
        cursor = self.conn.execute(sql)
        return cursor.fetchone()['count']

    def list_by_status(self, status: str) -> List[Dict[str, Any]]:
        """List alerts by status."""
        sql = """
        SELECT * FROM alerts
        WHERE alert_status = ?
        ORDER BY detection_time DESC
        LIMIT 1000
        """
        cursor = self.conn.execute(sql, (status,))
        return [dict(row) for row in cursor.fetchall()]

    def list_by_severity(self, severity: str) -> List[Dict[str, Any]]:
        """List alerts by severity."""
        sql = """
        SELECT * FROM alerts
        WHERE severity = ?
        ORDER BY detection_time DESC
        LIMIT 1000
        """
        cursor = self.conn.execute(sql, (severity,))
        return [dict(row) for row in cursor.fetchall()]

    def list_recent(self, limit: int = 10) -> List[Dict[str, Any]]:
        """List recent alerts."""
        sql = """
        SELECT * FROM alerts
        ORDER BY detection_time DESC
        LIMIT ?
        """
        cursor = self.conn.execute(sql, (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def count_by_status(self) -> Dict[str, int]:
        """Count alerts by status."""
        sql = """
        SELECT alert_status, COUNT(*) as count
        FROM alerts
        GROUP BY alert_status
        """
        cursor = self.conn.execute(sql)
        return {row["alert_status"]: row["count"] for row in cursor.fetchall()}

    def count_by_severity(self) -> Dict[str, int]:
        """Count alerts by severity."""
        sql = """
        SELECT severity, COUNT(*) as count
        FROM alerts
        GROUP BY severity
        """
        cursor = self.conn.execute(sql)
        return {row["severity"]: row["count"] for row in cursor.fetchall()}

    def update_status(self, alert_id: str, new_status: str) -> bool:
        """Update alert status."""
        sql = """
        UPDATE alerts
        SET alert_status = ?, updated_at = ?
        WHERE id = ?
        """
        try:
            self.conn.execute(sql, (new_status, datetime.utcnow().isoformat(), alert_id))
            return True
        except Exception:
            return False


class IncidentRepository:
    """Repository for incident operations."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert(self, incident: Incident) -> None:
        """Insert incident into database."""
        sql = """
        INSERT OR IGNORE INTO incidents
        (id, incident_title, description, status, severity, start_time,
         end_time, related_alerts, assigned_to, provenance, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            incident.id,
            incident.incident_title,
            incident.description,
            incident.status.value,
            incident.severity.value,
            incident.start_time.isoformat(),
            incident.end_time.isoformat() if incident.end_time else None,
            json.dumps(incident.related_alerts) if hasattr(incident, 'related_alerts') else None,
            incident.assigned_to,
            json.dumps(_serialize_for_json(incident.provenance.dict())),
            incident.created_at.isoformat(),
            incident.updated_at.isoformat() if incident.updated_at else None,
        )

        self.conn.execute(sql, params)

    def get_by_id(self, incident_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve incident by ID."""
        sql = "SELECT * FROM incidents WHERE id = ?"
        cursor = self.conn.execute(sql, (incident_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

    def list_all(self, limit: int = 1000) -> List[Dict[str, Any]]:
        """List all incidents."""
        sql = "SELECT * FROM incidents ORDER BY start_time DESC LIMIT ?"
        cursor = self.conn.execute(sql, (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def count(self) -> int:
        """Count total incidents."""
        sql = "SELECT COUNT(*) as count FROM incidents"
        cursor = self.conn.execute(sql)
        return cursor.fetchone()['count']

    def list_investigations(self, limit: int = 100) -> List[Dict[str, Any]]:
        """List incidents (aliased as investigations for dashboard)."""
        sql = """
        SELECT * FROM incidents
        ORDER BY start_time DESC
        LIMIT ?
        """
        cursor = self.conn.execute(sql, (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def count_by_status(self) -> Dict[str, int]:
        """Count incidents by status."""
        sql = """
        SELECT status, COUNT(*) as count
        FROM incidents
        GROUP BY status
        """
        cursor = self.conn.execute(sql)
        return {row["status"]: row["count"] for row in cursor.fetchall()}

    def count(self) -> int:
        """Count total incidents."""
        sql = "SELECT COUNT(*) as count FROM incidents"
        cursor = self.conn.execute(sql)
        result = cursor.fetchone()
        return result["count"] if result else 0


class AssetRepository:
    """Repository for asset operations."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert(self, asset: Asset) -> None:
        """Insert asset into database."""
        sql = """
        INSERT OR IGNORE INTO assets
        (id, asset_name, asset_type, environment, criticality,
         description, owner_team, tags, provenance, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            asset.id,
            asset.asset_name,
            asset.asset_type,
            asset.environment,
            asset.criticality,
            asset.description,
            asset.owner_team,
            json.dumps(asset.tags) if asset.tags else None,
            json.dumps(_serialize_for_json(asset.provenance.dict())),
            asset.created_at.isoformat(),
            asset.updated_at.isoformat() if asset.updated_at else None,
        )

        self.conn.execute(sql, params)

    def get_by_id(self, asset_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve asset by ID."""
        sql = "SELECT * FROM assets WHERE id = ?"
        cursor = self.conn.execute(sql, (asset_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

    def list_all(self, limit: int = 1000) -> List[Dict[str, Any]]:
        """List all assets."""
        sql = "SELECT * FROM assets ORDER BY asset_name LIMIT ?"
        cursor = self.conn.execute(sql, (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def count(self) -> int:
        """Count total assets."""
        sql = "SELECT COUNT(*) as count FROM assets"
        cursor = self.conn.execute(sql)
        return cursor.fetchone()['count']

    def search(self, query: str) -> List[Dict[str, Any]]:
        """Search assets by name."""
        sql = """
        SELECT * FROM assets
        WHERE asset_name LIKE ? OR description LIKE ?
        ORDER BY asset_name
        LIMIT 100
        """
        cursor = self.conn.execute(sql, (f"%{query}%", f"%{query}%"))
        return [dict(row) for row in cursor.fetchall()]
