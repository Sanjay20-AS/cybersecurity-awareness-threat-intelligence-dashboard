"""
Repository for SOC investigation and correlation engine data persistence (Phase 5).

Stores and retrieves correlations, detections, investigations, evidence, and MITRE mappings.
"""

import json
from datetime import datetime
from typing import Optional, List, Dict, Any

from database.connection import DatabaseConnection
from soc.correlation import CorrelationResult
from soc.detection import DetectionResult
from soc.investigation import InvestigationContext
from soc.mitre_mapper import MitreMapping


def _serialize_for_json(obj: Any) -> Any:
    """Convert non-JSON-serializable objects to JSON-safe types."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    elif isinstance(obj, dict):
        return {key: _serialize_for_json(value) for key, value in obj.items()}
    elif isinstance(obj, (list, tuple)):
        return [_serialize_for_json(item) for item in obj]
    elif isinstance(obj, set):
        return list(obj)
    else:
        return obj


class CorrelationRepository:
    """Repository for correlation results persistence."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert_correlation(self, correlation: CorrelationResult) -> None:
        """Insert a correlation result."""
        sql = """
        INSERT OR REPLACE INTO correlations
        (correlation_id, signal_type, source_records, record_types, confidence,
         severity, supporting_evidence, entity_ids, time_window_hours,
         correlation_signature, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            correlation.correlation_id,
            correlation.signal_type.value,
            json.dumps(list(correlation.source_records)),
            json.dumps(correlation.record_types),
            correlation.confidence,
            correlation.severity or "MEDIUM",
            json.dumps(_serialize_for_json(correlation.supporting_evidence)),
            json.dumps(list(correlation.entity_ids)),
            correlation.time_window_hours,
            correlation.correlation_signature,
            datetime.utcnow().isoformat(),
        )

        self.conn.execute(sql, params)

    def get_correlation(self, correlation_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a correlation by ID."""
        sql = "SELECT * FROM correlations WHERE correlation_id = ?"
        cursor = self.conn.execute(sql, (correlation_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

    def get_correlations_by_signal_type(
        self,
        signal_type: str,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Retrieve correlations by signal type."""
        sql = """
        SELECT * FROM correlations
        WHERE signal_type = ?
        ORDER BY created_at DESC
        LIMIT ?
        """
        cursor = self.conn.execute(sql, (signal_type, limit))
        return [dict(row) for row in cursor.fetchall()]

    def get_correlations_by_entity(
        self,
        entity_id: str,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Retrieve correlations involving a specific entity."""
        sql = """
        SELECT * FROM correlations
        WHERE entity_ids LIKE ?
        ORDER BY created_at DESC
        LIMIT ?
        """
        cursor = self.conn.execute(sql, (f"%{entity_id}%", limit))
        return [dict(row) for row in cursor.fetchall()]

    def list_correlations(
        self,
        limit: int = 1000,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """List all correlations with pagination."""
        sql = """
        SELECT * FROM correlations
        ORDER BY created_at DESC
        LIMIT ? OFFSET ?
        """
        cursor = self.conn.execute(sql, (limit, offset))
        return [dict(row) for row in cursor.fetchall()]

    def count_correlations(
        self,
        signal_type: Optional[str] = None,
    ) -> int:
        """Count correlations with optional filtering."""
        sql = "SELECT COUNT(*) as count FROM correlations WHERE 1=1"
        params: tuple = ()

        if signal_type:
            sql += " AND signal_type = ?"
            params += (signal_type,)

        cursor = self.conn.execute(sql, params)
        return cursor.fetchone()["count"]


class DetectionRepository:
    """Repository for detection engine results persistence."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert_detection(self, detection: DetectionResult) -> None:
        """Insert a detection result."""
        sql = """
        INSERT OR REPLACE INTO detections
        (detection_id, rule_type, rule_name, matched_records, record_types,
         confidence, severity, evidence_description, supporting_evidence,
         entity_ids, detection_time, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            detection.detection_id,
            detection.rule_type.value,
            detection.rule_name,
            json.dumps(list(detection.matched_records)),
            json.dumps(detection.record_types),
            detection.confidence,
            detection.severity,
            detection.evidence_description,
            json.dumps(_serialize_for_json(detection.supporting_evidence)),
            json.dumps(list(detection.entity_ids)),
            detection.detection_time.isoformat(),
            datetime.utcnow().isoformat(),
        )

        self.conn.execute(sql, params)

    def get_detection(self, detection_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a detection by ID."""
        sql = "SELECT * FROM detections WHERE detection_id = ?"
        cursor = self.conn.execute(sql, (detection_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

    def get_detections_by_rule(
        self,
        rule_type: str,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Retrieve detections by rule type."""
        sql = """
        SELECT * FROM detections
        WHERE rule_type = ?
        ORDER BY detection_time DESC
        LIMIT ?
        """
        cursor = self.conn.execute(sql, (rule_type, limit))
        return [dict(row) for row in cursor.fetchall()]

    def get_detections_by_severity(
        self,
        severity: str,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Retrieve detections by severity."""
        sql = """
        SELECT * FROM detections
        WHERE severity = ?
        ORDER BY detection_time DESC
        LIMIT ?
        """
        cursor = self.conn.execute(sql, (severity, limit))
        return [dict(row) for row in cursor.fetchall()]

    def list_detections(
        self,
        limit: int = 1000,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """List all detections with pagination."""
        sql = """
        SELECT * FROM detections
        ORDER BY detection_time DESC
        LIMIT ? OFFSET ?
        """
        cursor = self.conn.execute(sql, (limit, offset))
        return [dict(row) for row in cursor.fetchall()]

    def count_detections(
        self,
        rule_type: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> int:
        """Count detections with optional filtering."""
        sql = "SELECT COUNT(*) as count FROM detections WHERE 1=1"
        params: tuple = ()

        if rule_type:
            sql += " AND rule_type = ?"
            params += (rule_type,)

        if severity:
            sql += " AND severity = ?"
            params += (severity,)

        cursor = self.conn.execute(sql, params)
        return cursor.fetchone()["count"]


class InvestigationRepository:
    """Repository for investigation and incident workflow persistence."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert_investigation(self, investigation: InvestigationContext) -> None:
        """Insert an investigation."""
        sql = """
        INSERT OR REPLACE INTO investigations
        (investigation_id, incident_id, incident_title, incident_description,
         status, severity, created_from_alert_ids, created_by, assigned_to,
         investigation_start_time, investigation_close_time, investigation_status,
         created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            investigation.investigation_id,
            investigation.incident_id,
            investigation.incident_title,
            investigation.incident_description,
            investigation.status.value,
            investigation.severity,
            json.dumps(investigation.created_from_alert_ids),
            investigation.created_by,
            investigation.assigned_to,
            investigation.investigation_start_time.isoformat(),
            investigation.investigation_close_time.isoformat() if investigation.investigation_close_time else None,
            investigation.investigation_status.value,
            datetime.utcnow().isoformat(),
        )

        self.conn.execute(sql, params)

    def get_investigation(self, investigation_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve an investigation by ID."""
        sql = "SELECT * FROM investigations WHERE investigation_id = ?"
        cursor = self.conn.execute(sql, (investigation_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

    def get_investigations_by_incident(
        self,
        incident_id: str,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Retrieve investigations for a specific incident."""
        sql = """
        SELECT * FROM investigations
        WHERE incident_id = ?
        ORDER BY created_at DESC
        LIMIT ?
        """
        cursor = self.conn.execute(sql, (incident_id, limit))
        return [dict(row) for row in cursor.fetchall()]

    def get_investigations_by_status(
        self,
        status: str,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Retrieve investigations by status."""
        sql = """
        SELECT * FROM investigations
        WHERE investigation_status = ?
        ORDER BY created_at DESC
        LIMIT ?
        """
        cursor = self.conn.execute(sql, (status, limit))
        return [dict(row) for row in cursor.fetchall()]

    def update_investigation_status(
        self,
        investigation_id: str,
        status: str,
    ) -> None:
        """Update investigation status."""
        sql = """
        UPDATE investigations
        SET investigation_status = ?, updated_at = ?
        WHERE investigation_id = ?
        """
        self.conn.execute(sql, (status, datetime.utcnow().isoformat(), investigation_id))

    def close_investigation(
        self,
        investigation_id: str,
    ) -> None:
        """Close an investigation."""
        sql = """
        UPDATE investigations
        SET investigation_status = 'CLOSED',
            investigation_close_time = ?,
            updated_at = ?
        WHERE investigation_id = ?
        """
        self.conn.execute(
            sql,
            (datetime.utcnow().isoformat(), datetime.utcnow().isoformat(), investigation_id),
        )

    def list_investigations(
        self,
        limit: int = 1000,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """List all investigations with pagination."""
        sql = """
        SELECT * FROM investigations
        ORDER BY created_at DESC
        LIMIT ? OFFSET ?
        """
        cursor = self.conn.execute(sql, (limit, offset))
        return [dict(row) for row in cursor.fetchall()]

    def count_investigations(
        self,
        status: Optional[str] = None,
    ) -> int:
        """Count investigations with optional filtering."""
        sql = "SELECT COUNT(*) as count FROM investigations WHERE 1=1"
        params: tuple = ()

        if status:
            sql += " AND investigation_status = ?"
            params += (status,)

        cursor = self.conn.execute(sql, params)
        return cursor.fetchone()["count"]

    def count(self) -> int:
        """Count total investigations (alias for count_investigations)."""
        return self.count_investigations()

    def count_by_status(self) -> Dict[str, int]:
        """Count investigations by status."""
        sql = """
        SELECT investigation_status, COUNT(*) as count
        FROM investigations
        GROUP BY investigation_status
        """
        cursor = self.conn.execute(sql)
        return {row["investigation_status"]: row["count"] for row in cursor.fetchall()}


class InvestigationEvidenceRepository:
    """Repository for investigation evidence tracking."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert_evidence(
        self,
        investigation_id: str,
        evidence_type: str,
        entity_id: str,
        entity_type: str,
        entity_description: str,
        confidence: Optional[float] = None,
        notes: Optional[str] = None,
    ) -> str:
        """Insert evidence into investigation."""
        evidence_id = f"EVD-{investigation_id}-{entity_id}-{datetime.utcnow().timestamp()}"
        sql = """
        INSERT INTO investigation_evidence
        (evidence_id, investigation_id, evidence_type, entity_id, entity_type,
         entity_description, confidence, notes, added_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            evidence_id,
            investigation_id,
            evidence_type,
            entity_id,
            entity_type,
            entity_description,
            confidence,
            notes,
            datetime.utcnow().isoformat(),
            datetime.utcnow().isoformat(),
        )

        self.conn.execute(sql, params)
        return evidence_id

    def get_evidence_for_investigation(
        self,
        investigation_id: str,
        limit: int = 500,
    ) -> List[Dict[str, Any]]:
        """Retrieve all evidence for an investigation."""
        sql = """
        SELECT * FROM investigation_evidence
        WHERE investigation_id = ?
        ORDER BY added_at DESC
        LIMIT ?
        """
        cursor = self.conn.execute(sql, (investigation_id, limit))
        return [dict(row) for row in cursor.fetchall()]

    def count_evidence(self, investigation_id: str) -> int:
        """Count evidence for investigation."""
        sql = "SELECT COUNT(*) as count FROM investigation_evidence WHERE investigation_id = ?"
        cursor = self.conn.execute(sql, (investigation_id,))
        return cursor.fetchone()["count"]


class AnalystNoteRepository:
    """Repository for analyst notes on investigations."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert_note(
        self,
        investigation_id: str,
        analyst_name: str,
        note_text: str,
        note_type: Optional[str] = None,
    ) -> str:
        """Insert an analyst note."""
        note_id = f"NOTE-{investigation_id}-{datetime.utcnow().timestamp()}"
        sql = """
        INSERT INTO analyst_notes
        (note_id, investigation_id, analyst_name, note_text, note_type, timestamp, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            note_id,
            investigation_id,
            analyst_name,
            note_text,
            note_type,
            datetime.utcnow().isoformat(),
            datetime.utcnow().isoformat(),
        )

        self.conn.execute(sql, params)
        return note_id

    def get_notes_for_investigation(
        self,
        investigation_id: str,
        limit: int = 500,
    ) -> List[Dict[str, Any]]:
        """Retrieve all notes for an investigation."""
        sql = """
        SELECT * FROM analyst_notes
        WHERE investigation_id = ?
        ORDER BY timestamp DESC
        LIMIT ?
        """
        cursor = self.conn.execute(sql, (investigation_id, limit))
        return [dict(row) for row in cursor.fetchall()]

    def count_notes(self, investigation_id: str) -> int:
        """Count notes for investigation."""
        sql = "SELECT COUNT(*) as count FROM analyst_notes WHERE investigation_id = ?"
        cursor = self.conn.execute(sql, (investigation_id,))
        return cursor.fetchone()["count"]


class MitreMappingRepository:
    """Repository for MITRE ATT&CK mappings."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert_mapping(self, mapping: MitreMapping, investigation_id: str) -> None:
        """Insert a MITRE mapping."""
        sql = """
        INSERT OR REPLACE INTO mitre_mappings
        (mapping_id, investigation_id, mitre_technique_id, mitre_technique_name,
         tactic, evidence_summary, mapping_status, analyst_notes,
         confidence_score, mapped_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            mapping.mapping_id,
            investigation_id,
            mapping.mitre_technique.technique_id,
            mapping.mitre_technique.technique_name,
            mapping.mitre_technique.tactic,
            mapping.evidence_summary,
            mapping.mapping_status.value,
            mapping.analyst_notes,
            mapping.confidence_score,
            mapping.mapped_at.isoformat(),
            datetime.utcnow().isoformat(),
        )

        self.conn.execute(sql, params)

    def get_mapping(self, mapping_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a MITRE mapping by ID."""
        sql = "SELECT * FROM mitre_mappings WHERE mapping_id = ?"
        cursor = self.conn.execute(sql, (mapping_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

    def get_mappings_for_investigation(
        self,
        investigation_id: str,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Retrieve all MITRE mappings for an investigation."""
        sql = """
        SELECT * FROM mitre_mappings
        WHERE investigation_id = ?
        ORDER BY mapped_at DESC
        LIMIT ?
        """
        cursor = self.conn.execute(sql, (investigation_id, limit))
        return [dict(row) for row in cursor.fetchall()]

    def get_mappings_by_status(
        self,
        status: str,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Retrieve MITRE mappings by status."""
        sql = """
        SELECT * FROM mitre_mappings
        WHERE mapping_status = ?
        ORDER BY mapped_at DESC
        LIMIT ?
        """
        cursor = self.conn.execute(sql, (status, limit))
        return [dict(row) for row in cursor.fetchall()]

    def update_mapping_review(
        self,
        mapping_id: str,
        status: str,
        analyst_name: str,
        analyst_notes: Optional[str] = None,
    ) -> None:
        """Update a mapping review status."""
        sql = """
        UPDATE mitre_mappings
        SET mapping_status = ?, reviewed_by = ?, reviewed_at = ?,
            analyst_notes = ?, updated_at = ?
        WHERE mapping_id = ?
        """
        self.conn.execute(
            sql,
            (
                status,
                analyst_name,
                datetime.utcnow().isoformat(),
                analyst_notes,
                datetime.utcnow().isoformat(),
                mapping_id,
            ),
        )

    def count_mappings(
        self,
        investigation_id: Optional[str] = None,
        status: Optional[str] = None,
    ) -> int:
        """Count MITRE mappings with optional filtering."""
        sql = "SELECT COUNT(*) as count FROM mitre_mappings WHERE 1=1"
        params: tuple = ()

        if investigation_id:
            sql += " AND investigation_id = ?"
            params += (investigation_id,)

        if status:
            sql += " AND mapping_status = ?"
            params += (status,)

        cursor = self.conn.execute(sql, params)
        return cursor.fetchone()["count"]

    def list_mappings(self, limit: int = 100) -> List[Dict[str, Any]]:
        """List all MITRE mappings."""
        sql = """
        SELECT * FROM mitre_mappings
        ORDER BY mapped_at DESC
        LIMIT ?
        """
        cursor = self.conn.execute(sql, (limit,))
        return [dict(row) for row in cursor.fetchall()]
