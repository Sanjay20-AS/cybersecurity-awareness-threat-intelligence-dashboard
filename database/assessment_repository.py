"""
Repository for threat intelligence assessments.

Stores and retrieves risk assessments, severity assessments,
classifications, and vulnerability analyses.
"""

import json
from datetime import datetime
from typing import Optional, List, Dict, Any

from database.connection import DatabaseConnection
from intelligence.results import RiskAssessment, ClassificationResult, SeverityResult, VulnerabilityAssessmentResult


def _serialize_for_json(obj: Any) -> Any:
    """Convert datetime objects to ISO format strings for JSON serialization."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    elif isinstance(obj, dict):
        return {key: _serialize_for_json(value) for key, value in obj.items()}
    elif isinstance(obj, (list, tuple)):
        return [_serialize_for_json(item) for item in obj]
    else:
        return obj


class AssessmentRepository:
    """Repository for assessment persistence."""

    def __init__(self, conn: DatabaseConnection):
        """Initialize repository."""
        self.conn = conn

    def insert_risk_assessment(self, assessment: RiskAssessment) -> None:
        """Insert a risk assessment."""
        sql = """
        INSERT OR REPLACE INTO assessments
        (assessment_id, entity_type, entity_id, entity_description, assessment_type,
         severity_score, confidence_score, exposure_score, asset_criticality_score,
         risk_score, risk_level, is_complete, missing_factors,
         rationale, assessment_status, assessed_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            assessment.assessment_id,
            assessment.entity_type,
            assessment.entity_id,
            assessment.entity_description,
            "RISK",
            assessment.severity_score,
            assessment.confidence_score,
            assessment.exposure_score,
            assessment.asset_criticality_score,
            assessment.risk_score,
            assessment.risk_level,
            1 if assessment.is_complete else 0,
            json.dumps(assessment.missing_factors),
            assessment.rationale,
            "PROVISIONAL" if not assessment.is_complete else "COMPLETE",
            assessment.assessed_at.isoformat(),
            datetime.utcnow().isoformat(),
        )

        self.conn.execute(sql, params)

    def insert_classification(self, classification: ClassificationResult) -> None:
        """Insert a classification result."""
        sql = """
        INSERT OR REPLACE INTO assessments
        (assessment_id, entity_type, entity_id, entity_description, assessment_type,
         classifications, primary_classification, classification_confidence,
         severity_score, rationale, supporting_evidence, assessment_status, assessed_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        classifications = [c.value for c in classification.classifications]

        params = (
            f"CLASSIFICATION-{classification.indicator_id}-{classification.assessed_at.timestamp()}",
            "INDICATOR",
            classification.indicator_id,
            f"{classification.indicator_type.value}: {classification.indicator_value}",
            "CLASSIFICATION",
            json.dumps(classifications),
            classification.primary_classification.value if classification.primary_classification else None,
            classification.confidence,
            0.0,  # severity_score placeholder (not applicable for classification)
            classification.rationale,
            json.dumps(_serialize_for_json(classification.supporting_evidence[:5])),
            "INSUFFICIENT_EVIDENCE" if classification.insufficient_evidence else "COMPLETE",
            classification.assessed_at.isoformat(),
            datetime.utcnow().isoformat(),
        )

        self.conn.execute(sql, params)

    def insert_severity_assessment(self, severity: SeverityResult) -> None:
        """Insert a severity assessment."""
        sql = """
        INSERT OR REPLACE INTO assessments
        (assessment_id, entity_type, entity_id, entity_description, assessment_type,
         severity, severity_score, confidence_score,
         rationale, assessment_status, assessed_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        params = (
            f"SEVERITY-{severity.indicator_id}-{severity.assessed_at.timestamp()}",
            "INDICATOR",
            severity.indicator_id,
            f"{severity.indicator_type.value}: {severity.indicator_value}" if severity.indicator_type else severity.indicator_value,
            "SEVERITY",
            severity.severity.value if severity.severity else None,
            severity.severity_score,
            severity.confidence,
            severity.rationale,
            "PROVISIONAL" if severity.is_provisional else "COMPLETE",
            severity.assessed_at.isoformat(),
            datetime.utcnow().isoformat(),
        )

        self.conn.execute(sql, params)

    def insert_vulnerability_assessment(self, vuln: VulnerabilityAssessmentResult) -> None:
        """Insert a vulnerability assessment."""
        sql = """
        INSERT OR REPLACE INTO assessments
        (assessment_id, entity_type, entity_id, entity_description, assessment_type,
         severity, severity_score, rationale,
         supporting_evidence, assessment_status, assessed_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        evidence = [
            f"CVE: {vuln.cve_id}",
            f"Title: {vuln.title}",
            f"CVSS: {vuln.cvss_score}",
            f"Exploitable: {vuln.exploitability_assessment}",
        ]

        params = (
            f"VULNERABILITY-{vuln.cve_id}-{vuln.assessed_at.timestamp()}",
            "VULNERABILITY",
            vuln.vulnerability_id,
            f"{vuln.cve_id}: {vuln.title}",
            "VULNERABILITY_ANALYSIS",
            vuln.severity.value if vuln.severity else None,
            vuln.severity_score,
            vuln.rationale,
            json.dumps(evidence),
            "PROVISIONAL" if vuln.is_provisional else "COMPLETE",
            vuln.assessed_at.isoformat(),
            datetime.utcnow().isoformat(),
        )

        self.conn.execute(sql, params)

    def get_risk_assessments(
        self,
        entity_type: Optional[str] = None,
        entity_id: Optional[str] = None,
        min_risk_level: Optional[str] = None,
        limit: int = 1000,
    ) -> List[Dict[str, Any]]:
        """Retrieve risk assessments with optional filtering."""
        sql = "SELECT * FROM assessments WHERE assessment_type = 'RISK'"

        params: tuple = ()

        if entity_type:
            sql += " AND entity_type = ?"
            params += (entity_type,)

        if entity_id:
            sql += " AND entity_id = ?"
            params += (entity_id,)

        sql += " ORDER BY assessed_at DESC LIMIT ?"
        params += (limit,)

        cursor = self.conn.execute(sql, params)
        return [dict(row) for row in cursor.fetchall()]

    def get_assessments_by_entity(
        self,
        entity_type: str,
        entity_id: str,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Retrieve all assessments for a specific entity."""
        sql = """
        SELECT * FROM assessments
        WHERE entity_type = ? AND entity_id = ?
        ORDER BY assessed_at DESC
        LIMIT ?
        """

        cursor = self.conn.execute(sql, (entity_type, entity_id, limit))
        return [dict(row) for row in cursor.fetchall()]

    def get_latest_assessment(
        self,
        entity_type: str,
        entity_id: str,
        assessment_type: str,
    ) -> Optional[Dict[str, Any]]:
        """Retrieve the latest assessment for an entity."""
        sql = """
        SELECT * FROM assessments
        WHERE entity_type = ? AND entity_id = ? AND assessment_type = ?
        ORDER BY assessed_at DESC
        LIMIT 1
        """

        cursor = self.conn.execute(sql, (entity_type, entity_id, assessment_type))
        row = cursor.fetchone()
        return dict(row) if row else None

    def count_assessments(
        self,
        assessment_type: Optional[str] = None,
        risk_level: Optional[str] = None,
    ) -> int:
        """Count assessments with optional filtering."""
        sql = "SELECT COUNT(*) as count FROM assessments WHERE 1=1"
        params: tuple = ()

        if assessment_type:
            sql += " AND assessment_type = ?"
            params += (assessment_type,)

        if risk_level:
            sql += " AND risk_level = ?"
            params += (risk_level,)

        cursor = self.conn.execute(sql, params)
        return cursor.fetchone()["count"]

    def count_by_risk_level(self) -> Dict[str, int]:
        """Count risk assessments by risk level."""
        sql = """
        SELECT risk_level, COUNT(*) as count
        FROM assessments
        WHERE assessment_type = 'RISK' AND risk_level IS NOT NULL
        GROUP BY risk_level
        """

        cursor = self.conn.execute(sql)
        return {row["risk_level"]: row["count"] for row in cursor.fetchall()}

    def delete_old_assessments(self, days_old: int = 30) -> int:
        """Delete assessments older than specified days."""
        sql = """
        DELETE FROM assessments
        WHERE datetime(assessed_at) < datetime('now', '-' || ? || ' days')
        """

        cursor = self.conn.execute(sql, (days_old,))
        return cursor.rowcount
