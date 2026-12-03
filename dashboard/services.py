"""
Dashboard service layer for data retrieval and calculations.

Provides unified interface to database repositories and backend engines.
Handles empty database gracefully and validates data before display.
"""

import logging
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta
import json

from database.connection import DatabaseConnection, get_connection
from database import (
    CorrelationRepository,
    DetectionRepository,
    InvestigationRepository,
    InvestigationEvidenceRepository,
    AnalystNoteRepository,
    MitreMappingRepository,
)
from database.repositories import (
    IndicatorRepository,
    VulnerabilityRepository,
    ObservationRepository,
    ThreatRepository,
    AlertRepository,
    IncidentRepository,
    AssetRepository,
)
from database.assessment_repository import AssessmentRepository

# Configure logger
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


class DashboardService:
    """Unified service for dashboard data retrieval."""

    def __init__(self, conn: Optional[DatabaseConnection] = None):
        """Initialize dashboard service with database connection."""
        self.conn = conn or get_connection()
        
        # Initialize repositories
        self.indicators = IndicatorRepository(self.conn)
        self.vulnerabilities = VulnerabilityRepository(self.conn)
        self.observations = ObservationRepository(self.conn)
        self.threats = ThreatRepository(self.conn)
        self.alerts = AlertRepository(self.conn)
        self.incidents = IncidentRepository(self.conn)
        self.assets = AssetRepository(self.conn)
        self.assessments = AssessmentRepository(self.conn)
        
        # SOC repositories
        self.correlations = CorrelationRepository(self.conn)
        self.detections = DetectionRepository(self.conn)
        self.investigations = InvestigationRepository(self.conn)
        self.investigation_evidence = InvestigationEvidenceRepository(self.conn)
        self.analyst_notes = AnalystNoteRepository(self.conn)
        self.mitre_mappings = MitreMappingRepository(self.conn)

    # ===== Executive Overview Metrics =====

    def get_executive_metrics(self) -> Dict[str, Any]:
        """
        Get executive overview metrics from actual database.
        
        Returns:
            Dict with counts and distributions
        """
        return {
            "total_indicators": self.indicators.count(),
            "total_threats": self.threats.count(),
            "total_alerts": self.alerts.count(),
            "total_investigations": self.investigations.count(),
            "total_assets": self.assets.count(),
            "total_vulnerabilities": self.vulnerabilities.count(),
            "total_observations": self.observations.count(),
        }

    def get_alert_distribution(self) -> Dict[str, int]:
        """Get alert distribution by status."""
        try:
            return self.alerts.count_by_status()
        except Exception as e:
            logger.warning(f"Failed to retrieve alert distribution: {type(e).__name__}")
            return {}

    def get_investigation_distribution(self) -> Dict[str, int]:
        """Get investigation distribution by status."""
        try:
            return self.investigations.count_by_status()
        except Exception as e:
            logger.warning(f"Failed to retrieve investigation distribution: {type(e).__name__}")
            return {}

    def get_risk_distribution(self) -> Dict[str, int]:
        """Get risk assessment distribution by risk level."""
        try:
            return self.assessments.count_by_risk_level()
        except Exception as e:
            logger.warning(f"Failed to retrieve risk distribution: {type(e).__name__}")
            return {}

    def get_severity_distribution(self) -> Dict[str, int]:
        """Get severity distribution across alerts and threats."""
        try:
            alert_sevs = self.alerts.count_by_severity()
            threat_sevs = self.threats.count_by_severity()
            
            # Combine distributions
            combined = {}
            for sev, count in alert_sevs.items():
                combined[sev] = combined.get(sev, 0) + count
            for sev, count in threat_sevs.items():
                combined[sev] = combined.get(sev, 0) + count
            
            return combined
        except Exception as e:
            logger.warning(f"Failed to retrieve severity distribution: {type(e).__name__}")
            return {}

    def get_recent_alerts(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Get recent alerts."""
        try:
            return self.alerts.list_recent(limit=limit)
        except Exception as e:
            logger.warning(f"Failed to retrieve recent alerts: {type(e).__name__}")
            return []

    def get_recent_investigations(self, limit: int = 5) -> List[Dict[str, Any]]:
        """Get recent investigations."""
        try:
            return self.investigations.list_investigations(limit=limit)
        except Exception as e:
            logger.warning(f"Failed to retrieve recent investigations: {type(e).__name__}")
            return []

    def get_open_alerts_count(self) -> int:
        """Get count of open/new alerts."""
        try:
            return self.alerts.count_by_status().get("NEW", 0)
        except Exception as e:
            logger.warning(f"Failed to retrieve open alerts count: {type(e).__name__}")
            return 0

    def get_active_investigations_count(self) -> int:
        """Get count of active investigations."""
        try:
            counts = self.investigations.count_by_status()
            active_statuses = ["OPEN", "INVESTIGATING", "CONTAINED"]
            return sum(counts.get(s, 0) for s in active_statuses)
        except Exception as e:
            logger.warning(f"Failed to retrieve active investigations count: {type(e).__name__}")
            return 0

    # ===== Threat Intelligence =====

    def get_threats(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get threat records."""
        try:
            return self.threats.list_all(limit=limit)
        except Exception as e:
            logger.warning(f"Failed to retrieve threats: {type(e).__name__}")
            return []

    def search_threats(self, query: str) -> List[Dict[str, Any]]:
        """Search threats by name or description."""
        try:
            return self.threats.search(query)
        except Exception as e:
            logger.warning(f"Failed to search threats with query '{query}': {type(e).__name__}")
            return []

    def get_threats_by_category(self, category: str) -> List[Dict[str, Any]]:
        """Get threats filtered by category."""
        try:
            return self.threats.list_by_category(category)
        except Exception as e:
            logger.warning(f"Failed to retrieve threats by category '{category}': {type(e).__name__}")
            return []

    def get_threats_by_severity(self, severity: str) -> List[Dict[str, Any]]:
        """Get threats filtered by severity."""
        try:
            return self.threats.list_by_severity(severity)
        except Exception as e:
            logger.warning(f"Failed to retrieve threats by severity '{severity}': {type(e).__name__}")
            return []

    def get_threat_detail(self, threat_id: str) -> Optional[Dict[str, Any]]:
        """Get detailed threat information."""
        try:
            return self.threats.get_by_id(threat_id)
        except Exception as e:
            logger.warning(f"Failed to retrieve threat detail for {threat_id}: {type(e).__name__}")
            return None

    # ===== IOC Explorer =====

    def search_indicators(self, query: str) -> List[Dict[str, Any]]:
        """Search indicators by value."""
        try:
            return self.indicators.search(query)
        except Exception as e:
            logger.warning(f"Failed to search indicators with query '{query}': {type(e).__name__}")
            return []

    def get_indicators_by_type(self, ind_type: str) -> List[Dict[str, Any]]:
        """Get indicators filtered by type."""
        try:
            return self.indicators.list_by_type(ind_type)
        except Exception as e:
            logger.warning(f"Failed to retrieve indicators by type '{ind_type}': {type(e).__name__}")
            return []

    def get_indicator_detail(self, indicator_id: str) -> Optional[Dict[str, Any]]:
        """Get detailed indicator information."""
        try:
            return self.indicators.get_by_id(indicator_id)
        except Exception as e:
            logger.warning(f"Failed to retrieve indicator detail for {indicator_id}: {type(e).__name__}")
            return None

    # ===== Analytics =====

    def get_threat_category_distribution(self) -> Dict[str, int]:
        """Get threat distribution by category."""
        try:
            return self.threats.count_by_category()
        except Exception as e:
            logger.warning(f"Failed to retrieve threat category distribution: {type(e).__name__}")
            return {}

    def get_threat_severity_distribution(self) -> Dict[str, int]:
        """Get threat distribution by severity."""
        try:
            return self.threats.count_by_severity()
        except Exception as e:
            logger.warning(f"Failed to retrieve threat severity distribution: {type(e).__name__}")
            return {}

    def get_threat_trends(self, days: int = 30) -> Dict[str, List[Dict[str, Any]]]:
        """Get threat trends over time period."""
        try:
            since = (datetime.utcnow() - timedelta(days=days)).isoformat()
            threats = self.threats.list_since(since)
            
            # Group by date
            by_date = {}
            for threat in threats:
                created = threat.get("created_at", "")
                if created:
                    date_str = created.split("T")[0]
                    if date_str not in by_date:
                        by_date[date_str] = []
                    by_date[date_str].append(threat)
            
            return by_date
        except Exception as e:
            logger.warning(f"Failed to retrieve threat trends: {type(e).__name__}")
            return {}

    def get_indicator_type_distribution(self) -> Dict[str, int]:
        """Get indicator distribution by type."""
        try:
            return self.indicators.count_by_type()
        except Exception as e:
            logger.warning(f"Failed to retrieve indicator type distribution: {type(e).__name__}")
            return {}

    def get_alert_status_distribution(self) -> Dict[str, int]:
        """Get alert distribution by status."""
        try:
            return self.alerts.count_by_status()
        except Exception as e:
            logger.warning(f"Failed to retrieve alert status distribution: {type(e).__name__}")
            return {}

    def get_investigation_status_distribution(self) -> Dict[str, int]:
        """Get investigation distribution by status."""
        try:
            return self.investigations.count_by_status()
        except Exception as e:
            logger.warning(f"Failed to retrieve investigation status distribution: {type(e).__name__}")
            return {}

    # ===== Risk Dashboard =====

    def get_risk_assessments(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get risk assessments."""
        try:
            return self.assessments.get_risk_assessments(limit=limit)
        except Exception as e:
            logger.warning(f"Failed to retrieve risk assessments: {type(e).__name__}")
            return []

    def get_latest_risk_assessment(self, entity_type: str, entity_id: str) -> Optional[Dict[str, Any]]:
        """Get latest risk assessment for entity."""
        try:
            return self.assessments.get_latest_assessment(entity_type, entity_id, "RISK")
        except Exception as e:
            logger.warning(f"Failed to retrieve latest risk assessment for {entity_type}/{entity_id}: {type(e).__name__}")
            return None

    # ===== SOC Alerts =====

    def get_alerts(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get alerts."""
        try:
            return self.alerts.list_all(limit=limit)
        except Exception as e:
            logger.warning(f"Failed to retrieve alerts: {type(e).__name__}")
            return []

    def get_alerts_by_status(self, status: str) -> List[Dict[str, Any]]:
        """Get alerts filtered by status."""
        try:
            return self.alerts.list_by_status(status)
        except Exception as e:
            logger.warning(f"Failed to retrieve alerts by status '{status}': {type(e).__name__}")
            return []

    def get_alerts_by_severity(self, severity: str) -> List[Dict[str, Any]]:
        """Get alerts filtered by severity."""
        try:
            return self.alerts.list_by_severity(severity)
        except Exception as e:
            logger.warning(f"Failed to retrieve alerts by severity '{severity}': {type(e).__name__}")
            return []

    def get_alert_detail(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Get detailed alert information."""
        try:
            return self.alerts.get_by_id(alert_id)
        except Exception as e:
            logger.warning(f"Failed to retrieve alert detail for {alert_id}: {type(e).__name__}")
            return None

    def update_alert_status(self, alert_id: str, new_status: str) -> bool:
        """Update alert status."""
        try:
            result = self.alerts.update_status(alert_id, new_status)
            logger.info(f"Updated alert {alert_id} status to {new_status}")
            return result
        except Exception as e:
            logger.warning(f"Failed to update alert {alert_id} status: {type(e).__name__}")
            return False

    def get_detection_detail(self, detection_id: str) -> Optional[Dict[str, Any]]:
        """Get detection details."""
        try:
            return self.detections.get_detection(detection_id)
        except Exception:
            return None

    # ===== Investigations =====

    def get_investigations(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get investigations."""
        try:
            return self.investigations.list_investigations(limit=limit)
        except Exception as e:
            logger.warning(f"Failed to retrieve investigations: {type(e).__name__}")
            return []

    def get_investigation_detail(self, investigation_id: str) -> Optional[Dict[str, Any]]:
        """Get detailed investigation information."""
        try:
            return self.investigations.get_investigation(investigation_id)
        except Exception as e:
            logger.warning(f"Failed to retrieve investigation detail for {investigation_id}: {type(e).__name__}")
            return None

    def get_investigation_evidence(self, investigation_id: str) -> List[Dict[str, Any]]:
        """Get evidence for investigation."""
        try:
            return self.investigation_evidence.get_evidence_for_investigation(investigation_id)
        except Exception as e:
            logger.warning(f"Failed to retrieve investigation evidence for {investigation_id}: {type(e).__name__}")
            return []

    def get_investigation_notes(self, investigation_id: str) -> List[Dict[str, Any]]:
        """Get analyst notes for investigation."""
        try:
            return self.analyst_notes.get_notes_for_investigation(investigation_id)
        except Exception as e:
            logger.warning(f"Failed to retrieve investigation notes for {investigation_id}: {type(e).__name__}")
            return []

    def update_investigation_status(self, investigation_id: str, new_status: str) -> bool:
        """Update investigation status."""
        try:
            self.investigations.update_investigation_status(investigation_id, new_status)
            logger.info(f"Updated investigation {investigation_id} status to {new_status}")
            return True
        except Exception as e:
            logger.warning(f"Failed to update investigation {investigation_id} status: {type(e).__name__}")
            return False

    # ===== MITRE ATT&CK =====

    def get_mitre_mappings(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get MITRE ATT&CK mappings."""
        try:
            return self.mitre_mappings.list_mappings(limit=limit)
        except Exception as e:
            logger.warning(f"Failed to retrieve MITRE mappings: {type(e).__name__}")
            return []

    def get_mappings_by_status(self, status: str) -> List[Dict[str, Any]]:
        """Get mappings filtered by status."""
        try:
            return self.mitre_mappings.get_mappings_by_status(status)
        except Exception as e:
            logger.warning(f"Failed to retrieve MITRE mappings by status '{status}': {type(e).__name__}")
            return []

    def get_mitre_mapping_detail(self, mapping_id: str) -> Optional[Dict[str, Any]]:
        """Get detailed MITRE mapping information."""
        try:
            return self.mitre_mappings.get_mapping(mapping_id)
        except Exception as e:
            logger.warning(f"Failed to retrieve MITRE mapping detail for {mapping_id}: {type(e).__name__}")
            return None

    def update_mitre_mapping_review(
        self,
        mapping_id: str,
        status: str,
        analyst_name: str = "dashboard_analyst",
        notes: Optional[str] = None,
    ) -> bool:
        """Update MITRE mapping review status."""
        try:
            self.mitre_mappings.update_mapping_review(
                mapping_id,
                status,
                analyst_name,
                notes,
            )
            logger.info(f"Updated MITRE mapping {mapping_id} review status to {status} by {analyst_name}")
            return True
        except Exception as e:
            logger.warning(f"Failed to update MITRE mapping {mapping_id} review: {type(e).__name__}")
            return False

    # ===== Vulnerabilities =====

    def get_vulnerabilities(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get vulnerabilities."""
        try:
            return self.vulnerabilities.list_all(limit=limit)
        except Exception as e:
            logger.warning(f"Failed to retrieve vulnerabilities: {type(e).__name__}")
            return []

    def search_vulnerabilities(self, query: str) -> List[Dict[str, Any]]:
        """Search vulnerabilities by CVE or title."""
        try:
            return self.vulnerabilities.search(query)
        except Exception as e:
            logger.warning(f"Failed to search vulnerabilities with query '{query}': {type(e).__name__}")
            return []

    def get_vulnerability_detail(self, vuln_id: str) -> Optional[Dict[str, Any]]:
        """Get detailed vulnerability information."""
        try:
            return self.vulnerabilities.get_by_id(vuln_id)
        except Exception as e:
            logger.warning(f"Failed to retrieve vulnerability detail for {vuln_id}: {type(e).__name__}")
            return None

    def get_vulnerabilities_by_severity(self, severity: str) -> List[Dict[str, Any]]:
        """Get vulnerabilities filtered by severity."""
        try:
            return self.vulnerabilities.list_by_severity(severity)
        except Exception as e:
            logger.warning(f"Failed to retrieve vulnerabilities by severity '{severity}': {type(e).__name__}")
            return []


# Global singleton instance
_service: Optional[DashboardService] = None


def get_dashboard_service(conn: Optional[DatabaseConnection] = None) -> DashboardService:
    """Get or create dashboard service."""
    global _service
    if _service is None:
        _service = DashboardService(conn)
    return _service


def reset_dashboard_service() -> None:
    """Reset dashboard service (for testing)."""
    global _service
    _service = None
