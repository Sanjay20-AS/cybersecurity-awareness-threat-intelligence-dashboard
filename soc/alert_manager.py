"""
Alert management and lifecycle handling.

Creates alerts from detection results, manages alert status transitions,
and prevents duplicate alerts.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import List, Dict, Optional, Any
from schemas.enums import SeverityLevel, AlertStatus
from soc.detection import DetectionResult


@dataclass
class AlertGenerationConfig:
    """Configuration for alert generation."""
    min_severity: str = "MEDIUM"
    min_confidence: float = 0.5
    duplicate_window_hours: int = 1


class AlertManager:
    """Manages alert creation and lifecycle."""

    def __init__(self, config: Optional[AlertGenerationConfig] = None):
        """Initialize alert manager."""
        self.config = config or AlertGenerationConfig()
        self.generated_alerts: Dict[str, Dict[str, Any]] = {}

    def _severity_to_level(self, severity_str: str) -> SeverityLevel:
        """Convert severity string to SeverityLevel."""
        severity_map = {
            "INFORMATIONAL": SeverityLevel.INFORMATIONAL,
            "LOW": SeverityLevel.LOW,
            "MEDIUM": SeverityLevel.MEDIUM,
            "HIGH": SeverityLevel.HIGH,
            "CRITICAL": SeverityLevel.CRITICAL,
        }
        return severity_map.get(severity_str, SeverityLevel.MEDIUM)

    def _is_duplicate_alert(
        self,
        rule_id: str,
        matched_records: List[str],
        time_window_hours: int,
    ) -> bool:
        """
        Check if similar alert was recently generated.

        Args:
            rule_id: Detection rule ID
            matched_records: List of matched record IDs
            time_window_hours: Duplicate window in hours

        Returns:
            True if duplicate alert detected
        """
        from datetime import timedelta

        now = datetime.utcnow()
        window = timedelta(hours=time_window_hours)

        # Create signature for this alert
        signature = f"{rule_id}:{','.join(sorted(matched_records))}"

        for alert_id, alert in self.generated_alerts.items():
            alert_time = alert.get("detection_time")
            if isinstance(alert_time, str):
                alert_time = datetime.fromisoformat(alert_time)

            if (now - alert_time) > window:
                continue

            # Combine observation and indicator IDs for comprehensive comparison
            existing_records = sorted(
                alert.get('related_observation_ids', []) + alert.get('related_indicator_ids', [])
            )
            existing_sig = f"{alert['rule_id']}:{','.join(existing_records)}"
            if signature == existing_sig:
                return True

        return False

    def create_alert_from_detection(
        self,
        detection: DetectionResult,
        source: str = "DETECTION_ENGINE",
    ) -> Optional[Dict[str, Any]]:
        """
        Create alert from detection result.

        Args:
            detection: DetectionResult object
            source: Alert source identifier

        Returns:
            Alert dict or None if filtered
        """
        # Apply severity and confidence filters
        if detection.severity not in ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]:
            return None

        severity_order = ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        min_idx = severity_order.index(self.config.min_severity)
        current_idx = severity_order.index(detection.severity)

        if current_idx < min_idx or detection.confidence < self.config.min_confidence:
            return None

        # Check for duplicates
        if self._is_duplicate_alert(detection.rule_id, detection.matched_records, self.config.duplicate_window_hours):
            return None

        # Create alert
        alert_id = f"ALERT-{datetime.utcnow().timestamp()}"
        alert = {
            "id": alert_id,
            "alert_title": detection.rule_name,
            "description": detection.rationale,
            "severity": self._severity_to_level(detection.severity),
            "alert_status": AlertStatus.NEW,
            "related_observation_ids": [
                r for r, t in zip(detection.matched_records, detection.record_types)
                if t == "OBSERVATION"
            ],
            "related_indicator_ids": [
                r for r, t in zip(detection.matched_records, detection.record_types)
                if t == "INDICATOR"
            ],
            "detection_time": detection.detected_at,
            "source": source,
            "assignee": None,
            "rule_id": detection.rule_id,
            "detection_id": detection.detection_id,
            "confidence": detection.confidence,
            "supporting_evidence": detection.supporting_evidence,
        }

        # Cache alert for deduplication
        self.generated_alerts[alert_id] = alert

        return alert

    def create_alerts_from_detections(
        self,
        detections: List[DetectionResult],
        source: str = "DETECTION_ENGINE",
    ) -> List[Dict[str, Any]]:
        """
        Create multiple alerts from detection results.

        Args:
            detections: List of DetectionResult objects
            source: Alert source identifier

        Returns:
            List of alert dicts (filtered for threshold and duplicates)
        """
        alerts = []
        for detection in detections:
            alert = self.create_alert_from_detection(detection, source)
            if alert:
                alerts.append(alert)
        return alerts

    def get_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve alert by ID."""
        return self.generated_alerts.get(alert_id)

    def update_alert_status(
        self,
        alert_id: str,
        new_status: AlertStatus,
        notes: Optional[str] = None,
    ) -> bool:
        """
        Update alert status.

        Args:
            alert_id: Alert ID
            new_status: New AlertStatus value
            notes: Optional analyst notes

        Returns:
            True if successful
        """
        if alert_id not in self.generated_alerts:
            return False

        self.generated_alerts[alert_id]["alert_status"] = new_status
        self.generated_alerts[alert_id]["updated_at"] = datetime.utcnow()
        if notes:
            self.generated_alerts[alert_id]["analyst_notes"] = notes

        return True

    def assign_alert(self, alert_id: str, analyst: str) -> bool:
        """Assign alert to analyst."""
        if alert_id not in self.generated_alerts:
            return False
        self.generated_alerts[alert_id]["assignee"] = analyst
        return True

    def list_alerts(
        self,
        status: Optional[AlertStatus] = None,
        severity: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        List alerts with optional filtering.

        Args:
            status: Filter by alert status
            severity: Filter by severity
            limit: Maximum number of alerts

        Returns:
            Filtered alert list
        """
        results = []
        for alert in self.generated_alerts.values():
            if status and alert["alert_status"] != status:
                continue
            if severity and str(alert["severity"]) != severity:
                continue
            results.append(alert)

        return sorted(
            results,
            key=lambda a: a.get("detection_time", datetime.utcnow()),
            reverse=True
        )[:limit]

    def count_alerts_by_status(self) -> Dict[str, int]:
        """Count alerts by status."""
        counts = {}
        for alert in self.generated_alerts.values():
            status = str(alert["alert_status"])
            counts[status] = counts.get(status, 0) + 1
        return counts
