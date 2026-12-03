"""
Investigation and incident management for SOC workflows.

Supports creating investigations from alerts, associating evidence,
and managing incident lifecycle with analyst notes.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Optional, Any
from schemas.enums import IncidentStatus, SeverityLevel


@dataclass
class InvestigationContext:
    """Context for an investigation."""
    incident_id: str
    incident_title: str
    description: str
    status: IncidentStatus
    severity: SeverityLevel
    alert_ids: List[str] = field(default_factory=list)
    observation_ids: List[str] = field(default_factory=list)
    indicator_ids: List[str] = field(default_factory=list)
    analyst_notes: str = ""
    assigned_analyst: Optional[str] = None
    start_time: datetime = field(default_factory=datetime.utcnow)
    end_time: Optional[datetime] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "incident_id": self.incident_id,
            "incident_title": self.incident_title,
            "description": self.description,
            "status": self.status.value,
            "severity": self.severity.value,
            "alert_count": len(self.alert_ids),
            "evidence_count": len(self.observation_ids) + len(self.indicator_ids),
            "assigned_analyst": self.assigned_analyst,
            "start_time": self.start_time.isoformat(),
            "analyst_notes_length": len(self.analyst_notes),
        }


class InvestigationManager:
    """Manages incident investigations and SOC workflows."""

    def __init__(self):
        """Initialize investigation manager."""
        self.investigations: Dict[str, InvestigationContext] = {}
        self.alert_to_incident: Dict[str, str] = {}

    def create_investigation_from_alerts(
        self,
        incident_id: str,
        incident_title: str,
        severity: SeverityLevel,
        alert_ids: List[str],
        description: Optional[str] = None,
    ) -> InvestigationContext:
        """
        Create investigation from one or more alerts.

        Args:
            incident_id: Unique incident identifier
            incident_title: Incident title
            severity: Incident severity
            alert_ids: List of related alert IDs
            description: Optional description

        Returns:
            InvestigationContext object
        """
        investigation = InvestigationContext(
            incident_id=incident_id,
            incident_title=incident_title,
            description=description or f"Investigation for {len(alert_ids)} alert(s)",
            status=IncidentStatus.OPEN,
            severity=severity,
            alert_ids=alert_ids,
        )

        self.investigations[incident_id] = investigation

        # Map alerts to incident
        for alert_id in alert_ids:
            self.alert_to_incident[alert_id] = incident_id

        return investigation

    def add_evidence_to_investigation(
        self,
        incident_id: str,
        observation_ids: Optional[List[str]] = None,
        indicator_ids: Optional[List[str]] = None,
    ) -> bool:
        """
        Add evidence (observations, indicators) to investigation.

        Args:
            incident_id: Incident ID
            observation_ids: List of observation IDs
            indicator_ids: List of indicator IDs

        Returns:
            True if successful
        """
        if incident_id not in self.investigations:
            return False

        investigation = self.investigations[incident_id]
        if observation_ids:
            investigation.observation_ids.extend(observation_ids)
        if indicator_ids:
            investigation.indicator_ids.extend(indicator_ids)

        investigation.updated_at = datetime.utcnow()
        return True

    def add_analyst_notes(
        self,
        incident_id: str,
        notes: str,
        append: bool = True,
    ) -> bool:
        """
        Add or update analyst notes.

        Args:
            incident_id: Incident ID
            notes: Analyst notes
            append: If True, append to existing notes; otherwise replace

        Returns:
            True if successful
        """
        if incident_id not in self.investigations:
            return False

        investigation = self.investigations[incident_id]
        if append:
            investigation.analyst_notes += f"\n[{datetime.utcnow().isoformat()}] {notes}"
        else:
            investigation.analyst_notes = notes

        investigation.updated_at = datetime.utcnow()
        return True

    def update_investigation_status(
        self,
        incident_id: str,
        new_status: IncidentStatus,
    ) -> bool:
        """
        Update investigation status.

        Args:
            incident_id: Incident ID
            new_status: New IncidentStatus value

        Returns:
            True if successful
        """
        if incident_id not in self.investigations:
            return False

        investigation = self.investigations[incident_id]
        investigation.status = new_status
        investigation.updated_at = datetime.utcnow()

        if new_status == IncidentStatus.CLOSED:
            investigation.end_time = datetime.utcnow()

        return True

    def assign_investigation(
        self,
        incident_id: str,
        analyst: str,
    ) -> bool:
        """Assign investigation to analyst."""
        if incident_id not in self.investigations:
            return False
        self.investigations[incident_id].assigned_analyst = analyst
        self.investigations[incident_id].updated_at = datetime.utcnow()
        return True

    def get_investigation(self, incident_id: str) -> Optional[InvestigationContext]:
        """Retrieve investigation by ID."""
        return self.investigations.get(incident_id)

    def get_investigation_for_alert(self, alert_id: str) -> Optional[InvestigationContext]:
        """Get investigation associated with an alert."""
        incident_id = self.alert_to_incident.get(alert_id)
        if not incident_id:
            return None
        return self.investigations.get(incident_id)

    def list_investigations(
        self,
        status: Optional[IncidentStatus] = None,
        assigned_analyst: Optional[str] = None,
    ) -> List[InvestigationContext]:
        """
        List investigations with optional filtering.

        Args:
            status: Filter by investigation status
            assigned_analyst: Filter by assigned analyst

        Returns:
            Filtered investigation list
        """
        results = []
        for investigation in self.investigations.values():
            if status and investigation.status != status:
                continue
            if assigned_analyst and investigation.assigned_analyst != assigned_analyst:
                continue
            results.append(investigation)

        return sorted(
            results,
            key=lambda i: i.start_time,
            reverse=True
        )

    def close_investigation(
        self,
        incident_id: str,
        final_notes: Optional[str] = None,
    ) -> bool:
        """
        Close an investigation.

        Args:
            incident_id: Incident ID
            final_notes: Optional final analyst notes

        Returns:
            True if successful
        """
        if final_notes:
            self.add_analyst_notes(incident_id, f"[CLOSED] {final_notes}")

        return self.update_investigation_status(incident_id, IncidentStatus.CLOSED)
