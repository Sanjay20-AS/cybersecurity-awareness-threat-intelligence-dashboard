"""
Incident schema for investigated security incidents.
"""

from typing import Optional, List
from datetime import datetime
from pydantic import Field

from schemas.base import IdentifiableModel, ProvenanceMetadata
from schemas.enums import SeverityLevel, IncidentStatus


class Incident(IdentifiableModel):
    """
    Security incident record representing an investigated security event.
    An incident is a confirmed event that has been validated and is under
    investigation. Neither alerts nor indicators automatically become incidents.
    """
    incident_title: str = Field(..., description="Incident title")
    description: str = Field(..., description="Description of the incident")
    status: IncidentStatus = Field(..., description="Current incident status")
    severity: SeverityLevel = Field(..., description="Incident severity")
    related_alerts: List[str] = Field(default_factory=list, description="Related alert IDs")
    related_observations: List[str] = Field(default_factory=list, description="Related observation IDs")
    analyst_notes: Optional[str] = Field(None, description="Analyst investigation notes")
    assigned_analyst: Optional[str] = Field(None, description="Assigned analyst (if any)")
    start_time: datetime = Field(..., description="When the incident started")
    end_time: Optional[datetime] = Field(None, description="When the incident ended")
    impact_description: Optional[str] = Field(None, description="Assessed impact of the incident")
