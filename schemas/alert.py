"""
Alert schema for security alerts and notifications.
"""

from typing import Optional, List
from datetime import datetime
from pydantic import Field

from schemas.base import IdentifiableModel, ProvenanceMetadata
from schemas.enums import SeverityLevel, AlertStatus


class Alert(IdentifiableModel):
    """
    Security alert representing a detected condition requiring attention.

    Alerts are notifications but do not automatically indicate a confirmed
    incident or threat. They require investigation and correlation.
    """

    alert_title: str = Field(..., description="Alert title")
    description: str = Field(..., description="Description of the alert")
    severity: SeverityLevel = Field(..., description="Alert severity")
    alert_status: AlertStatus = Field(..., description="Current status of the alert")
    related_observation_ids: List[str] = Field(default_factory=list, description="Related observation IDs")
    related_indicator_ids: List[str] = Field(default_factory=list, description="Related indicator IDs")
    detection_time: datetime = Field(..., description="When the alert was generated")
    source: str = Field(..., description="Alert source (IDS, SIEM, etc.)")
    assignee: Optional[str] = Field(None, description="Assigned analyst (if any)")
