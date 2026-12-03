"""
Observation schema for individual security events and findings.
"""

from typing import Optional, List
from datetime import datetime
from pydantic import Field

from schemas.base import IdentifiableModel, ProvenanceMetadata
from schemas.enums import ObservationType


class Observation(IdentifiableModel):
    """
    Security observation representing a single detected event or finding.

    An observation is NOT automatically a confirmed threat or incident.
    It is a data point that may require further investigation and correlation.
    """

    timestamp: datetime = Field(..., description="When the observation occurred")
    observation_type: ObservationType = Field(..., description="Type of observation")
    related_indicator_ids: List[str] = Field(default_factory=list, description="Related indicator IDs")
    source: str = Field(..., description="Source system or sensor")
    description: str = Field(..., description="Description of the observation")
    evidence_reference: Optional[str] = Field(None, description="Reference to supporting evidence")
    details: Optional[dict] = Field(None, description="Additional structured details")

    class Config:
        """Allow arbitrary dict types for details."""
        arbitrary_types_allowed = True
