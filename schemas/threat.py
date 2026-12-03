"""
Threat schema for assessed threat intelligence records.
"""

from typing import Optional, List
from datetime import datetime
from pydantic import Field, field_validator

from schemas.base import IdentifiableModel, ProvenanceMetadata
from schemas.enums import ThreatCategory, SeverityLevel, ConfidenceLevel, AssessmentStatus


class MitreMapping(IdentifiableModel):
    """Optional MITRE ATT&CK technique mapping."""
    technique_id: str = Field(..., description="MITRE ATT&CK technique ID (e.g., T1234)")
    technique_name: str = Field(..., description="MITRE ATT&CK technique name")
    mapping_status: AssessmentStatus = Field(..., description="Status of the mapping")
    evidence_reference: Optional[str] = Field(None, description="Evidence supporting the mapping")
    framework_version: Optional[str] = Field(None, description="MITRE ATT&CK framework version")


class Threat(IdentifiableModel):
    """
    Assessed threat record combining IOCs and analysis.

    A threat is an interpretation/assessment that may combine multiple
    observations and indicators. The assessment status must distinguish
    between SUGGESTED, ANALYST_REVIEWED, CONFIRMED, and NOT_APPLICABLE.
    """

    threat_name: str = Field(..., description="Name of the threat")
    threat_category: ThreatCategory = Field(..., description="Category of threat")
    description: str = Field(..., description="Detailed description")
    severity: SeverityLevel = Field(..., description="Severity level")
    confidence: int = Field(..., ge=0, le=100, description="Confidence level (0-100)")
    assessment_status: AssessmentStatus = Field(..., description="Status of the assessment")
    related_indicators: List[str] = Field(default_factory=list, description="Related indicator IDs")
    evidence_references: List[str] = Field(default_factory=list, description="Evidence references")
    mitre_mappings: List[MitreMapping] = Field(default_factory=list, description="Optional MITRE ATT&CK mappings")
    analyst_notes: Optional[str] = Field(None, description="Analyst commentary")

    @field_validator("confidence")
    @classmethod
    def validate_confidence(cls, v: int) -> int:
        """Confidence must be 0-100."""
        if v < 0 or v > 100:
            raise ValueError("Confidence must be between 0 and 100")
        return v
