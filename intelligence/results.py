"""
Structured result objects for threat intelligence assessments.

Provides data classes for classification, severity, risk scoring, and
vulnerability analysis results with full provenance preservation.
"""

from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any
from datetime import datetime
from schemas.enums import ThreatCategory, SeverityLevel, IndicatorType


@dataclass
class ClassificationResult:
    """Result of threat classification."""
    indicator_id: str
    indicator_type: IndicatorType
    indicator_value: str
    normalized_value: Optional[str]
    classifications: List[ThreatCategory] = field(default_factory=list)
    primary_classification: Optional[ThreatCategory] = None
    confidence: float = 0.0  # 0.0-1.0
    insufficient_evidence: bool = False
    rationale: str = ""
    supporting_evidence: List[str] = field(default_factory=list)
    assessed_at: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return asdict(self) | {
            "indicator_type": self.indicator_type.value if self.indicator_type else None,
            "primary_classification": self.primary_classification.value if self.primary_classification else None,
            "classifications": [c.value for c in self.classifications],
            "assessed_at": self.assessed_at.isoformat(),
        }


@dataclass
class SeverityResult:
    """Result of severity assessment."""
    indicator_id: str
    indicator_type: Optional[IndicatorType]
    indicator_value: str
    severity: Optional[SeverityLevel]
    severity_score: float  # 0.0-100.0
    confidence: float  # 0.0-1.0
    is_provisional: bool  # True if based on limited evidence
    rationale: str
    assessment_rules_applied: List[str] = field(default_factory=list)
    assessed_at: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return asdict(self) | {
            "indicator_type": self.indicator_type.value if self.indicator_type else None,
            "severity": self.severity.value if self.severity else None,
            "assessed_at": self.assessed_at.isoformat(),
        }


@dataclass
class IOCContextAssessment:
    """Full context assessment for an indicator of compromise."""
    indicator_id: str
    indicator_type: IndicatorType
    original_value: str
    normalized_value: Optional[str]
    source: str
    provenance: Dict[str, Any]

    # Classification and severity results
    classification_result: Optional[ClassificationResult] = None
    severity_result: Optional[SeverityResult] = None

    # Related evidence
    related_observations: List[str] = field(default_factory=list)
    related_threats: List[str] = field(default_factory=list)
    observation_references: List[Dict[str, Any]] = field(default_factory=list)

    # Assessment metadata
    assessment_id: str = field(default_factory=lambda: f"IOC-{datetime.utcnow().timestamp()}")
    assessed_at: datetime = field(default_factory=datetime.utcnow)
    assessment_status: str = "PROVISIONAL"  # PROVISIONAL, CONFIRMED, DISMISSED

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "indicator_id": self.indicator_id,
            "indicator_type": self.indicator_type.value,
            "original_value": self.original_value,
            "normalized_value": self.normalized_value,
            "source": self.source,
            "provenance": self.provenance,
            "classification": self.classification_result.to_dict() if self.classification_result else None,
            "severity": self.severity_result.to_dict() if self.severity_result else None,
            "related_observations": self.related_observations,
            "related_threats": self.related_threats,
            "observation_count": len(self.observation_references),
            "assessment_id": self.assessment_id,
            "assessed_at": self.assessed_at.isoformat(),
            "assessment_status": self.assessment_status,
        }


@dataclass
class VulnerabilityAssessmentResult:
    """Result of vulnerability analysis."""
    vulnerability_id: str
    cve_id: str
    title: str
    description: str
    cvss_score: Optional[float]
    severity: SeverityLevel
    affected_product: str
    reference_source: str
    is_synthetic: bool

    # Analysis results
    severity_score: float  # 0.0-100.0
    exploitability_assessment: str  # NOT_EXPLOITABLE, POTENTIALLY_EXPLOITABLE, UNKNOWN
    affected_assets: List[str] = field(default_factory=list)
    missing_data: List[str] = field(default_factory=list)
    rationale: str = ""

    # Metadata
    assessed_at: datetime = field(default_factory=datetime.utcnow)
    is_provisional: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return asdict(self) | {
            "severity": self.severity.value if self.severity else None,
            "assessed_at": self.assessed_at.isoformat(),
        }


@dataclass
class RiskAssessment:
    """Result of comprehensive risk scoring."""
    entity_id: str  # Indicator, vulnerability, or threat ID
    entity_type: str  # "INDICATOR", "VULNERABILITY", "THREAT"
    entity_description: str

    # Risk components (0-100 scale)
    severity_score: float
    confidence_score: float
    exposure_score: Optional[float]  # None if unavailable
    asset_criticality_score: Optional[float]  # None if unavailable

    # Overall risk score
    risk_score: Optional[float]  # None if components missing
    risk_level: Optional[str]  # CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL, PROVISIONAL

    # Assessment details
    formula_applied: str  # "R = 0.30S + 0.25C + 0.25E + 0.20A"
    is_complete: bool  # True if all factors available
    missing_factors: List[str] = field(default_factory=list)  # Factors not available
    rationale: str = ""

    # Metadata
    assessment_id: str = field(default_factory=lambda: f"RISK-{datetime.utcnow().timestamp()}")
    assessed_at: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "entity_id": self.entity_id,
            "entity_type": self.entity_type,
            "entity_description": self.entity_description,
            "severity_score": self.severity_score,
            "confidence_score": self.confidence_score,
            "exposure_score": self.exposure_score,
            "asset_criticality_score": self.asset_criticality_score,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "is_complete": self.is_complete,
            "missing_factors": self.missing_factors,
            "formula": self.formula_applied,
            "rationale": self.rationale,
            "assessment_id": self.assessment_id,
            "assessed_at": self.assessed_at.isoformat(),
        }


@dataclass
class AssessmentSummary:
    """Summary of multiple assessments."""
    total_assessed: int
    classifications_complete: int
    severity_assessments_complete: int
    risk_assessments_complete: int
    risk_assessments_provisional: int

    assessments_by_risk_level: Dict[str, int] = field(default_factory=dict)
    assessments_by_severity: Dict[str, int] = field(default_factory=dict)
    assessments_by_category: Dict[str, int] = field(default_factory=dict)

    generated_at: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return asdict(self) | {
            "generated_at": self.generated_at.isoformat(),
        }
