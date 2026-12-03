"""
Threat intelligence and risk analysis engine.

Provides threat classification, severity assessment, risk scoring,
and vulnerability analysis based on locally persisted data.
"""

from intelligence.classifier import ThreatClassifier
from intelligence.severity import SeverityAssessment
from intelligence.risk_engine import RiskScorer, RiskAssessment
from intelligence.vulnerability_analysis import VulnerabilityAnalyzer
from intelligence.results import (
    ClassificationResult,
    SeverityResult,
    IOCContextAssessment,
    VulnerabilityAssessmentResult,
    AssessmentSummary,
)

__all__ = [
    "ThreatClassifier",
    "SeverityAssessment",
    "RiskScorer",
    "RiskAssessment",
    "VulnerabilityAnalyzer",
    "ClassificationResult",
    "SeverityResult",
    "IOCContextAssessment",
    "VulnerabilityAssessmentResult",
    "AssessmentSummary",
]
