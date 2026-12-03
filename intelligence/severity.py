"""
Severity assessment engine.

Assesses severity levels for indicators and threats based on
observed evidence and contextual information.
"""

from typing import Optional, List, Dict, Any
from datetime import datetime

from schemas.enums import ThreatCategory, SeverityLevel, IndicatorType
from intelligence.results import SeverityResult


class SeverityAssessment:
    """Assesses severity of threats and indicators."""

    # Severity mapping for CVSS score ranges
    CVSS_TO_SEVERITY = {
        (0.0, 0.1): SeverityLevel.INFORMATIONAL,
        (0.1, 3.9): SeverityLevel.LOW,
        (4.0, 6.9): SeverityLevel.MEDIUM,
        (7.0, 8.9): SeverityLevel.HIGH,
        (9.0, 10.0): SeverityLevel.CRITICAL,
    }

    # Category-based default severity assessment
    CATEGORY_SEVERITY = {
        ThreatCategory.PHISHING: SeverityLevel.HIGH,
        ThreatCategory.MALWARE: SeverityLevel.HIGH,
        ThreatCategory.RANSOMWARE: SeverityLevel.CRITICAL,
        ThreatCategory.CREDENTIAL_THREATS: SeverityLevel.HIGH,
        ThreatCategory.WEB_THREATS: SeverityLevel.MEDIUM,
        ThreatCategory.NETWORK_THREATS: SeverityLevel.MEDIUM,
        ThreatCategory.VULNERABILITY_EXPOSURE: SeverityLevel.MEDIUM,
        ThreatCategory.SOCIAL_ENGINEERING: SeverityLevel.MEDIUM,
        ThreatCategory.DATA_EXPOSURE: SeverityLevel.CRITICAL,
        ThreatCategory.ACCOUNT_SECURITY: SeverityLevel.HIGH,
    }

    def __init__(self):
        """Initialize severity assessment engine."""
        pass

    @staticmethod
    def _severity_to_score(severity: Optional[SeverityLevel]) -> float:
        """Convert severity level to numeric score (0-100)."""
        severity_scores = {
            SeverityLevel.INFORMATIONAL: 10.0,
            SeverityLevel.LOW: 25.0,
            SeverityLevel.MEDIUM: 50.0,
            SeverityLevel.HIGH: 75.0,
            SeverityLevel.CRITICAL: 100.0,
        }
        return severity_scores.get(severity, 0.0)

    @staticmethod
    def _score_to_severity(score: float) -> SeverityLevel:
        """Convert numeric score (0-100) to severity level."""
        if score <= 10.0:
            return SeverityLevel.INFORMATIONAL
        elif score <= 30.0:
            return SeverityLevel.LOW
        elif score <= 60.0:
            return SeverityLevel.MEDIUM
        elif score <= 85.0:
            return SeverityLevel.HIGH
        else:
            return SeverityLevel.CRITICAL

    def assess_from_cvss(
        self,
        indicator_id: str,
        indicator_type: IndicatorType,
        indicator_value: str,
        cvss_score: float,
        evidence_count: int = 0,
    ) -> SeverityResult:
        """
        Assess severity based on CVSS score.

        Args:
            indicator_id: Unique identifier
            indicator_type: Type of indicator
            indicator_value: Indicator value
            cvss_score: CVSS score (0.0-10.0)
            evidence_count: Number of supporting observations

        Returns:
            SeverityResult with score and assessment
        """
        # Map CVSS to severity level
        severity = None
        for (min_score, max_score), level in self.CVSS_TO_SEVERITY.items():
            if min_score <= cvss_score <= max_score:
                severity = level
                break

        # Score based on CVSS directly
        severity_score = cvss_score * 10.0  # Scale 0-10 to 0-100

        # Confidence based on evidence and CVSS availability
        confidence = 0.8  # CVSS is externally authoritative
        if evidence_count > 0:
            confidence = min(0.8 + (evidence_count * 0.05), 1.0)

        rules_applied = [
            f"CVSS score {cvss_score} maps to {severity.value if severity else 'UNKNOWN'}"
        ]

        return SeverityResult(
            indicator_id=indicator_id,
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            severity=severity,
            severity_score=severity_score,
            confidence=confidence,
            is_provisional=False,
            rationale=f"Severity based on CVSS score {cvss_score}",
            assessment_rules_applied=rules_applied,
            assessed_at=datetime.utcnow(),
        )

    def assess_from_category(
        self,
        indicator_id: str,
        indicator_type: IndicatorType,
        indicator_value: str,
        threat_category: ThreatCategory,
        evidence_count: int = 0,
        additional_factors: Optional[Dict[str, Any]] = None,
    ) -> SeverityResult:
        """
        Assess severity based on threat category.

        Args:
            indicator_id: Unique identifier
            indicator_type: Type of indicator
            indicator_value: Indicator value
            threat_category: Threat category
            evidence_count: Number of supporting observations
            additional_factors: Additional contextual factors

        Returns:
            SeverityResult with category-based severity
        """
        additional_factors = additional_factors or {}

        # Base severity from category
        base_severity = self.CATEGORY_SEVERITY.get(threat_category, SeverityLevel.MEDIUM)

        # Adjust based on evidence
        severity_score = self._severity_to_score(base_severity)

        # Confidence: higher with more evidence
        confidence = 0.5  # Category-based is less certain than CVSS
        if evidence_count > 2:
            confidence = 0.7
        if evidence_count > 5:
            confidence = 0.85

        is_provisional = evidence_count < 2

        rules_applied = [
            f"Threat category {threat_category.value} -> default severity {base_severity.value}",
        ]

        # Additional adjustment factors
        if additional_factors.get("is_known_active_attack"):
            severity_score = min(severity_score + 10, 100.0)
            rules_applied.append("Elevated: Known active attack")
            confidence = min(confidence + 0.1, 1.0)

        if additional_factors.get("affects_critical_asset"):
            rules_applied.append("Note: Affects critical asset (risk engine factor, not severity)")

        return SeverityResult(
            indicator_id=indicator_id,
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            severity=self._score_to_severity(severity_score),
            severity_score=severity_score,
            confidence=confidence,
            is_provisional=is_provisional,
            rationale=f"Severity assessed from threat category {threat_category.value}. Evidence count: {evidence_count}",
            assessment_rules_applied=rules_applied,
            assessed_at=datetime.utcnow(),
        )

    def assess_provisional(
        self,
        indicator_id: str,
        indicator_type: IndicatorType,
        indicator_value: str,
        reason: str,
    ) -> SeverityResult:
        """
        Return a provisional severity assessment when insufficient evidence.

        Args:
            indicator_id: Unique identifier
            indicator_type: Type of indicator
            indicator_value: Indicator value
            reason: Reason for provisional assessment

        Returns:
            SeverityResult marked as provisional
        """
        return SeverityResult(
            indicator_id=indicator_id,
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            severity=SeverityLevel.INFORMATIONAL,
            severity_score=10.0,
            confidence=0.0,
            is_provisional=True,
            rationale=f"Provisional assessment due to: {reason}",
            assessment_rules_applied=["Insufficient evidence for severity assessment"],
            assessed_at=datetime.utcnow(),
        )

    def assess_batch(
        self,
        indicators: List[Dict[str, Any]],
    ) -> List[SeverityResult]:
        """
        Assess severity for multiple indicators.

        Args:
            indicators: List of indicator dicts with necessary fields

        Returns:
            List of SeverityResult objects
        """
        results = []
        for indicator in indicators:
            # Try CVSS-based assessment first
            if "cvss_score" in indicator and indicator["cvss_score"] is not None:
                result = self.assess_from_cvss(
                    indicator_id=indicator.get("id", ""),
                    indicator_type=indicator.get("type", IndicatorType.DOMAIN),
                    indicator_value=indicator.get("value", ""),
                    cvss_score=indicator["cvss_score"],
                    evidence_count=indicator.get("evidence_count", 0),
                )
            # Fallback to category-based assessment
            elif "category" in indicator:
                result = self.assess_from_category(
                    indicator_id=indicator.get("id", ""),
                    indicator_type=indicator.get("type", IndicatorType.DOMAIN),
                    indicator_value=indicator.get("value", ""),
                    threat_category=indicator["category"],
                    evidence_count=indicator.get("evidence_count", 0),
                    additional_factors=indicator.get("factors"),
                )
            else:
                result = self.assess_provisional(
                    indicator_id=indicator.get("id", ""),
                    indicator_type=indicator.get("type", IndicatorType.DOMAIN),
                    indicator_value=indicator.get("value", ""),
                    reason="No CVSS score or category provided",
                )
            results.append(result)
        return results
