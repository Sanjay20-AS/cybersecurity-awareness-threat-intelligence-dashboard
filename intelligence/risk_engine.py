"""
Risk scoring engine.

Implements the educational risk formula:
R = 0.30S + 0.25C + 0.25E + 0.20A

Where:
- S = Severity score (0-100)
- C = Confidence score (0-100)
- E = Organizational exposure (0-100)
- A = Asset criticality (0-100)

This heuristic is for educational prioritization only and must not be
described as an industry standard or probability of attack.
"""

from typing import Optional, Dict, Any
from datetime import datetime

from intelligence.results import RiskAssessment


class RiskScorer:
    """Implements the educational risk scoring formula."""

    # Risk level thresholds (0-100 scale)
    RISK_LEVEL_THRESHOLDS = {
        (0, 15): "INFORMATIONAL",
        (15, 35): "LOW",
        (35, 55): "MEDIUM",
        (55, 75): "HIGH",
        (75, 100): "CRITICAL",
    }

    @staticmethod
    def _get_risk_level(score: float) -> str:
        """Map risk score to risk level."""
        for (min_score, max_score), level in RiskScorer.RISK_LEVEL_THRESHOLDS.items():
            if min_score <= score < max_score:
                return level
        return "CRITICAL" if score >= 75 else "INFORMATIONAL"

    def calculate_risk(
        self,
        entity_id: str,
        entity_type: str,  # "INDICATOR", "VULNERABILITY", "THREAT"
        entity_description: str,
        severity_score: float,
        confidence_score: float,
        exposure_score: Optional[float] = None,
        asset_criticality_score: Optional[float] = None,
    ) -> RiskAssessment:
        """
        Calculate risk score using the formula: R = 0.30S + 0.25C + 0.25E + 0.20A

        Args:
            entity_id: Unique identifier of the entity being assessed
            entity_type: Type of entity (INDICATOR, VULNERABILITY, THREAT)
            entity_description: Description of the entity
            severity_score: Severity score (0-100)
            confidence_score: Confidence score (0-100)
            exposure_score: Organizational exposure score (0-100), optional
            asset_criticality_score: Asset criticality score (0-100), optional

        Returns:
            RiskAssessment with score, level, and breakdown
        """
        # Normalize inputs to 0-100 range
        severity_score = max(0, min(100, severity_score))
        confidence_score = max(0, min(100, confidence_score))
        exposure_score = max(0, min(100, exposure_score)) if exposure_score is not None else None
        asset_criticality_score = max(0, min(100, asset_criticality_score)) if asset_criticality_score is not None else None

        # Determine if assessment is complete
        is_complete = exposure_score is not None and asset_criticality_score is not None
        missing_factors = []

        if exposure_score is None:
            missing_factors.append("organizational_exposure")
        if asset_criticality_score is None:
            missing_factors.append("asset_criticality")

        # Calculate risk score
        risk_score = None
        if is_complete:
            # Full formula: R = 0.30S + 0.25C + 0.25E + 0.20A
            risk_score = (
                (0.30 * severity_score) +
                (0.25 * confidence_score) +
                (0.25 * exposure_score) +
                (0.20 * asset_criticality_score)
            )
        elif exposure_score is not None or asset_criticality_score is not None:
            # Partial calculation with available factors
            # Reweight to maintain proportions
            if exposure_score is not None and asset_criticality_score is not None:
                # This should be covered by is_complete above
                pass
            elif exposure_score is not None:
                # Use available factors, skip asset criticality
                risk_score = (
                    (0.30 * severity_score) +
                    (0.25 * confidence_score) +
                    (0.45 * exposure_score)  # Reweighted from 0.25
                )
                missing_factors = ["asset_criticality"]
            elif asset_criticality_score is not None:
                # Use available factors, skip exposure
                risk_score = (
                    (0.30 * severity_score) +
                    (0.25 * confidence_score) +
                    (0.45 * asset_criticality_score)  # Reweighted from 0.20
                )
                missing_factors = ["organizational_exposure"]
        else:
            # Only severity and confidence available
            risk_score = (
                (0.55 * severity_score) +  # Reweighted from 0.30
                (0.45 * confidence_score)  # Reweighted from 0.25
            )
            missing_factors = ["organizational_exposure", "asset_criticality"]

        risk_level = self._get_risk_level(risk_score) if risk_score is not None else "PROVISIONAL"

        # Build rationale
        rationale_parts = [
            f"Formula: R = 0.30S + 0.25C + 0.25E + 0.20A (Educational heuristic)",
            f"Severity (S): {severity_score:.1f}",
            f"Confidence (C): {confidence_score:.1f}",
        ]

        if exposure_score is not None:
            rationale_parts.append(f"Exposure (E): {exposure_score:.1f}")
        else:
            rationale_parts.append("Exposure (E): Not provided - provisional calculation applied")

        if asset_criticality_score is not None:
            rationale_parts.append(f"Asset Criticality (A): {asset_criticality_score:.1f}")
        else:
            rationale_parts.append("Asset Criticality (A): Not provided - provisional calculation applied")

        if risk_score is not None:
            rationale_parts.append(f"Calculated Risk Score: {risk_score:.1f} ({risk_level})")

        return RiskAssessment(
            entity_id=entity_id,
            entity_type=entity_type,
            entity_description=entity_description,
            severity_score=severity_score,
            confidence_score=confidence_score,
            exposure_score=exposure_score,
            asset_criticality_score=asset_criticality_score,
            risk_score=risk_score,
            risk_level=risk_level,
            formula_applied="R = 0.30S + 0.25C + 0.25E + 0.20A",
            is_complete=is_complete,
            missing_factors=missing_factors,
            rationale="\n".join(rationale_parts),
            assessed_at=datetime.utcnow(),
        )

    def assess_batch(
        self,
        entities: list[Dict[str, Any]],
    ) -> list[RiskAssessment]:
        """
        Calculate risk for multiple entities.

        Args:
            entities: List of entity dicts with risk factor fields

        Returns:
            List of RiskAssessment objects
        """
        results = []
        for entity in entities:
            assessment = self.calculate_risk(
                entity_id=entity.get("id", ""),
                entity_type=entity.get("type", "INDICATOR"),
                entity_description=entity.get("description", ""),
                severity_score=entity.get("severity_score", 0.0),
                confidence_score=entity.get("confidence_score", 0.0),
                exposure_score=entity.get("exposure_score"),
                asset_criticality_score=entity.get("asset_criticality_score"),
            )
            results.append(assessment)
        return results
