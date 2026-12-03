"""
Threat classification engine.

Classifies indicators and entities into threat categories based on
observed evidence and contextual information.
"""

from typing import List, Optional, Dict, Any
from datetime import datetime
import re

from schemas.enums import ThreatCategory, IndicatorType, ObservationType
from intelligence.results import ClassificationResult


class ThreatClassifier:
    """Classifies threats into evidence-based categories."""

    # Classification rules: pattern matching and evidence-based heuristics
    # Maps indicator characteristics to threat categories
    PHISHING_PATTERNS = [
        r"phishing",
        r"credential.*harvest",
        r"fake.*login",
        r"spearphishing",
        r"email.*phishing",
    ]

    MALWARE_PATTERNS = [
        r"malware",
        r"trojan",
        r"worm",
        r"virus",
        r"payload",
        r"backdoor",
        r"remote.*access",
    ]

    RANSOMWARE_PATTERNS = [
        r"ransomware",
        r"encryption.*attack",
        r"crypto.*locker",
        r"wannacry",
        r"notpetya",
    ]

    CREDENTIAL_THREAT_PATTERNS = [
        r"credential.*dump",
        r"password.*leak",
        r"account.*compromise",
        r"brute.*force",
        r"credential.*stuffing",
        r"keylogger",
    ]

    WEB_THREAT_PATTERNS = [
        r"web.*attack",
        r"sql.*injection",
        r"cross.site.*script",
        r"xss",
        r"exploit.*kit",
        r"malicious.*script",
    ]

    NETWORK_THREAT_PATTERNS = [
        r"network.*attack",
        r"ddos",
        r"botnet",
        r"command.*control",
        r"c2|c&c",
        r"network.*traffic.*anomaly",
    ]

    VULNERABILITY_PATTERNS = [
        r"vulnerability",
        r"cve",
        r"exploit",
        r"unpatched",
        r"zero.day",
    ]

    SOCIAL_ENGINEERING_PATTERNS = [
        r"social.*engineering",
        r"pretexting",
        r"baiting",
        r"vishing",
        r"impersonation",
    ]

    DATA_EXPOSURE_PATTERNS = [
        r"data.*exposure",
        r"data.*leak",
        r"data.*breach",
        r"personally.*identifiable",
        r"pii",
        r"unsecured.*storage",
    ]

    ACCOUNT_SECURITY_PATTERNS = [
        r"account.*security",
        r"mfa.*bypass",
        r"unauthorized.*access",
        r"privilege.*escalation",
        r"lateral.*movement",
    ]

    CATEGORY_PATTERNS = {
        ThreatCategory.PHISHING: PHISHING_PATTERNS,
        ThreatCategory.MALWARE: MALWARE_PATTERNS,
        ThreatCategory.RANSOMWARE: RANSOMWARE_PATTERNS,
        ThreatCategory.CREDENTIAL_THREATS: CREDENTIAL_THREAT_PATTERNS,
        ThreatCategory.WEB_THREATS: WEB_THREAT_PATTERNS,
        ThreatCategory.NETWORK_THREATS: NETWORK_THREAT_PATTERNS,
        ThreatCategory.VULNERABILITY_EXPOSURE: VULNERABILITY_PATTERNS,
        ThreatCategory.SOCIAL_ENGINEERING: SOCIAL_ENGINEERING_PATTERNS,
        ThreatCategory.DATA_EXPOSURE: DATA_EXPOSURE_PATTERNS,
        ThreatCategory.ACCOUNT_SECURITY: ACCOUNT_SECURITY_PATTERNS,
    }

    def __init__(self):
        """Initialize classifier."""
        self.compiled_patterns = {
            category: [re.compile(pattern, re.IGNORECASE) for pattern in patterns]
            for category, patterns in self.CATEGORY_PATTERNS.items()
        }

    def classify(
        self,
        indicator_id: str,
        indicator_type: IndicatorType,
        indicator_value: str,
        normalized_value: Optional[str] = None,
        evidence_text: Optional[str] = None,
        related_observations: Optional[List[Dict[str, Any]]] = None,
    ) -> ClassificationResult:
        """
        Classify an indicator into threat categories.

        Args:
            indicator_id: Unique indicator identifier
            indicator_type: Type of indicator (IP, Domain, URL, Hash, Email)
            indicator_value: Original indicator value
            normalized_value: Normalized representation of indicator
            evidence_text: Text evidence for classification
            related_observations: List of related observation dicts with descriptions

        Returns:
            ClassificationResult with categories, confidence, and rationale
        """
        classifications: List[ThreatCategory] = []
        matched_patterns: Dict[ThreatCategory, List[str]] = {}
        supporting_evidence: List[str] = []

        # Gather evidence from multiple sources
        evidence_sources = []
        if evidence_text:
            evidence_sources.append(evidence_text)

        if related_observations:
            for obs in related_observations:
                if isinstance(obs, dict) and "description" in obs:
                    evidence_sources.append(obs["description"])

        # Pattern matching against evidence
        for evidence in evidence_sources:
            for category, patterns in self.compiled_patterns.items():
                for pattern in patterns:
                    if pattern.search(evidence):
                        if category not in matched_patterns:
                            matched_patterns[category] = []
                        matched_patterns[category].append(evidence[:100])
                        supporting_evidence.append(f"Evidence match: {evidence[:100]}")

        # Type-based heuristics
        # URLs are often web threats or phishing
        if indicator_type == IndicatorType.URL:
            if ThreatCategory.WEB_THREATS not in classifications:
                classifications.append(ThreatCategory.WEB_THREATS)
                matched_patterns[ThreatCategory.WEB_THREATS] = ["Indicator type: URL"]

        # Domains hosting malware or phishing
        if indicator_type == IndicatorType.DOMAIN:
            if ThreatCategory.PHISHING not in classifications:
                classifications.append(ThreatCategory.PHISHING)
                matched_patterns[ThreatCategory.PHISHING] = ["Indicator type: Domain (common phishing vector)"]

        # IPs as C&C servers or attack sources
        if indicator_type == IndicatorType.IP_ADDRESS:
            if ThreatCategory.NETWORK_THREATS not in classifications:
                classifications.append(ThreatCategory.NETWORK_THREATS)
                matched_patterns[ThreatCategory.NETWORK_THREATS] = ["Indicator type: IP Address"]

        # File hashes (malware)
        if indicator_type == IndicatorType.FILE_HASH:
            if ThreatCategory.MALWARE not in classifications:
                classifications.append(ThreatCategory.MALWARE)
                matched_patterns[ThreatCategory.MALWARE] = ["Indicator type: File Hash"]

        # Email addresses (phishing, credential threats)
        if indicator_type == IndicatorType.EMAIL:
            if ThreatCategory.PHISHING not in classifications:
                classifications.append(ThreatCategory.PHISHING)
                matched_patterns[ThreatCategory.PHISHING] = ["Indicator type: Email"]

        # Compile from pattern matches
        for category, matches in matched_patterns.items():
            if category not in classifications:
                classifications.append(category)

        # Sort by confidence (more evidence = higher confidence)
        classifications_with_counts = [
            (cat, len(matched_patterns.get(cat, []))) for cat in classifications
        ]
        classifications_with_counts.sort(key=lambda x: x[1], reverse=True)
        sorted_classifications = [cat for cat, _ in classifications_with_counts]

        # Confidence calculation: based on evidence count
        evidence_count = len(matched_patterns)
        if evidence_count == 0:
            confidence = 0.3  # Type-based classification gives base confidence
            insufficient_evidence = True
        else:
            # Normalize confidence: 0.5 (1 category) to 1.0 (5+ categories)
            confidence = min(0.5 + (evidence_count * 0.1), 1.0)
            insufficient_evidence = confidence < 0.6

        # Build rationale
        rationale_parts = []
        if insufficient_evidence:
            rationale_parts.append("No clear evidence of threat classification.")
        else:
            rationale_parts.append(f"Classified into {len(sorted_classifications)} category(ies).")
            if sorted_classifications:
                rationale_parts.append(f"Primary category: {sorted_classifications[0].value}")

        if not evidence_sources:
            rationale_parts.append("Limited evidence available for classification.")

        return ClassificationResult(
            indicator_id=indicator_id,
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            normalized_value=normalized_value,
            classifications=sorted_classifications,
            primary_classification=sorted_classifications[0] if sorted_classifications else None,
            confidence=confidence,
            insufficient_evidence=insufficient_evidence,
            rationale=" ".join(rationale_parts),
            supporting_evidence=supporting_evidence[:10],  # Limit to 10 items
            assessed_at=datetime.utcnow(),
        )

    def classify_batch(
        self,
        indicators: List[Dict[str, Any]],
    ) -> List[ClassificationResult]:
        """
        Classify multiple indicators.

        Args:
            indicators: List of indicator dicts with id, type, value, evidence fields

        Returns:
            List of ClassificationResult objects
        """
        results = []
        for indicator in indicators:
            result = self.classify(
                indicator_id=indicator.get("id", ""),
                indicator_type=indicator.get("type", IndicatorType.DOMAIN),
                indicator_value=indicator.get("value", ""),
                normalized_value=indicator.get("normalized_value"),
                evidence_text=indicator.get("evidence"),
                related_observations=indicator.get("observations"),
            )
            results.append(result)
        return results
