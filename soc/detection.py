"""
Detection engine for identifying suspicious patterns and behaviors.

Applies deterministic, explainable detection rules to observations,
indicators and threat intelligence to generate investigative leads.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Any, Callable
from enum import Enum


class RuleType(str, Enum):
    """Types of detection rules."""
    INDICATOR_OBSERVATION = "INDICATOR_OBSERVATION"  # Observation matches IOC
    REPEATED_ACTIVITY = "REPEATED_ACTIVITY"  # Pattern of observations
    ANOMALOUS_BEHAVIOR = "ANOMALOUS_BEHAVIOR"  # Deviation from baseline
    THREAT_PATTERN = "THREAT_PATTERN"  # Matches known threat pattern


@dataclass
class DetectionRule:
    """Definition of a detection rule."""
    rule_id: str
    rule_name: str
    description: str
    rule_type: RuleType
    enabled: bool = True
    severity: str = "MEDIUM"  # INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL
    confidence: float = 0.5  # 0.0-1.0
    threshold: Optional[int] = None  # For counting-based rules
    time_window_minutes: Optional[int] = None  # For temporal rules
    conditions: Optional[Dict[str, Any]] = None  # Rule-specific conditions
    logic: Optional[Callable] = None  # Custom evaluation function

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary (excludes callable logic)."""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "description": self.description,
            "rule_type": self.rule_type.value,
            "enabled": self.enabled,
            "severity": self.severity,
            "confidence": self.confidence,
            "threshold": self.threshold,
            "time_window_minutes": self.time_window_minutes,
        }


@dataclass
class DetectionResult:
    """Result of a detection rule match."""
    detection_id: str
    rule_id: str
    rule_name: str
    matched_records: List[str] = field(default_factory=list)  # IDs of matched records
    record_types: List[str] = field(default_factory=list)
    matched_values: List[str] = field(default_factory=list)
    severity: str = "MEDIUM"
    confidence: float = 0.0  # 0.0-1.0
    rationale: str = ""
    supporting_evidence: List[str] = field(default_factory=list)
    detected_at: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "detection_id": self.detection_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "matched_records": self.matched_records,
            "matched_values": self.matched_values,
            "severity": self.severity,
            "confidence": self.confidence,
            "rationale": self.rationale,
            "supporting_evidence": self.supporting_evidence[:5],
            "detected_at": self.detected_at.isoformat(),
        }


class DetectionEngine:
    """Applies detection rules to identify suspicious patterns."""

    def __init__(self):
        """Initialize detection engine with standard rules."""
        self.rules: Dict[str, DetectionRule] = {}
        self._register_standard_rules()

    def _register_standard_rules(self) -> None:
        """Register standard detection rules."""
        # Rule 1: Indicator observed in network
        self.register_rule(
            DetectionRule(
                rule_id="RULE-001",
                rule_name="Known Malicious Indicator Observed",
                description="Observation matches a known malicious indicator",
                rule_type=RuleType.INDICATOR_OBSERVATION,
                severity="HIGH",
                confidence=0.8,
            )
        )

        # Rule 2: Multiple suspicious observations on asset
        self.register_rule(
            DetectionRule(
                rule_id="RULE-002",
                rule_name="Multiple Suspicious Observations",
                description="Multiple suspicious observations detected on same asset",
                rule_type=RuleType.REPEATED_ACTIVITY,
                severity="MEDIUM",
                confidence=0.6,
                threshold=3,
                time_window_minutes=60,
            )
        )

        # Rule 3: Credential-related observation
        self.register_rule(
            DetectionRule(
                rule_id="RULE-003",
                rule_name="Credential-Related Activity Detected",
                description="Observation suggests credential theft or compromise",
                rule_type=RuleType.ANOMALOUS_BEHAVIOR,
                severity="HIGH",
                confidence=0.75,
            )
        )

        # Rule 4: Phishing indicator observed
        self.register_rule(
            DetectionRule(
                rule_id="RULE-004",
                rule_name="Phishing Infrastructure Detected",
                description="Phishing domain or URL observed in network",
                rule_type=RuleType.THREAT_PATTERN,
                severity="HIGH",
                confidence=0.75,
            )
        )

    def register_rule(self, rule: DetectionRule) -> None:
        """Register a detection rule."""
        self.rules[rule.rule_id] = rule

    def get_rule(self, rule_id: str) -> Optional[DetectionRule]:
        """Retrieve a rule by ID."""
        return self.rules.get(rule_id)

    def apply_rule_001_indicator_observation(
        self,
        observations: List[Dict[str, Any]],
        malicious_indicators: List[Dict[str, Any]],
    ) -> List[DetectionResult]:
        """
        Apply RULE-001: Known malicious indicator observed.

        Args:
            observations: List of observation dicts
            malicious_indicators: List of known malicious indicator dicts

        Returns:
            List of DetectionResult objects
        """
        results = []
        rule = self.rules.get("RULE-001")
        if not rule or not rule.enabled:
            return results

        # Build set of indicator values
        malicious_values = {ind["value"] for ind in malicious_indicators}

        # Check each observation for related indicators
        for obs in observations:
            if "related_indicator_ids" not in obs or not obs["related_indicator_ids"]:
                continue

            # Find matching indicators
            matched_indicators = [
                ind for ind in malicious_indicators
                if ind["id"] in obs.get("related_indicator_ids", [])
            ]

            if matched_indicators:
                result = DetectionResult(
                    detection_id=f"DET-{datetime.utcnow().timestamp()}",
                    rule_id="RULE-001",
                    rule_name=rule.rule_name,
                    matched_records=[obs["id"]] + [ind["id"] for ind in matched_indicators],
                    record_types=["OBSERVATION"] + ["INDICATOR"] * len(matched_indicators),
                    matched_values=[ind["value"] for ind in matched_indicators],
                    severity=rule.severity,
                    confidence=rule.confidence,
                    rationale=f"Observation contains {len(matched_indicators)} malicious indicator(s)",
                    supporting_evidence=[
                        f"Indicator {ind['value']} ({ind['indicator_type']}) in observation"
                        for ind in matched_indicators
                    ],
                )
                results.append(result)

        return results

    def apply_rule_002_repeated_activity(
        self,
        observations: List[Dict[str, Any]],
    ) -> List[DetectionResult]:
        """
        Apply RULE-002: Multiple suspicious observations.

        Args:
            observations: List of observation dicts

        Returns:
            List of DetectionResult objects
        """
        results = []
        rule = self.rules.get("RULE-002")
        if not rule or not rule.enabled or not rule.threshold or not rule.time_window_minutes:
            return results

        time_window = timedelta(minutes=rule.time_window_minutes)

        # Group observations by asset
        asset_observations: Dict[str, List[Dict[str, Any]]] = {}
        for obs in observations:
            asset_id = obs.get("asset_id", "unknown")
            if asset_id not in asset_observations:
                asset_observations[asset_id] = []
            asset_observations[asset_id].append(obs)

        # Check each asset for repeated activity
        for asset_id, obs_list in asset_observations.items():
            if len(obs_list) < rule.threshold:
                continue

            # Check temporal proximity
            sorted_obs = sorted(
                obs_list,
                key=lambda o: o.get("timestamp", datetime.utcnow()),
            )

            # Find clusters within time window
            for i, start_obs in enumerate(sorted_obs):
                start_time = start_obs.get("timestamp", datetime.utcnow())
                if isinstance(start_time, str):
                    from datetime import datetime as dt
                    start_time = dt.fromisoformat(start_time)

                cluster = [start_obs]
                for obs in sorted_obs[i + 1 :]:
                    obs_time = obs.get("timestamp", datetime.utcnow())
                    if isinstance(obs_time, str):
                        from datetime import datetime as dt
                        obs_time = dt.fromisoformat(obs_time)

                    if (obs_time - start_time) <= time_window:
                        cluster.append(obs)

                if len(cluster) >= rule.threshold:
                    result = DetectionResult(
                        detection_id=f"DET-{datetime.utcnow().timestamp()}",
                        rule_id="RULE-002",
                        rule_name=rule.rule_name,
                        matched_records=[obs["id"] for obs in cluster],
                        record_types=["OBSERVATION"] * len(cluster),
                        severity=rule.severity,
                        confidence=rule.confidence,
                        rationale=f"Asset {asset_id}: {len(cluster)} observations in {rule.time_window_minutes} minutes",
                        supporting_evidence=[
                            f"Observation {obs['id']} on asset"
                            for obs in cluster
                        ],
                    )
                    results.append(result)
                    break  # Report once per asset

        return results

    def apply_rule_003_credential_activity(
        self,
        observations: List[Dict[str, Any]],
    ) -> List[DetectionResult]:
        """
        Apply RULE-003: Credential-related activity detected.

        Args:
            observations: List of observation dicts

        Returns:
            List of DetectionResult objects
        """
        results = []
        rule = self.rules.get("RULE-003")
        if not rule or not rule.enabled:
            return results

        # Keywords indicating credential activity
        credential_keywords = [
            "password", "credential", "authentication", "login",
            "keylogger", "hash", "dump", "brute", "phishing",
        ]

        for obs in observations:
            description = obs.get("description", "").lower()
            obs_type = obs.get("observation_type", "").lower()

            if any(keyword in description or keyword in obs_type for keyword in credential_keywords):
                result = DetectionResult(
                    detection_id=f"DET-{datetime.utcnow().timestamp()}",
                    rule_id="RULE-003",
                    rule_name=rule.rule_name,
                    matched_records=[obs["id"]],
                    record_types=["OBSERVATION"],
                    severity=rule.severity,
                    confidence=rule.confidence,
                    rationale="Observation description contains credential-related keywords",
                    supporting_evidence=[
                        f"Keyword detected in observation type: {obs.get('observation_type')}",
                        f"Keywords in description: {description[:100]}",
                    ],
                )
                results.append(result)

        return results

    def apply_rule_004_phishing_infrastructure(
        self,
        observations: List[Dict[str, Any]],
        phishing_indicators: Optional[List[Dict[str, Any]]] = None,
    ) -> List[DetectionResult]:
        """
        Apply RULE-004: Phishing infrastructure detected.

        Args:
            observations: List of observation dicts
            phishing_indicators: Optional list of known phishing indicators

        Returns:
            List of DetectionResult objects
        """
        results = []
        rule = self.rules.get("RULE-004")
        if not rule or not rule.enabled:
            return results

        phishing_keywords = ["phishing", "credential harvest", "fake login"]

        for obs in observations:
            description = obs.get("description", "").lower()

            # Check for phishing keywords
            if any(keyword in description for keyword in phishing_keywords):
                result = DetectionResult(
                    detection_id=f"DET-{datetime.utcnow().timestamp()}",
                    rule_id="RULE-004",
                    rule_name=rule.rule_name,
                    matched_records=[obs["id"]],
                    record_types=["OBSERVATION"],
                    severity=rule.severity,
                    confidence=rule.confidence,
                    rationale="Observation matches phishing activity pattern",
                    supporting_evidence=[
                        "Phishing-related terms detected in observation description",
                    ],
                )
                results.append(result)

        return results

    def apply_all_rules(
        self,
        observations: List[Dict[str, Any]],
        indicators: Optional[List[Dict[str, Any]]] = None,
    ) -> List[DetectionResult]:
        """
        Apply all enabled detection rules.

        Args:
            observations: List of observations
            indicators: Optional list of indicators

        Returns:
            Combined list of detection results from all rules
        """
        indicators = indicators or []
        results = []

        # Separate malicious from other indicators
        malicious_indicators = [
            ind for ind in indicators
            if ind.get("threat_category") in [
                "MALWARE", "RANSOMWARE", "PHISHING",
                "CREDENTIAL_THREATS", "DATA_EXPOSURE"
            ]
        ]
        phishing_indicators = [
            ind for ind in indicators
            if ind.get("threat_category") == "PHISHING"
        ]

        # Apply rules
        results.extend(self.apply_rule_001_indicator_observation(observations, malicious_indicators))
        results.extend(self.apply_rule_002_repeated_activity(observations))
        results.extend(self.apply_rule_003_credential_activity(observations))
        results.extend(self.apply_rule_004_phishing_infrastructure(observations, phishing_indicators))

        return results
