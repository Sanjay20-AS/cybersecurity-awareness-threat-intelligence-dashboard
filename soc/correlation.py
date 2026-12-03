"""
Correlation engine for identifying relationships between records.

Correlates observations, indicators, assets, threats, and vulnerabilities
to identify investigative leads and suspicious patterns.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Any, Set
from enum import Enum


class CorrelationSignal(str, Enum):
    """Types of correlation signals."""
    SHARED_INDICATOR = "SHARED_INDICATOR"
    SHARED_ASSET = "SHARED_ASSET"
    TIME_PROXIMITY = "TIME_PROXIMITY"
    THREAT_LINK = "THREAT_LINK"
    VULNERABILITY_EXPOSURE = "VULNERABILITY_EXPOSURE"
    REPEATED_ACTIVITY = "REPEATED_ACTIVITY"


@dataclass
class CorrelationResult:
    """Result of correlation analysis."""
    correlation_id: str
    signal_type: CorrelationSignal
    source_records: List[str] = field(default_factory=list)  # IDs of correlated records
    record_types: List[str] = field(default_factory=list)    # Types of correlated records
    shared_attributes: Dict[str, Any] = field(default_factory=dict)  # What they share
    confidence: float = 0.0  # 0.0-1.0
    rationale: str = ""
    supporting_evidence: List[str] = field(default_factory=list)
    detected_at: datetime = field(default_factory=datetime.utcnow)
    is_duplicate: bool = False  # Flag for deduplication

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "correlation_id": self.correlation_id,
            "signal_type": self.signal_type.value,
            "source_records": self.source_records,
            "record_types": self.record_types,
            "shared_attributes": self.shared_attributes,
            "confidence": self.confidence,
            "rationale": self.rationale,
            "supporting_evidence": self.supporting_evidence[:5],
            "detected_at": self.detected_at.isoformat(),
            "is_duplicate": self.is_duplicate,
        }


class CorrelationEngine:
    """Identifies relationships between existing records."""

    def __init__(self, time_window_hours: int = 24):
        """
        Initialize correlation engine.

        Args:
            time_window_hours: Time window for temporal correlation
        """
        self.time_window = timedelta(hours=time_window_hours)
        self.correlation_cache: Set[str] = set()

    def correlate_by_shared_indicator(
        self,
        observations: List[Dict[str, Any]],
    ) -> List[CorrelationResult]:
        """
        Find observations sharing the same indicator.

        Args:
            observations: List of observation dicts with related_indicator_ids

        Returns:
            List of CorrelationResult objects
        """
        results = []
        indicator_to_observations: Dict[str, List[str]] = {}

        # Build indicator → observations map
        for obs in observations:
            if "related_indicator_ids" not in obs or not obs["related_indicator_ids"]:
                continue

            for indicator_id in obs["related_indicator_ids"]:
                if indicator_id not in indicator_to_observations:
                    indicator_to_observations[indicator_id] = []
                indicator_to_observations[indicator_id].append(obs["id"])

        # Create correlations for indicators with multiple observations
        for indicator_id, obs_ids in indicator_to_observations.items():
            if len(obs_ids) < 2:
                continue

            # Avoid duplicates
            correlation_key = f"SHARED_INDICATOR:{indicator_id}:{','.join(sorted(obs_ids))}"
            if correlation_key in self.correlation_cache:
                continue
            self.correlation_cache.add(correlation_key)

            result = CorrelationResult(
                correlation_id=f"CORR-{datetime.utcnow().timestamp()}",
                signal_type=CorrelationSignal.SHARED_INDICATOR,
                source_records=obs_ids,
                record_types=["OBSERVATION"] * len(obs_ids),
                shared_attributes={"indicator_id": indicator_id},
                confidence=0.8,
                rationale=f"Multiple observations ({len(obs_ids)}) contain the same indicator {indicator_id}",
                supporting_evidence=[
                    f"Observation {obs_id} references indicator {indicator_id}"
                    for obs_id in obs_ids
                ],
            )
            results.append(result)

        return results

    def correlate_by_shared_asset(
        self,
        observations: List[Dict[str, Any]],
        assets_map: Optional[Dict[str, str]] = None,
    ) -> List[CorrelationResult]:
        """
        Find observations on the same asset.

        Args:
            observations: List of observation dicts (may include asset references)
            assets_map: Optional map of asset_id → asset_name for context

        Returns:
            List of CorrelationResult objects
        """
        results = []
        asset_to_observations: Dict[str, List[str]] = {}

        # Build asset → observations map (if observations track assets)
        for obs in observations:
            if "asset_id" not in obs or not obs["asset_id"]:
                continue

            asset_id = obs["asset_id"]
            if asset_id not in asset_to_observations:
                asset_to_observations[asset_id] = []
            asset_to_observations[asset_id].append(obs["id"])

        # Create correlations for assets with multiple observations
        for asset_id, obs_ids in asset_to_observations.items():
            if len(obs_ids) < 2:
                continue

            correlation_key = f"SHARED_ASSET:{asset_id}:{','.join(sorted(obs_ids))}"
            if correlation_key in self.correlation_cache:
                continue
            self.correlation_cache.add(correlation_key)

            asset_name = assets_map.get(asset_id, asset_id) if assets_map else asset_id

            result = CorrelationResult(
                correlation_id=f"CORR-{datetime.utcnow().timestamp()}",
                signal_type=CorrelationSignal.SHARED_ASSET,
                source_records=obs_ids,
                record_types=["OBSERVATION"] * len(obs_ids),
                shared_attributes={"asset_id": asset_id, "asset_name": asset_name},
                confidence=0.75,
                rationale=f"Multiple observations ({len(obs_ids)}) on asset {asset_name}",
                supporting_evidence=[
                    f"Observation {obs_id} detected on asset {asset_name}"
                    for obs_id in obs_ids
                ],
            )
            results.append(result)

        return results

    def correlate_by_time_proximity(
        self,
        observations: List[Dict[str, Any]],
        time_window_minutes: Optional[int] = None,
    ) -> List[CorrelationResult]:
        """
        Find observations within a time window.

        Args:
            observations: List of observation dicts with timestamps
            time_window_minutes: Override default time window

        Returns:
            List of CorrelationResult objects
        """
        results = []
        time_window = timedelta(minutes=time_window_minutes) if time_window_minutes else self.time_window

        # Sort by timestamp
        sorted_obs = sorted(
            observations,
            key=lambda o: o.get("timestamp", datetime.utcnow()),
            reverse=False
        )

        # Find clusters of observations within time window
        for i, obs1 in enumerate(sorted_obs):
            if "timestamp" not in obs1:
                continue

            ts1 = obs1["timestamp"]
            if isinstance(ts1, str):
                from datetime import datetime as dt
                ts1 = dt.fromisoformat(ts1)

            cluster = [obs1["id"]]

            for obs2 in sorted_obs[i + 1 :]:
                if "timestamp" not in obs2:
                    continue

                ts2 = obs2["timestamp"]
                if isinstance(ts2, str):
                    from datetime import datetime as dt
                    ts2 = dt.fromisoformat(ts2)

                if (ts2 - ts1) <= time_window:
                    cluster.append(obs2["id"])
                else:
                    break

            # Create correlation if cluster has 2+ observations
            if len(cluster) >= 2:
                correlation_key = f"TIME_PROXIMITY:{','.join(sorted(cluster))}"
                if correlation_key in self.correlation_cache:
                    continue
                self.correlation_cache.add(correlation_key)

                result = CorrelationResult(
                    correlation_id=f"CORR-{datetime.utcnow().timestamp()}",
                    signal_type=CorrelationSignal.TIME_PROXIMITY,
                    source_records=cluster,
                    record_types=["OBSERVATION"] * len(cluster),
                    shared_attributes={"time_window_minutes": time_window_minutes or 24 * 60},
                    confidence=0.6,
                    rationale=f"Observations occurred within {time_window_minutes or 24 * 60} minutes",
                    supporting_evidence=[
                        f"Observation {obs_id} timestamp within window"
                        for obs_id in cluster
                    ],
                )
                results.append(result)

        return results

    def correlate_threat_to_indicators(
        self,
        threat: Dict[str, Any],
        indicators: List[Dict[str, Any]],
    ) -> Optional[CorrelationResult]:
        """
        Find indicators associated with a threat.

        Args:
            threat: Threat dict with related_indicators
            indicators: List of indicator dicts

        Returns:
            CorrelationResult if threat has related indicators
        """
        if "related_indicators" not in threat or not threat["related_indicators"]:
            return None

        related_ids = threat["related_indicators"]
        if not related_ids:
            return None

        # Verify indicators exist
        indicator_ids = [ind["id"] for ind in indicators]
        matched_ids = [ind_id for ind_id in related_ids if ind_id in indicator_ids]

        if not matched_ids:
            return None

        correlation_key = f"THREAT_LINK:{threat['id']}:{','.join(sorted(matched_ids))}"
        if correlation_key in self.correlation_cache:
            return None
        self.correlation_cache.add(correlation_key)

        return CorrelationResult(
            correlation_id=f"CORR-{datetime.utcnow().timestamp()}",
            signal_type=CorrelationSignal.THREAT_LINK,
            source_records=[threat["id"]] + matched_ids,
            record_types=["THREAT"] + ["INDICATOR"] * len(matched_ids),
            shared_attributes={"threat_id": threat["id"], "indicator_count": len(matched_ids)},
            confidence=0.85,
            rationale=f"Threat {threat.get('threat_name', 'Unknown')} linked to {len(matched_ids)} indicators",
            supporting_evidence=[
                f"Threat references indicator {ind_id}" for ind_id in matched_ids
            ],
        )

    def correlate_vulnerability_to_assets(
        self,
        vulnerability: Dict[str, Any],
        assets: List[Dict[str, Any]],
    ) -> Optional[CorrelationResult]:
        """
        Find assets vulnerable to a CVE.

        Args:
            vulnerability: Vulnerability dict with affected_product
            assets: List of asset dicts

        Returns:
            CorrelationResult if assets match vulnerable product
        """
        if "affected_product" not in vulnerability:
            return None

        affected_product = vulnerability["affected_product"].lower()
        matched_assets = [
            asset for asset in assets
            if affected_product in asset.get("asset_type", "").lower()
            or affected_product in asset.get("asset_name", "").lower()
        ]

        if not matched_assets:
            return None

        matched_ids = [asset["id"] for asset in matched_assets]
        correlation_key = f"VULN_EXPOSURE:{vulnerability['id']}:{','.join(sorted(matched_ids))}"
        if correlation_key in self.correlation_cache:
            return None
        self.correlation_cache.add(correlation_key)

        return CorrelationResult(
            correlation_id=f"CORR-{datetime.utcnow().timestamp()}",
            signal_type=CorrelationSignal.VULNERABILITY_EXPOSURE,
            source_records=[vulnerability["id"]] + matched_ids,
            record_types=["VULNERABILITY"] + ["ASSET"] * len(matched_assets),
            shared_attributes={
                "vulnerability_id": vulnerability["id"],
                "affected_product": affected_product,
                "asset_count": len(matched_assets),
            },
            confidence=0.7,
            rationale=f"Vulnerability {vulnerability.get('cve_id', 'Unknown')} affects {len(matched_assets)} assets",
            supporting_evidence=[
                f"Asset {asset['asset_name']} runs {affected_product}"
                for asset in matched_assets
            ],
        )
