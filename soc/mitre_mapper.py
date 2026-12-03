"""
MITRE ATT&CK technique mapping based on behavioral evidence.

Maps detection results and observations to MITRE techniques only when
evidence supports the mapping. No external lookups or APIs required.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Optional, Any
from enum import Enum


class MappingStatus(str, Enum):
    """Status of MITRE mapping."""
    AUTOMATED_SUGGESTION = "AUTOMATED_SUGGESTION"
    ANALYST_REVIEWED = "ANALYST_REVIEWED"
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"


@dataclass
class MitreTechnique:
    """MITRE ATT&CK technique reference."""
    technique_id: str  # e.g., T1234
    technique_name: str
    tactic: str  # e.g., Credential Access, Discovery


@dataclass
class MitreMapping:
    """Result of MITRE mapping analysis."""
    mapping_id: str
    technique: MitreTechnique
    detection_id: str
    supporting_evidence: List[str] = field(default_factory=list)
    rationale: str = ""
    mapping_status: MappingStatus = MappingStatus.AUTOMATED_SUGGESTION
    analyst_feedback: Optional[str] = None
    mapped_at: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "mapping_id": self.mapping_id,
            "technique_id": self.technique.technique_id,
            "technique_name": self.technique.technique_name,
            "tactic": self.technique.tactic,
            "supporting_evidence": self.supporting_evidence[:5],
            "rationale": self.rationale,
            "mapping_status": self.mapping_status.value,
            "mapped_at": self.mapped_at.isoformat(),
        }


class MitreMapper:
    """Maps behavioral evidence to MITRE ATT&CK techniques."""

    # Reference data: MITRE techniques (sample subset)
    MITRE_REFERENCE = {
        "T1110": MitreTechnique("T1110", "Brute Force", "Credential Access"),
        "T1555": MitreTechnique("T1555", "Credentials from Password Managers", "Credential Access"),
        "T1056": MitreTechnique("T1056", "Input Capture", "Collection"),
        "T1041": MitreTechnique("T1041", "Exfiltration Over C2 Channel", "Exfiltration"),
        "T1021": MitreTechnique("T1021", "Remote Services", "Lateral Movement"),
        "T1083": MitreTechnique("T1083", "File and Directory Discovery", "Discovery"),
        "T1087": MitreTechnique("T1087", "Account Discovery", "Discovery"),
        "T1566": MitreTechnique("T1566", "Phishing", "Initial Access"),
        "T1566001": MitreTechnique("T1566.001", "Phishing: Spearphishing Attachment", "Initial Access"),
        "T1566002": MitreTechnique("T1566.002", "Phishing: Spearphishing Link", "Initial Access"),
        "T1588": MitreTechnique("T1588", "Obtain Capabilities", "Resource Development"),
    }

    def __init__(self):
        """Initialize MITRE mapper."""
        self.mappings: Dict[str, MitreMapping] = {}

    def _has_sufficient_evidence(
        self,
        detection_description: str,
        technique_keywords: List[str],
    ) -> bool:
        """
        Check if evidence supports technique mapping.

        Args:
            detection_description: Description of detection
            technique_keywords: Keywords indicating technique

        Returns:
            True if evidence is sufficient
        """
        description_lower = detection_description.lower()

        # Require specific behavioral keywords, not just IOC presence
        matched_keywords = [kw for kw in technique_keywords if kw.lower() in description_lower]

        # At least one behavioral keyword required
        return len(matched_keywords) > 0

    def map_phishing_evidence(
        self,
        detection_id: str,
        detection_description: str,
    ) -> Optional[MitreMapping]:
        """
        Map phishing-related detections to T1566.

        Args:
            detection_id: Detection ID
            detection_description: Detection rationale

        Returns:
            MitreMapping if evidence supports phishing technique
        """
        phishing_keywords = ["phishing", "credential harvest", "spearphish", "attachment", "malicious link"]

        if not self._has_sufficient_evidence(detection_description, phishing_keywords):
            return None

        # Determine subtype based on evidence
        if "attachment" in detection_description.lower():
            technique = self.MITRE_REFERENCE["T1566001"]
        elif "link" in detection_description.lower():
            technique = self.MITRE_REFERENCE["T1566002"]
        else:
            technique = self.MITRE_REFERENCE["T1566"]

        mapping = MitreMapping(
            mapping_id=f"MITRE-{datetime.utcnow().timestamp()}",
            technique=technique,
            detection_id=detection_id,
            supporting_evidence=[
                "Detection matched phishing behavior pattern",
                "Observation includes phishing-specific indicators",
            ],
            rationale=f"Evidence supports {technique.technique_name}",
            mapping_status=MappingStatus.AUTOMATED_SUGGESTION,
        )

        self.mappings[mapping.mapping_id] = mapping
        return mapping

    def map_credential_access_evidence(
        self,
        detection_id: str,
        detection_description: str,
    ) -> Optional[MitreMapping]:
        """
        Map credential-related detections to credential access techniques.

        Args:
            detection_id: Detection ID
            detection_description: Detection rationale

        Returns:
            MitreMapping if evidence supports credential access technique
        """
        credential_keywords = [
            "brute force", "password", "keylogger", "credential dump",
            "authentication attack", "password spray",
        ]

        if not self._has_sufficient_evidence(detection_description, credential_keywords):
            return None

        # Determine specific technique
        if "brute" in detection_description.lower():
            technique = self.MITRE_REFERENCE["T1110"]
        elif "keylogger" in detection_description.lower():
            technique = self.MITRE_REFERENCE["T1056"]
        else:
            technique = self.MITRE_REFERENCE["T1555"]

        mapping = MitreMapping(
            mapping_id=f"MITRE-{datetime.utcnow().timestamp()}",
            technique=technique,
            detection_id=detection_id,
            supporting_evidence=[
                "Detection matched credential attack behavior",
                f"Technique {technique.technique_id}: {technique.technique_name}",
            ],
            rationale=f"Evidence supports {technique.technique_name}",
            mapping_status=MappingStatus.AUTOMATED_SUGGESTION,
        )

        self.mappings[mapping.mapping_id] = mapping
        return mapping

    def map_discovery_evidence(
        self,
        detection_id: str,
        detection_description: str,
    ) -> Optional[MitreMapping]:
        """
        Map reconnaissance/discovery detections to discovery techniques.

        Args:
            detection_id: Detection ID
            detection_description: Detection rationale

        Returns:
            MitreMapping if evidence supports discovery technique
        """
        discovery_keywords = [
            "discovery", "reconnaissance", "enumeration",
            "account discovery", "file scan", "directory listing",
        ]

        if not self._has_sufficient_evidence(detection_description, discovery_keywords):
            return None

        technique = self.MITRE_REFERENCE["T1087"]  # Account Discovery (common case)

        mapping = MitreMapping(
            mapping_id=f"MITRE-{datetime.utcnow().timestamp()}",
            technique=technique,
            detection_id=detection_id,
            supporting_evidence=[
                "Detection matched discovery behavior",
                f"Technique {technique.technique_id}: {technique.technique_name}",
            ],
            rationale=f"Evidence supports {technique.technique_name}",
            mapping_status=MappingStatus.AUTOMATED_SUGGESTION,
        )

        self.mappings[mapping.mapping_id] = mapping
        return mapping

    def map_detection_to_techniques(
        self,
        detection_id: str,
        detection_description: str,
        detection_rule: str,
    ) -> List[MitreMapping]:
        """
        Attempt to map detection to applicable MITRE techniques.

        Args:
            detection_id: Detection ID
            detection_description: Detection rationale/description
            detection_rule: Rule name that generated detection

        Returns:
            List of potential MITRE mappings
        """
        mappings = []

        # Apply type-specific mappers
        if "phishing" in detection_rule.lower() or "phishing" in detection_description.lower():
            mapping = self.map_phishing_evidence(detection_id, detection_description)
            if mapping:
                mappings.append(mapping)

        if any(kw in detection_description.lower() for kw in ["credential", "password", "keylog", "brute"]):
            mapping = self.map_credential_access_evidence(detection_id, detection_description)
            if mapping:
                mappings.append(mapping)

        if any(kw in detection_description.lower() for kw in ["discovery", "enumeration", "reconnaissance"]):
            mapping = self.map_discovery_evidence(detection_id, detection_description)
            if mapping:
                mappings.append(mapping)

        return mappings

    def get_mapping(self, mapping_id: str) -> Optional[MitreMapping]:
        """Retrieve mapping by ID."""
        return self.mappings.get(mapping_id)

    def review_mapping(
        self,
        mapping_id: str,
        approved: bool,
        analyst_feedback: Optional[str] = None,
    ) -> bool:
        """
        Analyst review of automated mapping.

        Args:
            mapping_id: Mapping ID
            approved: True to confirm, False to reject
            analyst_feedback: Analyst feedback

        Returns:
            True if successful
        """
        if mapping_id not in self.mappings:
            return False

        mapping = self.mappings[mapping_id]
        if approved:
            mapping.mapping_status = MappingStatus.ANALYST_REVIEWED
        else:
            mapping.mapping_status = MappingStatus.REJECTED

        if analyst_feedback:
            mapping.analyst_feedback = analyst_feedback

        return True

    def list_unreviewed_mappings(self) -> List[MitreMapping]:
        """Get all automated mappings awaiting analyst review."""
        return [
            m for m in self.mappings.values()
            if m.mapping_status == MappingStatus.AUTOMATED_SUGGESTION
        ]
