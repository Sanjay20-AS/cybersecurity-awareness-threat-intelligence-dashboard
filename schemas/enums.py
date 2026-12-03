"""
Enumeration types for threat intelligence data models.

Defines standardized categories, severity levels, and status values
across the threat intelligence pipeline.
"""

from enum import Enum


class IndicatorType(str, Enum):
    """Types of indicators of compromise."""
    IP_ADDRESS = "IP_ADDRESS"
    DOMAIN = "DOMAIN"
    URL = "URL"
    FILE_HASH = "FILE_HASH"
    EMAIL = "EMAIL"
    SENDER_DOMAIN = "SENDER_DOMAIN"


class ThreatCategory(str, Enum):
    """Categories of threat types."""
    PHISHING = "PHISHING"
    MALWARE = "MALWARE"
    RANSOMWARE = "RANSOMWARE"
    CREDENTIAL_THREATS = "CREDENTIAL_THREATS"
    WEB_THREATS = "WEB_THREATS"
    NETWORK_THREATS = "NETWORK_THREATS"
    VULNERABILITY_EXPOSURE = "VULNERABILITY_EXPOSURE"
    SOCIAL_ENGINEERING = "SOCIAL_ENGINEERING"
    DATA_EXPOSURE = "DATA_EXPOSURE"
    ACCOUNT_SECURITY = "ACCOUNT_SECURITY"


class SeverityLevel(str, Enum):
    """Severity assessment levels."""
    INFORMATIONAL = "INFORMATIONAL"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ConfidenceLevel(str, Enum):
    """Confidence assessment levels for indicators and threats."""
    VERY_LOW = "VERY_LOW"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    VERY_HIGH = "VERY_HIGH"


class ObservationType(str, Enum):
    """Types of security observations."""
    NETWORK_TRAFFIC = "NETWORK_TRAFFIC"
    FILE_ACTIVITY = "FILE_ACTIVITY"
    PROCESS_EXECUTION = "PROCESS_EXECUTION"
    AUTHENTICATION = "AUTHENTICATION"
    EMAIL_MESSAGE = "EMAIL_MESSAGE"
    WEB_ACTIVITY = "WEB_ACTIVITY"
    SYSTEM_EVENT = "SYSTEM_EVENT"
    ENDPOINT_DETECTION = "ENDPOINT_DETECTION"
    THREAT_FEED = "THREAT_FEED"
    MANUAL_REPORT = "MANUAL_REPORT"


class AssessmentStatus(str, Enum):
    """Status of threat assessment."""
    SUGGESTED = "SUGGESTED"
    ANALYST_REVIEWED = "ANALYST_REVIEWED"
    CONFIRMED = "CONFIRMED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class AlertStatus(str, Enum):
    """Status of a security alert."""
    NEW = "NEW"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    INVESTIGATING = "INVESTIGATING"
    DISMISSED = "DISMISSED"
    RESOLVED = "RESOLVED"


class IncidentStatus(str, Enum):
    """Status of a security incident."""
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    REMEDIATED = "REMEDIATED"
    CLOSED = "CLOSED"


class AwarenessCategory(str, Enum):
    """Categories for security awareness training."""
    PHISHING = "PHISHING"
    PASSWORD_SECURITY = "PASSWORD_SECURITY"
    SOCIAL_ENGINEERING = "SOCIAL_ENGINEERING"
    DATA_PROTECTION = "DATA_PROTECTION"
    INCIDENT_REPORTING = "INCIDENT_REPORTING"
    DEVICE_SECURITY = "DEVICE_SECURITY"
    NETWORK_SECURITY = "NETWORK_SECURITY"
    AUTHENTICATION = "AUTHENTICATION"
    COMPLIANCE = "COMPLIANCE"
    GENERAL = "GENERAL"


class AwarenessDifficulty(str, Enum):
    """Difficulty levels for awareness questions."""
    BEGINNER = "BEGINNER"
    INTERMEDIATE = "INTERMEDIATE"
    ADVANCED = "ADVANCED"
