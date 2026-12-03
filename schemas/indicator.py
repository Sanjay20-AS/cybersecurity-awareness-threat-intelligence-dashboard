"""
Indicator of Compromise (IOC) schema and validation.
"""

import re
from typing import Optional, List
from datetime import datetime
from pydantic import Field, field_validator

from schemas.base import IdentifiableModel, ProvenanceMetadata
from schemas.enums import IndicatorType, ThreatCategory, ConfidenceLevel, SeverityLevel


class Indicator(IdentifiableModel):
    """
    Indicator of Compromise (IOC) model.

    Represents a data point (IP, domain, URL, hash, email) that may be
    associated with malicious activity. Indicators are data only and
    should not be automatically assumed to be malicious.
    """

    indicator_type: IndicatorType = Field(..., description="Type of indicator")
    value: str = Field(..., description="The indicator value")
    description: Optional[str] = Field(None, description="Human-readable description")
    first_observed: datetime = Field(..., description="When this indicator was first observed")
    last_observed: datetime = Field(..., description="When this indicator was last observed")
    source: str = Field(..., description="Source of this indicator")
    confidence: int = Field(..., ge=0, le=100, description="Confidence score (0-100)")
    threat_category: Optional[ThreatCategory] = Field(None, description="Associated threat category")
    severity: Optional[SeverityLevel] = Field(None, description="Severity assessment")
    tags: List[str] = Field(default_factory=list, description="Tags for categorization")

    @field_validator("value")
    @classmethod
    def validate_value(cls, v: str, info) -> str:
        """Validate indicator value based on indicator type."""
        indicator_type = info.data.get("indicator_type")

        if indicator_type == IndicatorType.IP_ADDRESS:
            return cls._validate_ip(v)
        elif indicator_type == IndicatorType.DOMAIN:
            return cls._validate_domain(v)
        elif indicator_type == IndicatorType.URL:
            return cls._validate_url(v)
        elif indicator_type == IndicatorType.FILE_HASH:
            return cls._validate_hash(v)
        elif indicator_type == IndicatorType.EMAIL:
            return cls._validate_email(v)
        elif indicator_type == IndicatorType.SENDER_DOMAIN:
            return cls._validate_domain(v)

        return v

    @staticmethod
    def _validate_ip(ip: str) -> str:
        """Validate IPv4 address format."""
        parts = ip.split(".")
        if len(parts) != 4:
            raise ValueError(f"Invalid IPv4 address: {ip}")

        for part in parts:
            try:
                num = int(part)
                if num < 0 or num > 255:
                    raise ValueError(f"Invalid IPv4 address: {ip}")
            except ValueError:
                raise ValueError(f"Invalid IPv4 address: {ip}")

        return ip

    @staticmethod
    def _validate_domain(domain: str) -> str:
        """Validate domain name format."""
        # Simple domain validation without DNS resolution
        if not domain or len(domain) > 253:
            raise ValueError(f"Invalid domain: {domain}")

        # Check for valid characters and structure
        if not re.match(r'^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$', domain):
            raise ValueError(f"Invalid domain: {domain}")

        return domain

    @staticmethod
    def _validate_url(url: str) -> str:
        """Validate URL format without network access."""
        # Basic URL validation without making requests
        if not url.startswith(("http://", "https://")):
            raise ValueError(f"Invalid URL: {url} (must start with http:// or https://)")

        # Check basic structure
        if len(url) < 10:
            raise ValueError(f"Invalid URL: {url}")

        return url

    @staticmethod
    def _validate_hash(hash_str: str) -> str:
        """Validate hash format (MD5, SHA1, SHA256)."""
        hash_str = hash_str.lower()

        # MD5: 32 hex chars
        if len(hash_str) == 32 and re.match(r'^[a-f0-9]{32}$', hash_str):
            return hash_str

        # SHA1: 40 hex chars
        if len(hash_str) == 40 and re.match(r'^[a-f0-9]{40}$', hash_str):
            return hash_str

        # SHA256: 64 hex chars
        if len(hash_str) == 64 and re.match(r'^[a-f0-9]{64}$', hash_str):
            return hash_str

        raise ValueError(f"Invalid hash format: {hash_str}")

    @staticmethod
    def _validate_email(email: str) -> str:
        """Validate email format."""
        # Simple email validation
        if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
            raise ValueError(f"Invalid email format: {email}")

        return email.lower()

    @field_validator("confidence")
    @classmethod
    def validate_confidence(cls, v: int) -> int:
        """Confidence must be 0-100."""
        if v < 0 or v > 100:
            raise ValueError("Confidence must be between 0 and 100")
        return v

    @field_validator("first_observed", "last_observed")
    @classmethod
    def validate_timestamps(cls, v: datetime) -> datetime:
        """Ensure timestamps are valid datetime objects."""
        if not isinstance(v, datetime):
            raise ValueError("Timestamp must be a datetime object")
        return v
