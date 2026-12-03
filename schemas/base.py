"""
Base models and common validation logic for threat intelligence schemas.
"""

from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field


class BaseModel_(BaseModel):
    """Base model with common configuration."""

    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }
        validate_assignment = True
        use_enum_values = False


class ProvenanceMetadata(BaseModel_):
    """Metadata about data source and provenance."""
    source: str = Field(..., description="Source of the data")
    collected_at: datetime = Field(..., description="When the data was collected")
    feed_name: Optional[str] = Field(None, description="Name of threat feed, if applicable")
    analyst: Optional[str] = Field(None, description="Analyst who processed the data")
    confidence_level: Optional[str] = Field(None, description="Confidence in the data")


class IdentifiableModel(BaseModel_):
    """Base model for entities with unique identifiers."""
    id: str = Field(..., description="Unique identifier")
    created_at: datetime = Field(default_factory=datetime.utcnow, description="Creation timestamp")
    updated_at: Optional[datetime] = Field(None, description="Last update timestamp")
    provenance: ProvenanceMetadata = Field(..., description="Data source and provenance")
