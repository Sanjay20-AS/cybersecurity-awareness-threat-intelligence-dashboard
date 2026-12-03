"""
Asset schema for fictional organizational assets.
"""

from typing import Optional, List
from datetime import datetime
from pydantic import Field

from schemas.base import IdentifiableModel, ProvenanceMetadata


class Asset(IdentifiableModel):
    """
    Organizational asset representation for demonstration and testing.

    Uses only fictional asset names and organizations. Never includes
    real infrastructure details, real IP addresses, or real server names.
    """

    asset_name: str = Field(..., description="Fictional asset name (e.g., DEMO-WEB-01)")
    asset_type: str = Field(..., description="Type of asset (server, workstation, appliance, etc.)")
    environment: str = Field(..., description="Environment (development, staging, production)")
    criticality: str = Field(..., description="Criticality level (low, medium, high, critical)")
    description: Optional[str] = Field(None, description="Description of the asset")
    owner_team: str = Field(..., description="Fictional team or owner")
    tags: List[str] = Field(default_factory=list, description="Tags for categorization")
