"""
Dashboard module for SOC visualization and analytics.

Multi-page Streamlit dashboard integrating Phases 0-5 backend modules.
"""

from dashboard.services import (
    get_dashboard_service,
    DashboardService,
)

__all__ = [
    "DashboardService",
    "get_dashboard_service",
]
