"""
Threat Analytics page for SOC Dashboard.

Analytical views and charts based on real database records.
"""

import streamlit as st
from dashboard.services import get_dashboard_service


def render():
    """Render threat analytics page."""
    st.set_page_config(
        page_title="Threat Analytics",
        page_icon="📈",
        layout="wide",
    )

    st.title("📈 Threat Analytics")
    st.markdown("---")

    service = get_dashboard_service()

    # Threat Category Distribution
    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Threat Category Distribution")
        category_dist = service.get_threat_category_distribution()
        if category_dist:
            st.bar_chart(category_dist)
        else:
            st.info("No threat category data available")

    with col2:
        st.subheader("Threat Severity Distribution")
        severity_dist = service.get_threat_severity_distribution()
        if severity_dist:
            st.bar_chart(severity_dist)
        else:
            st.info("No threat severity data available")

    st.markdown("---")

    # Indicator Type Distribution
    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Indicator Type Distribution")
        ind_dist = service.get_indicator_type_distribution()
        if ind_dist:
            st.bar_chart(ind_dist)
        else:
            st.info("No indicator data available")

    with col2:
        st.subheader("Alert Status Distribution")
        alert_dist = service.get_alert_status_distribution()
        if alert_dist:
            st.bar_chart(alert_dist)
        else:
            st.info("No alert data available")

    st.markdown("---")

    # Investigation Status Distribution
    st.subheader("Investigation Status Distribution")
    inv_dist = service.get_investigation_status_distribution()
    if inv_dist:
        st.bar_chart(inv_dist)
    else:
        st.info("No investigation data available")

    st.markdown("---")

    # Threat Trends
    st.subheader("Threat Trends (Last 30 Days)")
    trends = service.get_threat_trends(days=30)
    if trends:
        # Create simple trend chart data
        trend_counts = {}
        for date_str, threat_list in sorted(trends.items()):
            trend_counts[date_str] = len(threat_list)
        st.line_chart(trend_counts)
    else:
        st.info("No trend data available")

    st.markdown("---")

    st.info("📊 Analytics based on actual database records")
    st.caption("Charts display synthetic/demonstration data only. For real-world deployments, connect to production data sources.")


if __name__ == "__main__":
    render()
