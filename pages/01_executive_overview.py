"""
Executive Overview page for SOC Dashboard.

Displays key metrics and recent activity derived from actual database records.
"""

import streamlit as st
from dashboard.services import get_dashboard_service


def render():
    """Render executive overview page."""
    st.set_page_config(
        page_title="Executive Overview",
        page_icon="📊",
        layout="wide",
    )

    st.title("📊 Executive Overview")
    st.markdown("---")

    service = get_dashboard_service()

    # Get metrics
    metrics = service.get_executive_metrics()

    # Display KPIs
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric(
            "Total Indicators",
            metrics["total_indicators"],
            help="Indicators of compromise in database"
        )

    with col2:
        st.metric(
            "Total Alerts",
            metrics["total_alerts"],
            help="Security alerts generated"
        )

    with col3:
        st.metric(
            "Active Investigations",
            service.get_active_investigations_count(),
            help="Open or in-progress investigations"
        )

    with col4:
        st.metric(
            "Total Threats",
            metrics["total_threats"],
            help="Threat assessments in database"
        )

    st.markdown("---")

    # Alert and Investigation Distribution
    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Alert Status Distribution")
        alert_dist = service.get_alert_distribution()
        if alert_dist:
            st.bar_chart(alert_dist)
        else:
            st.info("No alerts in database")

    with col2:
        st.subheader("Investigation Status Distribution")
        inv_dist = service.get_investigation_distribution()
        if inv_dist:
            st.bar_chart(inv_dist)
        else:
            st.info("No investigations in database")

    st.markdown("---")

    # Risk and Severity Distribution
    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Risk Assessment Distribution")
        risk_dist = service.get_risk_distribution()
        if risk_dist:
            st.bar_chart(risk_dist)
        else:
            st.info("No risk assessments in database")

    with col2:
        st.subheader("Severity Distribution")
        sev_dist = service.get_severity_distribution()
        if sev_dist:
            st.bar_chart(sev_dist)
        else:
            st.info("No severity data in database")

    st.markdown("---")

    # Recent Activity
    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Recent Alerts")
        recent_alerts = service.get_recent_alerts(limit=5)
        if recent_alerts:
            for alert in recent_alerts:
                with st.container():
                    st.write(f"**{alert.get('alert_title', 'Unknown')}**")
                    st.caption(f"Status: {alert.get('alert_status', 'N/A')} | Severity: {alert.get('severity', 'N/A')}")
        else:
            st.info("No recent alerts")

    with col2:
        st.subheader("Recent Investigations")
        recent_invs = service.get_recent_investigations(limit=5)
        if recent_invs:
            for inv in recent_invs:
                with st.container():
                    st.write(f"**{inv.get('incident_title', 'Unknown')}**")
                    st.caption(f"Status: {inv.get('investigation_status', 'N/A')} | Severity: {inv.get('severity', 'N/A')}")
        else:
            st.info("No recent investigations")

    st.markdown("---")

    # Footer
    st.caption("All metrics derived from actual database records. Synthetic/demonstration data only.")


if __name__ == "__main__":
    render()
