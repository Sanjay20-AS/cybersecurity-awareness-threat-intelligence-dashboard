"""
SOC Alerts page for SOC Dashboard.

Alert listing, search, filtering, and status management.
"""

import streamlit as st
from dashboard.services import get_dashboard_service
from schemas.enums import AlertStatus


def render():
    """Render SOC alerts page."""
    st.set_page_config(
        page_title="SOC Alerts",
        page_icon="🚨",
        layout="wide",
    )

    st.title("🚨 SOC Alerts")
    st.markdown("---")

    service = get_dashboard_service()

    # Filter controls
    col1, col2, col3 = st.columns(3)

    with col1:
        status_filter = st.selectbox(
            "Filter by status",
            ["All"] + [s.value for s in AlertStatus],
        )

    with col2:
        severity_dist = service.get_alert_distribution() if hasattr(service, 'get_alert_distribution') else {}
        severity_filter = st.selectbox(
            "Filter by severity",
            ["All"] + list(severity_dist.keys()),
        )

    with col3:
        search_query = st.text_input("Search by alert title")

    st.markdown("---")

    # Get alerts
    alerts = []
    if search_query:
        alerts = service.alerts.list_all(limit=100)
        alerts = [a for a in alerts if search_query.lower() in a.get('alert_title', '').lower()]
    elif status_filter != "All":
        alerts = service.get_alerts_by_status(status_filter)
    elif severity_filter != "All":
        alerts = service.get_alerts_by_severity(severity_filter)
    else:
        alerts = service.get_alerts(limit=100)

    # Display alerts
    if alerts:
        st.subheader(f"Showing {len(alerts)} alerts")

        for alert in alerts:
            with st.container():
                col1, col2, col3 = st.columns([2, 1, 1])

                with col1:
                    st.write(f"**{alert.get('alert_title', 'Unknown Alert')}**")
                    st.caption(alert.get('description', 'No description'))

                with col2:
                    severity = alert.get('severity', 'Unknown')
                    st.write(f"**Severity:** {severity}")

                with col3:
                    status = alert.get('alert_status', 'NEW')
                    st.write(f"**Status:** {status}")

                # Expandable detail and actions
                with st.expander("View Details & Actions"):
                    st.write(f"**ID:** {alert.get('id', 'N/A')}")
                    st.write(f"**Detection Time:** {alert.get('detection_time', 'N/A')}")
                    st.write(f"**Source:** {alert.get('source', 'N/A')}")
                    st.write(f"**Confidence:** {alert.get('confidence', 'N/A')}")

                    # Status update action
                    col1, col2 = st.columns(2)

                    with col1:
                        new_status = st.selectbox(
                            "Update status",
                            [s.value for s in AlertStatus],
                            key=f"status_{alert.get('id')}",
                        )

                    with col2:
                        if st.button("Save Status", key=f"btn_{alert.get('id')}"):
                            if service.update_alert_status(alert.get('id'), new_status):
                                st.success("Alert status updated!")
                                st.rerun()
                            else:
                                st.error("Failed to update alert status")

                st.divider()

    else:
        st.info("No alerts found matching your filters")

    st.markdown("---")

    st.info("ℹ️ Alerts are generated from detection rules. Creating an alert does NOT automatically create an incident.")
    st.caption("All alert data is from actual database records.")


if __name__ == "__main__":
    render()
