"""
Threat Intelligence page for SOC Dashboard.

Display and search threat feeds with filtering and detail views.
"""

import streamlit as st
from dashboard.services import get_dashboard_service


def render():
    """Render threat intelligence page."""
    st.set_page_config(
        page_title="Threat Intelligence",
        page_icon="🎯",
        layout="wide",
    )

    st.title("🎯 Threat Intelligence")
    st.markdown("---")

    service = get_dashboard_service()

    # Search and filter controls
    col1, col2, col3 = st.columns(3)

    with col1:
        search_query = st.text_input("Search threats by name or description")

    with col2:
        threat_categories = service.threats.count_by_category() if hasattr(service.threats, 'count_by_category') else {}
        selected_category = st.selectbox(
            "Filter by category",
            ["All"] + list(threat_categories.keys()),
        )

    with col3:
        threat_severities = service.threats.count_by_severity() if hasattr(service.threats, 'count_by_severity') else {}
        selected_severity = st.selectbox(
            "Filter by severity",
            ["All"] + list(threat_severities.keys()),
        )

    st.markdown("---")

    # Get threats
    threats = []
    if search_query:
        threats = service.search_threats(search_query)
    elif selected_category != "All":
        threats = service.get_threats_by_category(selected_category)
    elif selected_severity != "All":
        threats = service.get_threats_by_severity(selected_severity)
    else:
        threats = service.get_threats(limit=100)

    # Display threats
    if threats:
        st.subheader(f"Found {len(threats)} threats")

        for threat in threats:
            with st.container():
                col1, col2 = st.columns([3, 1])

                with col1:
                    st.write(f"**{threat.get('threat_name', 'Unknown')}**")
                    st.caption(threat.get('description', 'No description'))

                with col2:
                    severity = threat.get('severity', 'UNKNOWN')
                    category = threat.get('threat_category', 'N/A')
                    st.write(f"**Severity:** {severity}")
                    st.write(f"**Category:** {category}")

                # Expandable detail view
                with st.expander("View Details"):
                    st.write(f"**ID:** {threat.get('id', 'N/A')}")
                    st.write(f"**Assessment Status:** {threat.get('assessment_status', 'N/A')}")
                    st.write(f"**Confidence:** {threat.get('confidence', 'N/A')}")
                    st.write(f"**Analyst Notes:** {threat.get('analyst_notes', 'No notes')}")

                st.divider()

    else:
        st.info("No threats found matching your criteria")

    st.markdown("---")
    st.caption("All threat data is from actual database records. No external data sources accessed.")


if __name__ == "__main__":
    render()
