"""
IOC Explorer page for SOC Dashboard.

Search and filter indicators of compromise with detailed analysis.
"""

import streamlit as st
from dashboard.services import get_dashboard_service


def render():
    """Render IOC explorer page."""
    st.set_page_config(
        page_title="IOC Explorer",
        page_icon="🔍",
        layout="wide",
    )

    st.title("🔍 IOC Explorer")
    st.markdown("---")

    service = get_dashboard_service()

    # Search controls
    col1, col2 = st.columns(2)

    with col1:
        search_query = st.text_input("Search by indicator value (IP, domain, URL, hash, email)")

    with col2:
        indicator_types = service.get_indicator_type_distribution() if hasattr(service, 'get_indicator_type_distribution') else {}
        selected_type = st.selectbox(
            "Filter by type",
            ["All"] + list(indicator_types.keys()),
        )

    st.markdown("---")

    # Get indicators
    indicators = []
    if search_query:
        indicators = service.search_indicators(search_query)
    elif selected_type != "All":
        indicators = service.get_indicators_by_type(selected_type)
    else:
        indicators = service.indicators.list_all(limit=100) if hasattr(service.indicators, 'list_all') else []

    # Display indicators
    if indicators:
        st.subheader(f"Found {len(indicators)} indicators")

        for ind in indicators:
            with st.container():
                col1, col2, col3 = st.columns([2, 1, 1])

                with col1:
                    st.write(f"**{ind.get('value', 'Unknown')}**")
                    st.caption(ind.get('description', 'No description'))

                with col2:
                    st.write(f"**Type:** {ind.get('indicator_type', 'N/A')}")
                    st.write(f"**Confidence:** {ind.get('confidence', 'N/A')}")

                with col3:
                    severity = ind.get('severity', 'Unknown')
                    st.write(f"**Severity:** {severity}")

                # Expandable detail view
                with st.expander("View Full Details"):
                    st.write(f"**ID:** {ind.get('id', 'N/A')}")
                    st.write(f"**Source:** {ind.get('source', 'N/A')}")
                    st.write(f"**Category:** {ind.get('threat_category', 'N/A')}")
                    st.write(f"**First Observed:** {ind.get('first_observed', 'N/A')}")
                    st.write(f"**Last Observed:** {ind.get('last_observed', 'N/A')}")
                    st.write(f"**Provenance:** {ind.get('provenance', 'N/A')}")

                st.divider()

    else:
        st.info("No indicators found matching your criteria")

    st.markdown("---")
    st.info("⚠️ **Important:** Indicators are treated strictly as data. The presence of an indicator does not prove maliciousness.")
    st.caption("All indicator data is from actual database records. No DNS, URL visits or external lookups performed.")


if __name__ == "__main__":
    render()
