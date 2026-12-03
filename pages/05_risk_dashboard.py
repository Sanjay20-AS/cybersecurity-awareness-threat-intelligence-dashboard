"""
Risk Dashboard page for SOC Dashboard.

Display risk assessments and scoring rationale.
"""

import streamlit as st
from dashboard.services import get_dashboard_service


def render():
    """Render risk dashboard page."""
    st.set_page_config(
        page_title="Risk Dashboard",
        page_icon="⚠️",
        layout="wide",
    )

    st.title("⚠️ Risk Dashboard")
    st.markdown("---")

    service = get_dashboard_service()

    st.info(
        "⚠️ **Important:** The risk formula is an educational prioritization heuristic, not an industry standard or probability of attack. "
        "Missing risk factors are never fabricated as zeros."
    )

    st.markdown("---")

    # Risk Distribution
    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Risk Assessment Distribution")
        risk_dist = service.get_risk_distribution()
        if risk_dist:
            st.bar_chart(risk_dist)
        else:
            st.info("No risk assessments available")

    with col2:
        st.subheader("Severity Distribution (Assessments)")
        try:
            # Get severity from risk assessments
            assessments = service.get_risk_assessments(limit=1000)
            if assessments:
                severity_counts = {}
                for assessment in assessments:
                    severity = assessment.get('severity', 'Unknown')
                    severity_counts[severity] = severity_counts.get(severity, 0) + 1
                st.bar_chart(severity_counts)
            else:
                st.info("No risk assessments available")
        except Exception:
            st.info("No risk assessment data available")

    st.markdown("---")

    # Risk Assessment Details
    st.subheader("Risk Assessment Records")

    assessments = service.get_risk_assessments(limit=100)
    if assessments:
        # Pagination controls
        page_size = st.slider("Records per page", 5, 50, 10)
        total_pages = (len(assessments) + page_size - 1) // page_size
        page = st.number_input("Page", 1, total_pages, 1)

        start_idx = (page - 1) * page_size
        end_idx = start_idx + page_size
        page_assessments = assessments[start_idx:end_idx]

        for assessment in page_assessments:
            with st.container():
                col1, col2 = st.columns([3, 1])

                with col1:
                    entity_desc = assessment.get('entity_description', 'Unknown')
                    st.write(f"**{entity_desc}**")

                    # Scores
                    risk_level = assessment.get('risk_level', 'Unknown')
                    risk_score = assessment.get('risk_score', 'N/A')
                    severity_score = assessment.get('severity_score', 'N/A')
                    confidence = assessment.get('confidence_score', 'N/A')

                    st.write(f"Risk Level: **{risk_level}** | Risk Score: {risk_score} | Severity: {severity_score} | Confidence: {confidence}")

                with col2:
                    status = assessment.get('assessment_status', 'Unknown')
                    st.write(f"**Status:** {status}")

                # Expandable detail view
                with st.expander("View Assessment Details"):
                    st.write(f"**ID:** {assessment.get('assessment_id', 'N/A')}")
                    st.write(f"**Entity Type:** {assessment.get('entity_type', 'N/A')}")
                    st.write(f"**Entity ID:** {assessment.get('entity_id', 'N/A')}")
                    st.write(f"**Assessment Type:** {assessment.get('assessment_type', 'N/A')}")

                    st.write(f"**Rationale:**")
                    st.write(assessment.get('rationale', 'No rationale provided'))

                    missing_factors = assessment.get('missing_factors', 'None')
                    if missing_factors:
                        st.warning(f"**Missing Factors:** {missing_factors}")

                    if assessment.get('exposure_score'):
                        st.write(f"**Exposure Score:** {assessment.get('exposure_score')}")
                    if assessment.get('asset_criticality_score'):
                        st.write(f"**Asset Criticality Score:** {assessment.get('asset_criticality_score')}")

                st.divider()

        st.caption(f"Showing {len(page_assessments)} of {len(assessments)} assessments")

    else:
        st.info("No risk assessments in database")

    st.markdown("---")

    st.caption(
        "Risk assessments are based on educational heuristics. "
        "Provisional assessments clearly marked. Missing inputs never fabricated."
    )


if __name__ == "__main__":
    render()
