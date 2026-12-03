"""
MITRE ATT&CK page for SOC Dashboard.

Display MITRE ATT&CK technique mappings with analyst review capabilities.
"""

import streamlit as st
from dashboard.services import get_dashboard_service


def render():
    """Render MITRE ATT&CK page."""
    st.set_page_config(
        page_title="MITRE ATT&CK",
        page_icon="🗺️",
        layout="wide",
    )

    st.title("🗺️ MITRE ATT&CK Mappings")
    st.markdown("---")

    service = get_dashboard_service()

    st.info(
        "⚠️ **Important:** Mappings are evidence-based only. Techniques are never inferred from IOCs alone. "
        "All mappings require analyst review and confirmation."
    )

    st.markdown("---")

    # Filter controls
    col1, col2 = st.columns(2)

    with col1:
        status_filter = st.selectbox(
            "Filter by mapping status",
            ["All", "AUTOMATED_SUGGESTION", "ANALYST_REVIEWED", "CONFIRMED", "REJECTED"],
        )

    with col2:
        search_query = st.text_input("Search by technique name")

    st.markdown("---")

    # Get mappings
    mappings = []
    if search_query:
        all_mappings = service.get_mitre_mappings(limit=1000)
        mappings = [
            m for m in all_mappings
            if search_query.lower() in m.get('mitre_technique_name', '').lower()
        ]
    elif status_filter != "All":
        mappings = service.get_mappings_by_status(status_filter)
    else:
        mappings = service.get_mitre_mappings(limit=100)

    # Display mappings
    if mappings:
        st.subheader(f"Showing {len(mappings)} MITRE mappings")

        for mapping in mappings:
            with st.container():
                col1, col2, col3 = st.columns([2, 1, 1])

                with col1:
                    technique_id = mapping.get('mitre_technique_id', 'Unknown')
                    technique_name = mapping.get('mitre_technique_name', 'Unknown')
                    st.write(f"**{technique_id}: {technique_name}**")

                with col2:
                    tactic = mapping.get('tactic', 'Unknown')
                    st.write(f"**Tactic:** {tactic}")

                with col3:
                    status = mapping.get('mapping_status', 'AUTOMATED_SUGGESTION')
                    # Color-code status
                    if status == "CONFIRMED":
                        st.write(f"✅ **{status}**")
                    elif status == "ANALYST_REVIEWED":
                        st.write(f"👁️ **{status}**")
                    elif status == "REJECTED":
                        st.write(f"❌ **{status}**")
                    else:
                        st.write(f"💡 **{status}**")

                # Expandable detail and actions
                with st.expander("View Evidence & Review"):
                    st.write(f"**ID:** {mapping.get('mapping_id', 'N/A')}")
                    st.write(f"**Investigation ID:** {mapping.get('investigation_id', 'N/A')}")
                    st.write(f"**Confidence Score:** {mapping.get('confidence_score', 'N/A')}")

                    st.write("**Evidence Summary:**")
                    st.write(mapping.get('evidence_summary', 'No evidence provided'))

                    if mapping.get('analyst_notes'):
                        st.write("**Analyst Notes:**")
                        st.write(mapping.get('analyst_notes'))

                    st.write(f"**Mapped At:** {mapping.get('mapped_at', 'N/A')}")
                    if mapping.get('reviewed_at'):
                        st.write(f"**Reviewed By:** {mapping.get('reviewed_by', 'Unknown')} at {mapping.get('reviewed_at')}")

                    # Analyst review actions (only for non-confirmed mappings)
                    if mapping.get('mapping_status') != "CONFIRMED" and mapping.get('mapping_status') != "REJECTED":
                        st.write("---")
                        st.write("**Analyst Review:**")

                        col1, col2 = st.columns(2)

                        with col1:
                            review_action = st.selectbox(
                                "Review decision",
                                ["ANALYST_REVIEWED", "CONFIRMED", "REJECTED"],
                                key=f"review_{mapping.get('mapping_id')}",
                            )

                        review_notes = st.text_area(
                            "Analyst notes",
                            key=f"notes_{mapping.get('mapping_id')}",
                        )

                        if st.button("Submit Review", key=f"btn_{mapping.get('mapping_id')}"):
                            # Submit the review
                            success = service.update_mitre_mapping_review(
                                mapping.get('mapping_id'),
                                review_action,
                                analyst_name="dashboard_analyst",
                                notes=review_notes if review_notes else None,
                            )
                            if success:
                                st.success("Review submitted and persisted to database")
                                st.rerun()
                            else:
                                st.error("Failed to submit review - check logs for details")

                st.divider()

    else:
        st.info("No MITRE mappings found matching your criteria")

    st.markdown("---")

    st.info(
        "📌 Mapping Status Legend:\n"
        "- 💡 AUTOMATED_SUGGESTION: Suggested by system, requires analyst review\n"
        "- 👁️ ANALYST_REVIEWED: Reviewed by analyst, awaiting confirmation\n"
        "- ✅ CONFIRMED: Analyst confirmed this technique applies\n"
        "- ❌ REJECTED: Analyst determined technique does not apply"
    )

    st.caption("All MITRE mappings use local reference data. No external API calls performed.")


if __name__ == "__main__":
    render()
