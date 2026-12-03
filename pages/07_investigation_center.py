"""
Investigation Center page for SOC Dashboard.

Investigation listing, detail views, and status management.
"""

import streamlit as st
from dashboard.services import get_dashboard_service
from schemas.enums import IncidentStatus


def render():
    """Render investigation center page."""
    st.set_page_config(
        page_title="Investigation Center",
        page_icon="🔎",
        layout="wide",
    )

    st.title("🔎 Investigation Center")
    st.markdown("---")

    service = get_dashboard_service()

    # Filter controls
    status_dist = service.get_investigation_distribution() if hasattr(service, 'get_investigation_distribution') else {}

    col1, col2 = st.columns(2)

    with col1:
        status_filter = st.selectbox(
            "Filter by status",
            ["All"] + list(status_dist.keys()),
        )

    with col2:
        search_query = st.text_input("Search by incident title")

    st.markdown("---")

    # Get investigations
    investigations = []
    if search_query:
        all_invs = service.get_investigations(limit=1000)
        investigations = [i for i in all_invs if search_query.lower() in i.get('incident_title', '').lower()]
    elif status_filter != "All":
        # Filter by status
        all_invs = service.get_investigations(limit=1000)
        investigations = [i for i in all_invs if i.get('investigation_status', '') == status_filter]
    else:
        investigations = service.get_investigations(limit=100)

    # Display investigations
    if investigations:
        st.subheader(f"Showing {len(investigations)} investigations")

        for inv in investigations:
            with st.container():
                col1, col2, col3 = st.columns([2, 1, 1])

                with col1:
                    st.write(f"**{inv.get('incident_title', 'Unknown Investigation')}**")
                    st.caption(inv.get('incident_description', 'No description'))

                with col2:
                    severity = inv.get('severity', 'Unknown')
                    st.write(f"**Severity:** {severity}")

                with col3:
                    status = inv.get('investigation_status', 'OPEN')
                    st.write(f"**Status:** {status}")

                # Expandable detail and actions
                with st.expander("View Details & Actions"):
                    st.write(f"**ID:** {inv.get('investigation_id', 'N/A')}")
                    st.write(f"**Start Time:** {inv.get('investigation_start_time', 'N/A')}")
                    if inv.get('investigation_close_time'):
                        st.write(f"**Close Time:** {inv.get('investigation_close_time')}")

                    # Evidence
                    evidence = service.get_investigation_evidence(inv.get('investigation_id'))
                    if evidence:
                        st.subheader("Evidence")
                        for ev in evidence:
                            st.write(f"- **{ev.get('entity_description', 'Unknown')}** ({ev.get('evidence_type')})")

                    # Analyst notes
                    notes = service.get_investigation_notes(inv.get('investigation_id'))
                    if notes:
                        st.subheader("Analyst Notes")
                        for note in notes:
                            st.write(f"**{note.get('analyst_name', 'Unknown')}** at {note.get('timestamp', 'N/A')}:")
                            st.caption(note.get('note_text', 'No text'))

                    # Status update action
                    st.write("**Update Investigation Status:**")
                    col1, col2 = st.columns(2)

                    with col1:
                        new_status = st.selectbox(
                            "New status",
                            [s.value for s in IncidentStatus],
                            key=f"inv_status_{inv.get('investigation_id')}",
                        )

                    with col2:
                        if st.button("Update Status", key=f"inv_btn_{inv.get('investigation_id')}"):
                            if service.update_investigation_status(inv.get('investigation_id'), new_status):
                                st.success("Investigation status updated!")
                                st.rerun()
                            else:
                                st.error("Failed to update investigation status")

                st.divider()

    else:
        st.info("No investigations found matching your filters")

    st.markdown("---")

    st.info("💡 Investigations are analyst-initiated. Alerts do NOT automatically create investigations.")
    st.caption("All investigation data is from actual database records.")


if __name__ == "__main__":
    render()
