"""
Cybersecurity Awareness & Threat Intelligence Dashboard

Phase 0: Initial application foundation.

This is a local defensive cybersecurity awareness and threat intelligence
project designed for educational and defensive security purposes.

The application is currently under development. Core modules including
threat feed ingestion, intelligence processing, risk analysis, and
awareness components will be implemented in subsequent phases.
"""

import streamlit as st
from config import settings

# Configure Streamlit page
st.set_page_config(
    page_title=settings.APP_TITLE,
    page_icon="🛡️",
    layout=settings.STREAMLIT_LAYOUT,
    initial_sidebar_state="expanded",
)

# Apply custom styling
st.markdown(
    """
    <style>
    .main {
        padding-top: 2rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def main():
    """Main application entry point."""

    # Header
    st.title("🛡️ " + settings.APP_TITLE)

    st.markdown(
        f"""
        **Version:** {settings.APP_VERSION}
        **Status:** {settings.APP_STATUS}
        """
    )

    # Sidebar navigation
    with st.sidebar:
        st.header("Navigation")
        page = st.selectbox(
            "Select a page:",
            [
                "Welcome",
                "About",
                "Project Status",
            ],
        )

    # Welcome page
    if page == "Welcome":
        st.header("Welcome")
        st.markdown(
            """
            Thank you for exploring the Cybersecurity Awareness & Threat Intelligence Dashboard.

            This application is designed as a **local, defensive cybersecurity tool** for:
            - Building cybersecurity awareness
            - Analyzing threat intelligence
            - Supporting defensive security operations

            ### Key Capabilities (In Development)
            - Threat feed ingestion and processing
            - Threat intelligence analysis and correlation
            - Risk assessment and scoring
            - Security awareness training modules
            - Executive reporting and analytics

            ### Current Phase
            This is **Phase 0: Foundation** of the development roadmap.

            Initial infrastructure, project structure, and development environment are now in place.
            Future phases will implement specific security intelligence and awareness features.

            ---
            **Note:** This application presents no simulated threats, fabricated security findings,
            or mock data as real intelligence. All features will be clearly marked as synthetic or
            under development.
            """
        )

    # About page
    elif page == "About":
        st.header("About This Project")
        st.markdown(
            """
            ### Project Purpose
            This dashboard supports defensive cybersecurity operations by providing:

            1. **Threat Intelligence Integration**: Aggregates threat feeds and provides normalized threat data
            2. **Risk Assessment**: Analyzes threats and ranks organizational risk
            3. **Security Awareness**: Delivers training and awareness content
            4. **Operational Reporting**: Generates reports for stakeholders

            ### Technology Stack
            - **Language:** Python 3.11+
            - **UI Framework:** Streamlit
            - **Database:** SQLite (future phases)
            - **Testing:** Pytest
            - **Source Control:** Git

            ### Scope and Limitations
            - **Local deployment** only (no cloud services)
            - **Defensive purpose** (no offensive capabilities)
            - **Educational focus** with real-world threat intelligence patterns
            - **Privacy-aware** (no external data transmission)

            ### Development Model
            Phased development with clear separation of concerns and well-defined acceptance criteria.
            """
        )

    # Project Status page
    elif page == "Project Status":
        st.header("Project Development Status")

        col1, col2 = st.columns(2)

        with col1:
            st.subheader("✅ Completed")
            st.markdown(
                """
                - Phase 0: Project foundation
                  - Git repository initialization
                  - Project structure and package layout
                  - Virtual environment setup
                  - Basic Streamlit application
                  - Testing framework (Pytest)
                  - Configuration management
                """
            )

        with col2:
            st.subheader("⏳ Planned (Future Phases)")
            st.markdown(
                """
                - Phase 1: Threat feed ingestion
                - Phase 2: Intelligence processing
                - Phase 3: Risk assessment engine
                - Phase 4: Awareness modules
                - Phase 5: Executive reporting
                - Phase 6: User authentication
                - Phase 7: Production deployment
                """
            )

        st.divider()

        st.info(
            """
            **Development Status:** Early stage.

            The initial application foundation is complete and ready for Phase 1 development.

            No threat intelligence data, risk scores, or security findings are currently displayed.
            All future modules will be implemented following the approved architecture and
            with clear separation between synthetic/test data and real threat feeds.
            """
        )


if __name__ == "__main__":
    main()
