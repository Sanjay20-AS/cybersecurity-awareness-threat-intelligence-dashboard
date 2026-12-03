"""
Cybersecurity Awareness & Threat Intelligence Dashboard

Phase 6: SOC Dashboard & Threat Analytics

A local defensive cybersecurity awareness and threat intelligence platform
with multi-page SOC dashboard integrating Phases 0-5 backend modules.

This application is designed for educational and defensive security purposes.
All data is sourced from local SQLite database. No external data transmission.
"""

import streamlit as st
from config import settings

# MUST be first Streamlit command
st.set_page_config(
    page_title=settings.APP_TITLE,
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Apply custom styling
st.markdown(
    """
    <style>
    .main {
        padding-top: 1rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# Initialize database on app startup (after set_page_config)
@st.cache_resource
def init_database():
    """Initialize database schema on first load."""
    from database.connection import get_connection
    from database.schema import initialize_database
    
    try:
        conn = get_connection()
        initialize_database(conn)
        return True, None
    except Exception as e:
        return False, str(e)

# Initialize database before anything else
database_ready, error_msg = init_database()

if not database_ready:
    st.error(f"Database initialization failed: {error_msg}")
    st.stop()


def render_welcome():
    """Render welcome page."""
    st.title("🛡️ Welcome to the SOC Dashboard")

    st.markdown("---")

    st.markdown(
        """
        # Cybersecurity Awareness & Threat Intelligence Dashboard

        **Phase 6: SOC Dashboard & Threat Analytics**

        This dashboard integrates all backend modules from Phases 0-5 to provide a comprehensive
        Security Operations Center (SOC) interface for threat intelligence, detection, and investigation.

        ## Key Features

        - **Executive Overview**: Real-time metrics and KPIs
        - **Threat Intelligence**: Browse and search threat feeds
        - **IOC Explorer**: Search and analyze indicators of compromise
        - **Threat Analytics**: Visual analysis and trends
        - **Risk Dashboard**: Risk assessments and scoring
        - **SOC Alerts**: Alert management and status tracking
        - **Investigation Center**: Incident investigation workflow
        - **MITRE ATT&CK**: Technique mapping with analyst review
        - **Vulnerability Dashboard**: CVE records and prioritization

        ## Important Notes

        ### Data Sources
        - All data is sourced from **local SQLite database**
        - No external APIs or data sources accessed
        - Synthetic/demonstration data only

        ### Security & Privacy
        - **Offline-first** operation (no external network calls)
        - No DNS resolution, URL visits, or infrastructure scanning
        - All data remains on local system
        - No credentials or secrets in source code

        ### Analyst Control
        - Alerts do NOT automatically become incidents
        - MITRE mappings require analyst confirmation
        - Risk assessments show missing factors clearly
        - Full audit trail preserved

        ## Getting Started

        Select a page from the navigation menu on the left to explore the dashboard.
        Start with **Executive Overview** for a system status summary.

        ---

        **Status:** Phase 6 Implementation (SOC Dashboard)  
        **Last Updated:** December 2026
        """
    )


def render_about():
    """Render about page."""
    st.title("ℹ️ About This Project")

    st.markdown("---")

    st.markdown(
        """
        ## Project Purpose

        This dashboard supports defensive cybersecurity operations by providing:

        1. **Threat Intelligence Integration**: Aggregates and normalizes threat data
        2. **Risk Assessment**: Analyzes and prioritizes organizational risk
        3. **SOC Workflow**: Investigation and incident management
        4. **Threat Analytics**: Visual analysis of threat patterns
        5. **Security Awareness**: Training and awareness content (Phase 7)

        ## Technology Stack

        - **Language:** Python 3.11+
        - **UI Framework:** Streamlit 1.28.1
        - **Database:** SQLite 3.x
        - **Data Validation:** Pydantic 2.5.0
        - **Testing:** Pytest 7.4.3

        ## Project Phases

        | Phase | Focus | Status |
        |-------|-------|--------|
        | 0 | Foundation & Environment | ✅ Complete |
        | 1 | Data Models & Synthetic Datasets | ✅ Complete |
        | 2 | Intelligence Processing | ✅ Complete |
        | 3 | Database and Persistence | ✅ Complete |
        | 4 | Threat Intelligence & Risk Analysis | ✅ Complete |
        | 5 | Correlation, Detection & SOC Investigation | ✅ Complete |
        | 6 | SOC Dashboard & Threat Analytics | ✅ Complete |
        | 7 | Security Awareness & Reporting | ⏳ Planned |
        | 8 | Production Deployment | ⏳ Planned |

        ## Architecture Principles

        - **Local Deployment Only**: No cloud services or external dependencies
        - **Defensive Purpose**: Defensive cybersecurity only, no offensive capabilities
        - **Educational Focus**: Clear explanations and transparent logic
        - **Privacy-Aware**: No external data transmission
        - **Offline-First**: All data stored locally, no network operations
        - **Analyst Control**: No automatic decision-making
        - **Explainable**: Deterministic rules and transparent scoring

        ## Scope & Limitations

        ### Current Capabilities
        - Local threat feed ingestion and normalization
        - Threat intelligence analysis and correlation
        - Risk scoring and assessment
        - Detection rules and alert generation
        - Investigation workflow and incident management
        - MITRE ATT&CK technique mapping
        - Multi-page SOC dashboard

        ### Not Implemented (By Design)
        - Live threat feeds or APIs
        - Machine learning or statistical models
        - Automatic incident confirmation
        - Security awareness training modules (Phase 7)
        - Executive reporting export (Phase 8)
        - Cloud deployment or hosting
        - User authentication or RBAC

        ## Security & Privacy

        ### Offline Operation
        - ✅ No external network requests
        - ✅ No DNS resolution or URL visits
        - ✅ No external API calls
        - ✅ All data stored locally

        ### Data Handling
        - ✅ Parameterized SQL queries
        - ✅ Input validation on all boundaries
        - ✅ No secrets in source code
        - ✅ Full provenance tracking

        ### Analyst Control
        - ✅ Alerts ≠ Incidents (analyst decides)
        - ✅ MITRE mappings require review
        - ✅ No automatic confirmation
        - ✅ Full audit trail

        ## Development Model

        Phased development with clear separation of concerns:
        - Each phase completes specific functionality
        - Regression tests ensure backward compatibility
        - All code follows project conventions
        - Testing required for all new features

        ## Support & Contact

        This is an educational and research project.
        For questions or contributions, refer to project documentation.

        ---

        **Project Version:** Phase 6  
        **Last Updated:** December 2026  
        **Status:** Active Development
        """
    )


def main():
    """Main application entry point."""

    # Sidebar navigation
    with st.sidebar:
        st.title("🛡️ " + settings.APP_TITLE)
        st.caption(f"Version {settings.APP_VERSION}")

        st.divider()

        # Main navigation
        st.header("Dashboard Navigation")
        page = st.radio(
            "Select page:",
            [
                "Welcome",
                "Executive Overview",
                "Threat Intelligence",
                "IOC Explorer",
                "Threat Analytics",
                "Risk Dashboard",
                "SOC Alerts",
                "Investigation Center",
                "MITRE ATT&CK",
                "Vulnerability Dashboard",
                "About",
            ],
            label_visibility="collapsed",
        )

        st.divider()

        # Info section
        st.subheader("📊 System Status")
        st.write("**Database:** SQLite (Local)")
        st.write("**Mode:** Offline / Read-Only")
        st.caption("No external network operations performed")

    # Page routing
    if page == "Welcome":
        render_welcome()
    elif page == "Executive Overview":
        mod = __import__("pages.01_executive_overview", fromlist=["render"])
        mod.render()
    elif page == "Threat Intelligence":
        mod = __import__("pages.02_threat_intelligence", fromlist=["render"])
        mod.render()
    elif page == "IOC Explorer":
        mod = __import__("pages.03_ioc_explorer", fromlist=["render"])
        mod.render()
    elif page == "Threat Analytics":
        mod = __import__("pages.04_threat_analytics", fromlist=["render"])
        mod.render()
    elif page == "Risk Dashboard":
        mod = __import__("pages.05_risk_dashboard", fromlist=["render"])
        mod.render()
    elif page == "SOC Alerts":
        mod = __import__("pages.06_soc_alerts", fromlist=["render"])
        mod.render()
    elif page == "Investigation Center":
        mod = __import__("pages.07_investigation_center", fromlist=["render"])
        mod.render()
    elif page == "MITRE ATT&CK":
        mod = __import__("pages.08_mitre_attack", fromlist=["render"])
        mod.render()
    elif page == "Vulnerability Dashboard":
        mod = __import__("pages.09_vulnerability_dashboard", fromlist=["render"])
        mod.render()
    elif page == "About":
        render_about()


if __name__ == "__main__":
    main()
