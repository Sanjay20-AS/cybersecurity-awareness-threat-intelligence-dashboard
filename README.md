# Cybersecurity Awareness & Threat Intelligence Dashboard

## Project Purpose

A local, defensive cybersecurity awareness and threat intelligence platform designed to support security teams in building organizational security awareness and analyzing threat intelligence.

**Scope:** This is a **local deployment, defensive cybersecurity tool** intended for educational and defensive security operations only. No offensive capabilities, cloud dependencies, or external data transmission.

## Key Planned Capabilities

- **Threat Feed Ingestion:** Aggregate and normalize threat intelligence from multiple sources
- **Intelligence Analysis:** Process, correlate, and contextualize threat data
- **Risk Assessment:** Score and prioritize organizational security risks
- **Security Awareness:** Deliver training modules and security best practices
- **Executive Reporting:** Generate insights and metrics for stakeholders
- **Defensive Operations:** Support SOC workflows and security event investigation

## Technology Stack

| Component | Technology | Version |
|-----------|-----------|---------|
| Language | Python | 3.11+ |
| UI Framework | Streamlit | 1.28.1 |
| Data Validation | Pydantic | 2.5.0 |
| Database | SQLite | 3.x (Phase 2+) |
| Testing | Pytest | 7.4.3 |
| Package Management | pip | Standard |
| Version Control | Git | 2.x |

## Project Structure

```
cybersecurity-awareness-threat-dashboard/
├── app.py                      # Main Streamlit application
├── requirements.txt            # Python dependencies
├── README.md                   # This file
├── .gitignore                  # Git ignore rules
├── .env.example                # Environment configuration template
│
├── config/
│   ├── __init__.py
│   └── settings.py             # Centralized application configuration
│
├── schemas/                    # Data models and validation (Phase 1+)
│   ├── __init__.py
│   ├── base.py                 # Base models and provenance
│   ├── enums.py                # Enumerations
│   ├── indicator.py            # IOC indicators
│   ├── vulnerability.py        # CVE and vulnerability records
│   ├── observation.py          # Security observations
│   ├── threat.py               # Threat assessments
│   ├── alert.py                # Security alerts
│   ├── incident.py             # Security incidents
│   ├── asset.py                # Organizational assets
│   └── awareness.py            # Awareness questions
│
├── tests/
│   ├── __init__.py
│   ├── test_app.py             # Phase 0 configuration tests
│   └── test_schemas.py         # Phase 1 schema and data validation tests
│
├── data/
│   ├── synthetic/              # Synthetic/test data
│   │   ├── indicators.json     # Synthetic IOC indicators
│   │   ├── vulnerabilities.json # Synthetic CVE records
│   │   ├── observations.json   # Synthetic security observations
│   │   ├── assets.json         # Fictional organizational assets
│   │   └── awareness_questions.json # Security awareness training questions
│   └── processed/              # Processed data outputs
│
├── database/                   # Database initialization scripts (Phase 2+)
├── ingestion/                  # Threat feed ingestion (Phase 1+)
├── intelligence/               # Threat intelligence processing (Phase 2+)
├── risk_engine/                # Risk scoring and assessment (Phase 3+)
├── awareness/                  # Security awareness modules (Phase 4+)
├── modules/                    # Reusable application modules
├── components/                 # Streamlit UI components
├── utils/                      # Utility functions
└── docs/                       # Documentation and design specs
```

## Development Status

| Phase | Focus | Status |
|-------|-------|--------|
| **Phase 0** | Foundation & Environment | ✅ Complete |
| **Phase 1** | Data Models & Synthetic Datasets | ✅ Complete |
| **Phase 2** | Intelligence Processing | ⏳ Planned |
| **Phase 3** | Risk Assessment Engine | ⏳ Planned |
| **Phase 4** | Security Awareness | ⏳ Planned |
| **Phase 5** | Executive Reporting | ⏳ Planned |
| **Phase 6** | Authentication & Access Control | ⏳ Planned |
| **Phase 7** | Production Deployment | ⏳ Planned |

## Phase 1: Data Models & Synthetic Datasets

### Data Models (Pydantic)

Phase 1 provides comprehensive data models for:

- **Indicators:** IP addresses, domains, URLs, file hashes, emails (IOC indicators)
- **Vulnerabilities:** CVE records (synthetic test records clearly marked as SYNTH-CVE-*)
- **Observations:** Individual security events and findings
- **Threats:** Assessed threat intelligence with analyst status
- **Alerts:** Security alerts requiring investigation
- **Incidents:** Confirmed security incidents
- **Assets:** Fictional organizational assets for demonstration
- **Awareness Questions:** Security training question library

### Validation Features

All models include:
- IP address syntax validation
- Domain validation without DNS resolution
- URL parsing without network access
- File hash format validation (MD5, SHA1, SHA256)
- Email syntax validation
- Confidence range validation (0-100)
- CVSS score validation (0.0-10.0)
- Timestamp validation
- Enumeration validation
- Provenance tracking
- Optional field handling

### Synthetic Datasets

Synthetic datasets located in `data/synthetic/`:
- `indicators.json` - 8 synthetic IOC records covering all indicator types
- `vulnerabilities.json` - 5 synthetic vulnerability records with SYNTH-CVE identifiers
- `observations.json` - 5 security observation records
- `assets.json` - 5 fictional organizational assets (DEMO-* naming)
- `awareness_questions.json` - 5 security awareness training questions

### Important Notes

- **All data is synthetic and fictional** for testing and demonstration
- **CVE-like identifiers** in synthetic records use SYNTH-CVE-* prefix to distinguish from real CVEs
- **Indicators are data only** - they are NOT automatically assumed to be malicious
- **Observations are NOT threats** - they require analyst review and correlation
- **Alerts do NOT automatically become incidents** - investigation is required
- **No real malicious infrastructure** is referenced in datasets
- **No real organization names or sensitive details** are used in fictional assets
- **No external network requests** are made during validation

### Running Tests

```bash
# Run all Phase 1 schema tests
pytest tests/test_schemas.py -v

# Run all tests (Phase 0 + Phase 1)
pytest tests/ -v

# Run specific test class
pytest tests/test_schemas.py::TestIndicatorValidation -v

# Run with coverage
pytest tests/test_schemas.py --cov=schemas --cov-report=html
```

Expected: 36 Phase 1 tests + 6 Phase 0 tests = 42 total tests passing

### Schema Module Structure

```python
from schemas import (
    Indicator, Vulnerability, Observation, Threat,
    Alert, Incident, Asset, AwarenessQuestion,
    IndicatorType, ThreatCategory, SeverityLevel,
    # ... other enums
)
```

All models include provenance metadata tracking data source and collection context.



## Setup Instructions

### Prerequisites

- **Python 3.11+** (3.12 recommended, 3.11.9 compatible)
- **Git 2.x**
- Windows 10+, macOS 10.14+, or Linux with standard development tools

### 1. Clone or Navigate to Project

```bash
cd "d:\cybersecurity projects\cybersecurity-awareness-and-threat-intelligence-dashboard"
```

### 2. Create Virtual Environment

Create an isolated Python environment:

```bash
python -m venv .venv
```

Activate the virtual environment:

**Windows (PowerShell):**
```powershell
.venv\Scripts\Activate.ps1
```

**Windows (Command Prompt):**
```cmd
.venv\Scripts\activate.bat
```

**macOS / Linux:**
```bash
source .venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Verify Installation

```bash
python -m pytest tests/test_app.py -v
```

Expected output: All tests pass ✓

### 5. Run the Application

```bash
streamlit run app.py
```

The application will open in your browser at `http://localhost:8501`

## Usage

### Starting the Application

```bash
# Ensure virtual environment is activated
streamlit run app.py
```

### Navigation

The application provides:
- **Welcome:** Project overview and introduction
- **About:** Technical details and scope
- **Project Status:** Development roadmap and phase tracking

### Environment Configuration

Create a `.env` file based on `.env.example`:

```bash
cp .env.example .env
# Edit .env with your local settings
```

**Important:** Never commit `.env` files. The `.gitignore` excludes them automatically.

## Development Workflow

### Running Tests

```bash
# Run all tests
pytest

# Run with verbose output
pytest -v

# Run specific test file
pytest tests/test_app.py -v

# Run with coverage
pytest --cov=config tests/
```

### Git Workflow

1. Create a new feature branch:
   ```bash
   git checkout -b feature/phase1-ingestion
   ```

2. Make changes and commit:
   ```bash
   git add specific_files.py
   git commit -m "Implement threat feed ingestion"
   ```

3. Push to remote:
   ```bash
   git push -u origin feature/phase1-ingestion
   ```

4. Create a pull request for review

### Code Standards

- Use type hints where practical
- Include docstrings for modules, classes, and functions
- Keep functions focused and testable
- Follow PEP 8 style guidelines
- Write tests for new functionality

## Security Considerations

### Defensive Scope
- ✅ Designed for defensive cybersecurity operations
- ✅ Local deployment only (no cloud services)
- ✅ No offensive capabilities
- ✅ Privacy-aware (no external data transmission without consent)

### Secret Management
- Never commit `.env` files
- Use `.env.example` for configuration templates only
- API keys and credentials should never be in source control
- Configure secrets via environment variables at runtime

### Data Handling
- Synthetic test data is clearly marked as such
- Real threat feeds will be segregated and versioned
- Local database only (SQLite, future phases)
- No automatic external communications

## Troubleshooting

### Virtual Environment Issues

**Problem:** Python packages not found
**Solution:** Verify virtual environment is activated (look for `(.venv)` in terminal)

**Problem:** `python -m venv .venv` fails
**Solution:** Ensure Python development headers are installed

### Streamlit Issues

**Problem:** `streamlit: command not found`
**Solution:** Install requirements: `pip install -r requirements.txt`

**Problem:** Port 8501 already in use
**Solution:** Specify alternate port: `streamlit run app.py --server.port 8502`

### Git Issues

**Problem:** `fatal: not a git repository`
**Solution:** Ensure you're in the project root directory

**Problem:** Untracked files in Git
**Solution:** Verify `.gitignore` is properly configured

## Documentation

- **Architecture:** See `docs/` directory (Phase 1+)
- **API Design:** See `docs/` directory (Phase 2+)
- **Threat Models:** See `docs/` directory (Phase 3+)
- **Deployment Guide:** See `docs/` directory (Phase 7+)

## Contributing

1. Follow the development workflow outlined above
2. Write tests for new features
3. Ensure all tests pass before pushing
4. Submit pull requests for review
5. Keep commits focused and well-documented

## License

[To be determined in Phase 1]

## Support and Contact

For issues or questions:
1. Check troubleshooting section above
2. Review project documentation in `docs/`
3. Create an issue in the repository (Phase 1+)

---

**Project Status:** Phase 0 Complete ✓
**Last Updated:** December 2026
**Python Version:** 3.11.9
**Streamlit Version:** 1.28.1
