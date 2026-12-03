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
├── tests/
│   ├── __init__.py
│   └── test_app.py             # Phase 0 configuration tests
│
├── data/
│   ├── synthetic/              # Synthetic/test data
│   └── processed/              # Processed data outputs
│
├── database/                   # Database initialization scripts (Phase 2+)
├── ingestion/                  # Threat feed ingestion (Phase 1)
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
| **Phase 1** | Threat Feed Ingestion | ⏳ Planned |
| **Phase 2** | Intelligence Processing | ⏳ Planned |
| **Phase 3** | Risk Assessment Engine | ⏳ Planned |
| **Phase 4** | Security Awareness | ⏳ Planned |
| **Phase 5** | Executive Reporting | ⏳ Planned |
| **Phase 6** | Authentication & Access Control | ⏳ Planned |
| **Phase 7** | Production Deployment | ⏳ Planned |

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
