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
| **Phase 2** | Intelligence Processing | ✅ Complete |
| **Phase 3** | Database and Persistence | ✅ Complete |
| **Phase 4** | Threat Intelligence & Risk Analysis | ✅ Complete |
| **Phase 5** | Correlation, Detection & SOC Investigation | ✅ Complete |
| **Phase 6** | Executive Reporting | ⏳ Planned |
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

## Phase 2: Threat Intelligence Ingestion Pipeline

### Overview

Phase 2 implements a modular, local ingestion pipeline that:
- Loads synthetic JSON datasets from local files
- Parses records using existing Pydantic schemas
- Normalizes indicator data safely (IP, domain, URL, hash, email)
- Extracts indicators from text fields
- Validates records against schemas
- Detects duplicate indicators within batches
- Produces structured ingestion results

**Key Design Principle:** The pipeline is completely offline and local-first. No external network access, DNS resolution, or HTTP requests are performed.

### Architecture

The ingestion pipeline is organized into focused modules:

```
ingestion/
├── __init__.py          # Package exports
├── loader.py            # Local JSON dataset loading
├── parser.py            # Record parsing to Pydantic models
├── normalizer.py        # Safe normalization for indicators
├── extractor.py         # IOC extraction from text
├── deduplicator.py      # Duplicate detection
├── pipeline.py          # Main orchestrator
└── results.py           # Structured result objects
```

Each module has a single responsibility and is independently testable.

### Supported Input Datasets

The pipeline ingests from local synthetic datasets in `data/synthetic/`:

| Dataset | Purpose | Records | IOC Types |
|---------|---------|---------|-----------|
| `indicators.json` | Indicators of compromise | 8 | IP, Domain, URL, Hash, Email, SenderDomain |
| `threat_feed.json` | Threat intelligence | 6 | Threat assessments with IOC extraction |
| `observations.json` | Security observations | 5+ | Event data with potential IOC extraction |
| `vulnerabilities.json` | CVE records | 5+ | Synthetic CVE data (SYNTH-CVE-*) |
| `assets.json` | Organizational assets | 5+ | Fictional assets (DEMO-*) |

### Data Normalization

Safe normalization is implemented for each indicator type:

#### IP Addresses
- Validates IPv4 syntax using Python standard library
- Returns normalized textual representation
- **No DNS resolution or network access**
- Example: `"192.168.001.001"` → `"192.168.1.1"`

#### Domains
- Trims whitespace
- Normalizes to lowercase
- Removes trailing dot (FQDN format)
- Validates syntax locally without DNS lookup
- Example: `"Example.Invalid."` → `"example.invalid"`

#### URLs
- Parses using `urllib.parse`
- Normalizes scheme and hostname to lowercase
- Preserves path, query parameters, and fragments
- Validates required components
- **Never visits, requests, crawls, or resolves URLs**
- Example: `"HTTPS://Example.Invalid/path?key=value"` → `"https://example.invalid/path?key=value"`

#### File Hashes
- Normalizes hexadecimal to lowercase
- Validates supported formats (MD5, SHA1, SHA256)
- Validates expected lengths: 32 (MD5), 40 (SHA1), 64 (SHA256)
- **Does not read or execute files**
- Example: `"D41D8CD98F00B204E9800998ECF8427E"` → `"d41d8cd98f00b204e9800998ecf8427e"`

#### Email Addresses
- Trims whitespace
- Preserves local-part casing
- Normalizes domain to lowercase
- Validates syntax locally
- **Never sends email**
- Example: `"User@EXAMPLE.Invalid"` → `"User@example.invalid"`

### IOC Extraction

The extractor identifies indicators in text fields using regular expressions and validates candidates:

**Supported extraction types:**
- IPv4 addresses (with validation)
- Domain names (with syntax validation)
- URLs with http/https schemes
- File hashes (MD5, SHA1, SHA256)
- Email addresses

**Extraction behavior:**
- Removes duplicates within a single text field
- Validates every extracted candidate
- Preserves evidence references
- Avoids extracting invalid IP-like strings
- Uses only reserved and synthetic test domains (`.invalid`)

**Safety rules (enforced):**
- ✅ No DNS resolution
- ✅ No HTTP requests
- ✅ No socket connections
- ✅ No external scanning
- ✅ No URL visits

### Duplicate Detection

Batch-level duplicate detection identifies equivalent indicators:

**For indicators:**
- Compares normalized values
- Includes indicator type in comparison
- Identifies case-normalized duplicates (e.g., `malware.invalid` vs `MALWARE.INVALID`)
- Preserves information about original and duplicate records
- Returns deduplicated records with duplicate metadata

**For other records:**
- Detects duplicate IDs
- Reports ID conflicts separately

**Preserves provenance:** Duplicate information includes source tracking

### Validation

All records are validated using existing Pydantic models:
- Identifies valid records for acceptance
- Rejects malformed records with clear error messages
- Preserves validation error details
- Validates enum values
- Validates confidence ranges (0-100)
- Validates CVSS scores (0.0-10.0)
- Preserves provenance metadata
- Does not silently replace invalid values

### Ingestion Results

The pipeline produces structured `IngestionResult` objects containing:
- Dataset name
- Total records processed
- Accepted (valid) record count
- Rejected (invalid) record count
- Duplicate record count
- Extracted indicator count
- Processing errors
- Validation error details
- Processing timestamp
- Source provenance information

Results include accuracy percentage and human-readable summary:

```python
result = pipeline.ingest_indicators()
print(result.summary())
# Output:
# Ingestion Results: indicators
#   Total records: 8
#   Accepted: 8
#   Rejected: 0
#   Duplicates: 0
#   Accuracy: 100.0%
#   ...
```

### Error Handling

The pipeline implements comprehensive error handling:
- Malformed JSON doesn't crash the application (caught and reported)
- Invalid records are reported individually
- File access errors are understandable
- Unexpected errors are not silently suppressed
- No sensitive information is logged

### Running Ingestion Tests

```bash
# Run all Phase 2 ingestion tests
pytest tests/test_ingestion.py -v

# Run specific test class
pytest tests/test_ingestion.py::TestNormalizer -v

# Run dataset loader tests
pytest tests/test_ingestion.py::TestJSONLoader -v

# Run extraction tests
pytest tests/test_ingestion.py::TestIOCExtractor -v

# Run with coverage
pytest tests/test_ingestion.py --cov=ingestion --cov-report=html
```

Expected: 53 Phase 2 tests passing

### Using the Pipeline

```python
from ingestion.pipeline import IngestionPipeline

# Create pipeline
pipeline = IngestionPipeline()

# Ingest a single dataset
result = pipeline.ingest_indicators()
print(f"Accepted: {result.accepted_records}")
print(f"Rejected: {result.rejected_records}")
print(f"Duplicates: {result.duplicate_records}")

# Ingest all datasets
all_results = pipeline.ingest_all_datasets()
for dataset_name, result in all_results.items():
    print(f"{dataset_name}: {result.accuracy_percent:.1f}% valid")
```

### Limitations (By Design)

The following are not implemented in Phase 2 (later phases):
- Database persistence
- Risk scoring
- Threat correlation
- MITRE ATT&CK mapping
- Dashboard UI integration
- External API integrations
- Scheduled ingestion
- Background services

### Key Safety Properties

- ✅ **Local-first:** All data is loaded from local files
- ✅ **Offline-capable:** Works without network connectivity
- ✅ **Defensive:** No offensive capabilities
- ✅ **Modular:** Each component is independently testable
- ✅ **Reproducible:** Identical input produces identical output
- ✅ **Transparent:** Clear error messages and logging


## Phase 3: Database and Persistence Layer

### Overview

Phase 3 implements a SQLite-based persistence layer that:
- Manages SQLite database connections with transaction support
- Defines relational schema for all 7 entity types (Indicators, Vulnerabilities, Observations, Threats, Alerts, Incidents, Assets)
- Provides repository pattern for parameterized CRUD operations
- Integrates Phase 2 ingestion pipeline with database persistence
- Enforces data integrity constraints and duplicate handling
- Preserves provenance and source tracking

### Database Architecture

**Location:** `database/threat_intelligence.db` (auto-created in `DATABASE_DIR`)

**Schema:** 7 relational tables with foreign keys, unique constraints, and indexes

```
indicators (id PK, indicator_type, value, source, confidence, tags, provenance, ...)
vulnerabilities (id PK, cve_id UNIQUE, cvss_score, severity, provenance, ...)
observations (id PK, timestamp, observation_type, related_indicator_ids, provenance, ...)
threats (id PK, threat_name, threat_category, severity, mitre_mappings, provenance, ...)
alerts (id PK, alert_title, severity, related_observation_ids, provenance, ...)
incidents (id PK, incident_title, status, severity, related_alerts, provenance, ...)
assets (id PK, asset_name, asset_type, criticality, tags, provenance, ...)
```

### Module Structure

```
database/
├── __init__.py          # Module exports
├── connection.py        # DatabaseConnection class, context managers
├── schema.py            # initialize_database(), table creation functions
├── repositories.py      # 7 Repository classes (Indicator, Vulnerability, etc.)
└── persistence.py       # PersistenceManager bridging ingestion → database
```

### Key Features

#### Connection Management
- Singleton pattern with context managers
- Foreign key constraint enforcement (`PRAGMA foreign_keys = ON`)
- Transaction support with automatic rollback on error
- Automatic resource cleanup

#### Schema Design
- Primary keys on all entity IDs
- Unique constraints on (value, indicator_type) for indicators; cve_id for vulnerabilities
- Foreign keys where applicable
- 14 indexes on common query columns (type, status, created_at, source)
- Provenance stored as JSON in TEXT columns
- Tags and lists stored as JSON

#### Repository Pattern
7 repository classes providing:
- `insert(model)` - Parameterized INSERT with duplicate handling (INSERT OR IGNORE)
- `get_by_id(id)` - Retrieve by primary key
- `list_all(limit)` - List records with pagination
- `count()` - Total record count
- All queries use parameterized SQL (?) to prevent injection

#### Persistence Manager
Integrates Phase 2 ingestion with database:
- `ingest_and_persist_indicators()` - Load and persist indicators
- `ingest_and_persist_vulnerabilities()` - Load and persist vulnerabilities
- `ingest_and_persist_all()` - Load all entity types
- `get_summary()` - Database statistics
- Transaction-scoped: rolls back on ParsingError, retains valid data

### Usage

```python
from database import get_connection, initialize_database
from database.persistence import PersistenceManager

# Initialize database
conn = get_connection()
initialize_database(conn)

# Persist ingested data
manager = PersistenceManager(conn)
all_results = manager.ingest_and_persist_all()
for entity_type, result in all_results.items():
    print(f"{entity_type}: {result.accepted_records} records persisted")

# Query data
from database.repositories import IndicatorRepository
repo = IndicatorRepository(conn)
count = repo.count()
print(f"Total indicators: {count}")
```

### Testing

24 comprehensive database tests covering:
- Connection lifecycle and transaction handling
- Schema creation and indexes
- Repository CRUD operations
- Parameterized query safety (no SQL injection)
- Constraint enforcement (UNIQUE, NOT NULL)
- Persistence integration with Phase 2 ingestion
- Duplicate ingestion handling
- Duplicate prevention

**Run tests:**
```bash
pytest tests/test_database.py -v
```

Expected: 24/24 tests passing

### Duplicate Handling

Duplicate prevention uses `INSERT OR IGNORE` with UNIQUE constraints:
- **Indicators:** `UNIQUE(value, indicator_type)` prevents duplicate IOCs
- **Vulnerabilities:** `UNIQUE(cve_id)` prevents duplicate CVEs
- **Other entities:** Duplicates by ID are ignored

Re-ingesting the same dataset multiple times is safe and idempotent.

### Design Decisions

| Decision | Rationale |
|----------|-----------|
| SQLite over ORM | Lightweight, no dependencies, full control over queries |
| Repository pattern | Testable, mockable, consistent CRUD interface |
| INSERT OR IGNORE | Safe duplicate handling without application logic |
| Parameterized SQL | Prevents SQL injection, standard best practice |
| JSON for provenance | Flexible schema, preserves all metadata |
| Transaction scoping | Rolls back failed batches, retains valid data |
| Singleton connection | Resource efficiency, centralized lifecycle |

### Limitations (By Design)

Not implemented in Phase 3 (later phases):
- Risk scoring and correlation
- MITRE ATT&CK mapping
- Dashboard integration
- Query optimization and reporting
- Multi-user access control
- Database migrations
- Backup/recovery
- Scheduled jobs


## Phase 4: Threat Intelligence & Risk Analysis Engine

### Overview

Phase 4 implements a modular threat intelligence analysis engine that:
- Classifies indicators into threat categories based on evidence
- Assesses severity levels independent from confidence scores
- Calculates organizational risk using an educational formula
- Analyzes vulnerabilities separately from IOC indicators
- Persists assessments with full history and provenance
- Supports provisional assessments when data is incomplete
- Makes no external network requests or DNS lookups

The analysis engine reuses Phase 1-3 data models, database schema, and ingestion pipeline while adding explainable threat assessment logic.

### Module Structure

```
intelligence/
├── __init__.py               # Module exports
├── results.py                # Result data classes with serialization
├── classifier.py             # Threat classification engine
├── severity.py               # Severity assessment module
├── risk_engine.py            # Risk scoring (R = 0.30S + 0.25C + 0.25E + 0.20A)
└── vulnerability_analysis.py # CVE and vulnerability analysis

database/
├── assessment_repository.py   # Persistence for assessment results
└── schema.py                 # Added assessments table
```

### 1. Threat Classification

**ThreatClassifier** categorizes indicators into one or more threat categories:

- PHISHING
- MALWARE
- RANSOMWARE
- CREDENTIAL_THREATS
- WEB_THREATS
- NETWORK_THREATS
- VULNERABILITY_EXPOSURE
- SOCIAL_ENGINEERING
- DATA_EXPOSURE
- ACCOUNT_SECURITY

**Classification Logic:**
- Pattern matching against evidence text and observation descriptions
- Type-based heuristics (domains = phishing vectors, IPs = network threats, etc.)
- Confidence calculation based on evidence count
- Supports "INSUFFICIENT_EVIDENCE" outcome when evidence is weak
- Never assumes an indicator is malicious solely based on existence

```python
classifier = ThreatClassifier()
result = classifier.classify(
    indicator_id="ind-001",
    indicator_type=IndicatorType.DOMAIN,
    indicator_value="suspicious.example.com",
    evidence_text="Phishing attack targeting credential harvesting"
)
# Returns: ClassificationResult with categories, confidence, rationale
```

### 2. Severity Assessment

**SeverityAssessment** evaluates severity independent from confidence:

- Maps CVSS scores (0.0-10.0) to severity levels
- Provides category-based default severity assessment
- Confidence measurement (0.0-1.0) is separate from severity
- Returns provisional assessments when data is missing
- Clear distinction: Severity (what harm could it do?) vs. Confidence (how certain are we?)

```python
assessor = SeverityAssessment()

# CVSS-based
result = assessor.assess_from_cvss(
    indicator_id="cve-001",
    cvss_score=9.5
)
# CVSS 9.5 → CRITICAL severity (90-100 score)

# Category-based
result = assessor.assess_from_category(
    indicator_id="ind-001",
    threat_category=ThreatCategory.RANSOMWARE,
    evidence_count=5
)
# RANSOMWARE → CRITICAL (default), confidence increases with evidence
```

### 3. Risk Scoring Formula

**RiskScorer** implements an educational risk formula:

```
R = 0.30S + 0.25C + 0.25E + 0.20A

Where:
- S = Severity score (0-100)
- C = Confidence score (0-100)
- E = Organizational exposure (0-100)
- A = Asset criticality (0-100)
- R = Overall risk score (0-100)
```

**Key Properties:**
- Formula is educational, not an industry standard or attack probability
- Handles missing factors (exposure, asset criticality) with reweighting
- Marks assessments as "provisional" when factors are missing
- Clearly documents missing data
- Risk levels: INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL

```python
scorer = RiskScorer()

# Complete assessment
result = scorer.calculate_risk(
    entity_id="ind-001",
    severity_score=75.0,
    confidence_score=80.0,
    exposure_score=50.0,
    asset_criticality_score=100.0
)
# Risk = 0.30*75 + 0.25*80 + 0.25*50 + 0.20*100 = 75.0 (HIGH)

# Missing exposure
result = scorer.calculate_risk(
    entity_id="ind-002",
    severity_score=50.0,
    confidence_score=60.0,
    exposure_score=None,  # Not available
    asset_criticality_score=80.0
)
# Reweighted calculation, marked as provisional
```

### 4. Vulnerability Analysis

**VulnerabilityAnalyzer** analyzes CVE records separately from IOC indicators:

- Interprets CVSS scores to exploitability and severity
- Correlates vulnerabilities to affected assets
- Identifies missing data (CVSS, affected products)
- Marks assessments as provisional when data is incomplete
- Never claims vulnerability is exploitable based solely on CVE existence

```python
analyzer = VulnerabilityAnalyzer()

result = analyzer.analyze(
    vulnerability_id="vuln-001",
    cve_id="SYNTH-CVE-0001",
    title="Critical RCE",
    cvss_score=9.8,
    severity=SeverityLevel.CRITICAL,
    affected_product="WebServer v1.0",
    affected_asset_ids=["asset-001", "asset-002"]
)
# Returns: VulnerabilityAssessmentResult with exploitability, affected assets
```

### 5. Assessment Results

All assessment types return structured result objects:

**ClassificationResult** - Threat categories with confidence and evidence
**SeverityResult** - Severity level, score, and assessment rules applied
**RiskAssessment** - Risk score with component breakdown and missing factors
**VulnerabilityAssessmentResult** - Exploitability, severity, affected assets

All results include:
- Unique assessment ID and timestamp
- Full rationale and supporting evidence
- Provenance and source tracking
- Assessment status (PROVISIONAL, COMPLETE, etc.)
- Serialization to JSON for database/API use

### 6. Assessment Persistence

**AssessmentRepository** persists assessments to SQLite:

New table: `assessments` with 20+ columns storing:
- Assessment type (RISK, CLASSIFICATION, SEVERITY, VULNERABILITY_ANALYSIS)
- Entity references (ID, type, description)
- All scoring factors (severity, confidence, exposure, criticality)
- Results (risk score, risk level, classifications, etc.)
- Rationale and supporting evidence
- Assessment status and timestamps
- Complete assessment history with UNIQUE constraint on (entity, type, timestamp)

Indexes on entity, risk level, and assessment timestamp for efficient queries.

```python
repo = AssessmentRepository(conn)

# Persist results
repo.insert_risk_assessment(risk_assessment)
repo.insert_classification(classification_result)

# Query history
assessments = repo.get_assessments_by_entity("INDICATOR", "ind-001")
latest = repo.get_latest_assessment("INDICATOR", "ind-001", "RISK")

# Analytics
counts = repo.count_by_risk_level()  # {CRITICAL: 5, HIGH: 12, ...}
```

### 7. Edge Cases and Missing Data

**Provisional Assessments:**
- Classification with no evidence returns INSUFFICIENT_EVIDENCE flag
- Severity without CVSS or category returns provisional with LOW confidence
- Risk with missing exposure/criticality factors clearly documents missing_factors list
- Vulnerability without CVSS returns UNKNOWN exploitability

**Normalization:**
- Risk input values > 100 clamped to 100
- Risk input values < 0 clamped to 0
- Empty classifications list handled gracefully
- Null observations/evidence handled without error

### 8. Testing

31 comprehensive tests covering:
- Threat classification with evidence and without
- Severity assessment from CVSS and categories
- Risk scoring with complete and partial factors
- Vulnerability analysis with missing data
- Assessment persistence and history
- Provisional assessment behavior
- Edge cases and boundary values
- Regression tests for Phases 0-3
- No external network operations

**Run tests:**
```bash
pytest tests/test_intelligence.py -v
```

Expected: 31/31 tests passing

### Design Decisions

| Decision | Rationale |
|----------|-----------|
| Separate severity from confidence | Orthogonal concepts: severity is harm potential, confidence is certainty |
| Educational risk formula | Transparent scoring for learning, not industry standard |
| Provisional assessments on missing data | Better than fabricating scores; clearly marks incomplete analysis |
| Vulnerabilities separate from IOCs | Different analysis paths: CVE exploitability vs. indicator reputation |
| No external network operations | Local-only: no DNS, URLs, API calls, vulnerability feeds |
| Classification as multi-category | Indicators can represent multiple threat types simultaneously |
| Pattern matching + type heuristics | Evidence-based classification without false assumptions |
| Assessment history with timestamps | Audit trail of changing risk assessments over time |

### Limitations (By Design)

Not implemented in Phase 4 (later phases):
- MITRE ATT&CK technique mapping (Phase 5+)
- Threat correlation and enrichment
- Machine learning or statistical models
- External threat feeds or APIs
- Dashboard visualization
- Alert tuning and automation
- Risk trending and forecasting
- Recommendation engine


## Phase 5: Correlation, Detection & SOC Investigation Engine

### Overview

Phase 5 implements a complete Security Operations Center (SOC) workflow engine that enables analysts to investigate security alerts, correlate threat indicators and observations, generate detection-based alerts, and map findings to MITRE ATT&CK techniques. All analysis is deterministic, explainable, and requires analyst confirmation at key decision points.

**Key Design Principle:** The SOC engine preserves analyst control - alerts do not automatically become incidents, correlations are suggestions, and MITRE mappings require analyst review.

### Architecture

The SOC engine is organized into focused modules under `soc/`:

```
soc/
├── __init__.py              # Package exports
├── correlation.py           # Correlation engine (shared indicators, assets, time proximity, threat links, vulnerability exposure)
├── detection.py             # Detection engine with 4 standard rules
├── alert_manager.py         # Alert generation with duplicate prevention
├── investigation.py         # Investigation workflow and incident creation
├── mitre_mapper.py          # Evidence-based MITRE ATT&CK mapping
└── [Database Integration]   # Persistence via database repositories
```

Each module handles a specific responsibility and is independently testable.

### 1. Correlation Engine

**CorrelationEngine** identifies relationships between security entities (observations, indicators, assets, threats, vulnerabilities).

#### Correlation Signals

Six correlation signal types identify patterns:

| Signal | Description | Example |
|--------|-------------|---------|
| SHARED_INDICATOR | Multiple observations match same IOC | IP 192.0.2.1 appears in 3 events |
| SHARED_ASSET | Multiple observations on same asset | Server X targeted in 2 hours |
| TIME_PROXIMITY | Observations within time window | Events within 60 minutes |
| THREAT_LINK | Threat references multiple indicators | APT campaign uses 5 known domains |
| VULNERABILITY_EXPOSURE | Vulnerable asset exposed to threat | Server with CVE-2024-1234 in threat intel |
| REPEATED_ACTIVITY | Activity pattern repeats over time | Failed login attempts every hour |

#### Usage Example

```python
from soc.correlation import CorrelationEngine

engine = CorrelationEngine(time_window_hours=24)

# Correlate observations by shared indicator
results = engine.correlate_by_shared_indicator(observations)

# Correlate observations on same asset
results = engine.correlate_by_shared_asset(observations)

# Correlate observations within time window
results = engine.correlate_by_time_proximity(observations, time_window_minutes=60)

# Correlate threat with related indicators
result = engine.correlate_threat_to_indicators(threat, indicators)

# Correlate vulnerable assets to threat
result = engine.correlate_vulnerability_to_assets(threat, vulnerabilities, assets)
```

Each result includes:
- Correlation ID and signal type
- Source record IDs
- Confidence score (0.5-0.8)
- Supporting evidence
- Entity relationships
- Duplicate prevention via correlation signature caching

### 2. Detection Engine

**DetectionEngine** applies deterministic rules to identify suspicious patterns.

#### Standard Rules

Four production-ready detection rules:

| Rule | Description | Severity | Confidence |
|------|-------------|----------|-----------|
| RULE-001 | Known Malicious Indicator Observed | HIGH | 0.8 |
| RULE-002 | Repeated Activity Pattern | MEDIUM | 0.6 |
| RULE-003 | Credential Access Attempt | HIGH | 0.7 |
| RULE-004 | Phishing Infrastructure Detected | HIGH | 0.75 |

#### Detection Logic

Rules use pattern matching on:
- Observation descriptions (case-insensitive keyword matching)
- Indicator attributes (type, value, severity, confidence)
- Temporal patterns (frequency, time windows)
- Credential indicators (usernames, passwords, session tokens)
- Phishing indicators (URL typosquatting domains, suspicious emails, attachments)

#### Usage Example

```python
from soc.detection import DetectionEngine

engine = DetectionEngine()

# Apply all standard rules
detections = engine.apply_all_rules(observations, indicators)

for detection in detections:
    print(f"Rule: {detection.rule_name}")
    print(f"Severity: {detection.severity}")
    print(f"Confidence: {detection.confidence}")
    print(f"Evidence: {detection.supporting_evidence}")
```

Each detection result includes:
- Rule ID and name
- Matched record IDs
- Severity and confidence
- Rationale and evidence
- Detection timestamp

### 3. Alert Manager

**AlertManager** generates alerts from detections with duplicate prevention and severity filtering.

#### Features

- **Severity Filtering:** Configurable minimum severity (default: MEDIUM)
- **Confidence Floor:** Minimum confidence threshold (default: 0.5)
- **Duplicate Prevention:** Prevents re-alerting same rule+records within time window (default: 1 hour)
- **Status Transitions:** Tracks alert lifecycle (NEW → ACKNOWLEDGED → INVESTIGATING → DISMISSED/RESOLVED)
- **Analyst Assignment:** Assign alerts to SOC analysts

#### Usage Example

```python
from soc.alert_manager import AlertManager, AlertGenerationConfig

config = AlertGenerationConfig(
    min_severity="HIGH",
    min_confidence=0.7,
    duplicate_window_hours=1
)

manager = AlertManager(config)

# Create alert from detection
alert = manager.create_alert_from_detection(detection)

# Update alert status
manager.update_alert_status(alert["id"], AlertStatus.INVESTIGATING)

# Assign to analyst
manager.assign_alert(alert["id"], "analyst@org")

# Count by status
counts = manager.count_alerts_by_status()
```

### 4. Investigation Manager

**InvestigationManager** implements the SOC workflow for incident investigation.

#### Investigation Workflow

1. **Create Investigation** from one or more alerts (analyst decision)
2. **Add Evidence** - observations, indicators, assets correlated with incident
3. **Record Analyst Notes** - timestamped investigation findings
4. **Update Status** - track investigation progress (OPEN → INVESTIGATING → CONTAINED → REMEDIATED → CLOSED)
5. **Close Investigation** - final disposition with timestamp

#### Usage Example

```python
from soc.investigation import InvestigationManager, InvestigationContext
from schemas.enums import IncidentStatus

manager = InvestigationManager()

# Create investigation from alert(s)
investigation = manager.create_investigation_from_alerts(
    alert_ids=["ALERT-001", "ALERT-002"],
    incident_title="Suspected APT Campaign",
    created_by="analyst@org"
)

# Add evidence
manager.add_evidence_to_investigation(
    investigation.investigation_id,
    entity_type="INDICATOR",
    entity_id="ind-001",
    entity_description="malicious.invalid domain",
    confidence=0.8
)

# Record findings
manager.add_analyst_notes(
    investigation.investigation_id,
    analyst_name="analyst@org",
    note_text="Confirmed C2 communication with malicious.invalid"
)

# Update status
manager.update_investigation_status(
    investigation.investigation_id,
    IncidentStatus.INVESTIGATING
)

# Close investigation
manager.close_investigation(investigation.investigation_id)
```

#### Investigation Context

Each investigation tracks:
- Incident ID and title
- Status (OPEN, INVESTIGATING, CONTAINED, REMEDIATED, CLOSED)
- Severity level
- Alert IDs that triggered investigation
- Evidence list (observations, indicators, assets)
- Analyst notes with timestamps
- Investigation timings

### 5. MITRE ATT&CK Mapper

**MitreMapper** provides evidence-based mapping of investigation findings to MITRE ATT&CK techniques.

#### Design Features

- **Local Reference Data:** 12 techniques hardcoded, no external API calls
- **Evidence-Based:** Only maps when evidence pattern matches technique
- **Three Mappers:** Phishing (T1566*), Credential Access (T1110/T1056/T1555), Discovery (T1087)
- **Analyst Review Required:** All mappings marked AUTOMATED_SUGGESTION until analyst confirms
- **No Automatic Confirmation:** Mapping status transitions only on analyst feedback

#### Supported Mappings

**Phishing (T1566):**
- T1566.001 (Phishing: Spearphishing Attachment)
- T1566.002 (Phishing: Spearphishing Link)
- T1566.003 (Phishing: Spearphishing via Service)

**Credential Access (T1110, T1056, T1555):**
- T1110.001 (Brute Force: Password Guessing)
- T1056.001 (Input Capture: Keylogging)
- T1555.001 (Credentials from Password Stores: Keychain)

**Discovery (T1087):**
- T1087.001 (Account Discovery: Local Account)
- T1087.002 (Account Discovery: Domain Account)
- T1087.003 (Account Discovery: Email Account)

#### Usage Example

```python
from soc.mitre_mapper import MitreMapper, MappingStatus

mapper = MitreMapper()

# Map phishing evidence
mappings = mapper.map_phishing_evidence(investigation_id, evidence_list)

# Map credential access evidence
mappings = mapper.map_credential_access_evidence(investigation_id, evidence_list)

# Map discovery evidence
mappings = mapper.map_discovery_evidence(investigation_id, evidence_list)

# Review mapping (analyst confirms or rejects)
mapper.review_mapping(
    mapping_id="MAP-001",
    analyst_name="analyst@org",
    status=MappingStatus.CONFIRMED,
    notes="Confirmed spearphishing attack via email attachment"
)
```

#### Mapping Status Lifecycle

```
AUTOMATED_SUGGESTION
  ↓ (Analyst reviews evidence)
ANALYST_REVIEWED
  ↓ (Analyst confirms or rejects)
CONFIRMED / REJECTED
```

### 6. Database Persistence

Phase 5 extends the database schema with SOC-specific tables:

#### New Tables

| Table | Purpose | Records |
|-------|---------|---------|
| `correlations` | Correlation results | Signal type, source records, confidence |
| `detections` | Detection engine output | Rule matches, evidence, severity |
| `investigations` | Investigation workflows | Incident details, status, timeline |
| `investigation_evidence` | Evidence tracked in investigations | Entity references, confidence, notes |
| `analyst_notes` | Investigation documentation | Timestamped analyst findings |
| `mitre_mappings` | MITRE ATT&CK mappings | Techniques, status, analyst reviews |

#### Repository Pattern

Dedicated repositories handle persistence:

```python
from database import (
    CorrelationRepository,
    DetectionRepository,
    InvestigationRepository,
    InvestigationEvidenceRepository,
    AnalystNoteRepository,
    MitreMappingRepository
)

corr_repo = CorrelationRepository(conn)
corr_repo.insert_correlation(correlation_result)
correlations = corr_repo.get_correlations_by_signal_type("SHARED_INDICATOR")

det_repo = DetectionRepository(conn)
det_repo.insert_detection(detection_result)
detections = det_repo.get_detections_by_severity("HIGH")

inv_repo = InvestigationRepository(conn)
inv_repo.insert_investigation(investigation)
inv_repo.update_investigation_status(inv_id, "INVESTIGATING")
```

### 7. Test Coverage

30 comprehensive tests covering:

| Category | Tests | Coverage |
|----------|-------|----------|
| Correlation | 7 | Shared indicators/assets, time proximity, threat links, duplicate prevention |
| Detection | 5 | All 4 rules + orchestration |
| Alerts | 5 | Generation, filtering, deduplication, status, assignment |
| Investigations | 5 | Creation, evidence, notes, status, closure |
| MITRE Mapping | 5 | Phishing, credential, discovery, insufficient evidence, review |
| Regression | 3 | No external network, analyst control preserved, IOC ≠ malicious |

**Run tests:**
```bash
pytest tests/test_soc.py -v
```

Expected: 30/30 tests passing

### Design Decisions

| Decision | Rationale |
|----------|-----------|
| Modular SOC package (not intelligence/) | Separation of investigation workflow (Phase 5) from threat analysis (Phase 4) |
| Reuse Alert/Incident enums | Consistent status tracking across Phase 4 and 5 |
| Deterministic rules only | Transparent, explainable logic without ML black boxes |
| Duplicate prevention via signatures | Reduces alert noise while preserving investigation separation |
| Analyst control preserved | Alerts ≠ incidents; mappings require review; no auto-confirmation |
| Local MITRE reference data | No external API calls; techniques hardcoded for reliability |
| Evidence-based mapping only | Prevents spurious technique associations |
| Investigation status workflow | Tracks containment and remediation progression |

### Limitations (By Design)

Not implemented in Phase 5:
- Automated incident confirmation
- Machine learning pattern detection
- External MITRE ATT&CK API
- Real-time alerting or notifications
- Threat hunting queries
- Playbook automation
- Cross-organization information sharing
- Performance metrics or dashboards
- User role-based access control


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
