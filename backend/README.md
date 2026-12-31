# ThreatScope

**Website Security Assessment and Threat Intelligence Platform**

ThreatScope is a prototype security assessment platform that performs automated, non-invasive checks on a website and presents findings with severity levels, risk scoring, confidence indicators, and remediation recommendations.

## Features

- Website security assessment through a FastAPI backend.
- HTTP security header checks.
- Cookie security attribute checks.
- TLS/HTTPS-related checks.
- Optional URL reputation lookup using URLhaus.
- Risk scoring with severity weights.
- Rule-based explanations and remediation suggestions.
- Scan history and individual scan reports.
- SQLite database for storing scan records.
- Automated tests using pytest.

## Technology Stack

- **Language:** Python
- **Backend:** FastAPI
- **Database:** SQLite
- **ORM:** SQLAlchemy
- **HTTP Client:** HTTPX
- **Testing:** Pytest
- **Reputation Intelligence:** URLhaus (optional)

## Project Structure

```text
backend/
├── app/
│   ├── routes/
│   │   └── scans.py
│   ├── services/
│   │   ├── ai_explainer.py
│   │   ├── reputation.py
│   │   ├── scanner.py
│   │   └── scoring.py
│   ├── config.py
│   ├── database.py
│   ├── main.py
│   ├── models.py
│   └── schemas.py
├── tests/
│   ├── conftest.py
│   ├── test_api.py
│   ├── test_explainer.py
│   ├── test_scanner.py
│   └── test_scoring.py
└── requirements.txt
```

## Installation

Run commands from the `backend` directory.

### 1. Create and activate a virtual environment

```bash
python -m venv venv
```

Windows:

```cmd
venv\Scripts\activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure environment variables

Create a `.env` file using `.env.example` as a reference.

Example:

```env
PROJECT_NAME=ThreatScope
VERSION=1.0.0
DATABASE_URL=sqlite:///./threatscope.db
URLHAUS_AUTH_KEY=
```

The URLhaus authentication key is optional.

### 4. Start the backend

```bash
uvicorn app.main:app --reload
```

The API will be available at:

`http://127.0.0.1:8000`

Interactive API documentation:

`http://127.0.0.1:8000/docs`

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/v1/scans/` | Create a website scan |
| GET | `/api/v1/scans/` | Retrieve scan history |
| GET | `/api/v1/scans/{scan_id}` | Retrieve a specific scan |

## Risk Scoring

ThreatScope uses a heuristic risk-scoring system.

### Severity Weights

| Severity | Weight |
|---|---:|
| Critical | 40 |
| High | 25 |
| Medium | 10 |
| Low | 3 |
| Informational | 0 |

Additional scoring rules:

- A known malicious reputation match contributes 70 points.
- Related security-header findings (TS-003 to TS-006) share a combined score cap of 20.
- The final risk score is capped at 100.

### Risk Levels

| Score | Risk Level |
|---|---|
| 0–14 | Low |
| 15–39 | Medium |
| 40–100 | High |

A known malicious reputation match also results in a High risk classification.

These scores are internal heuristics, not CVSS scores or formal security ratings.

## Findings and Confidence

Each finding includes information such as:

- Rule ID and check name
- Status and severity
- Explanation and supporting evidence
- Remediation recommendation
- References, where available
- Confidence indicator

Confidence levels are qualitative indicators and are not calibrated probabilities.

Unavailable or inconclusive checks are distinguished from completed checks when calculating assessment coverage.

## OWASP References

Selected checks are partially mapped to relevant OWASP Web Security Testing Guide (WSTG) and Application Security Verification Standard (ASVS) references.

These mappings provide testing context only. They do not establish complete OWASP coverage or compliance.

## Testing

Run the test suite from the backend directory:

```bash
pytest -v
```

**Current test result:** 36 tests passed.

Tests cover API behaviour, scanner checks, risk scoring, and explanation generation.

## Limitations

ThreatScope is a prototype and has the following limitations:

- Security-header checks primarily assess header presence and selected values.
- TLS checks do not provide a comprehensive protocol or cipher-suite audit.
- Cookie checks use heuristic evaluation.
- Reputation lookup depends on external service availability.
- A clean scan does not guarantee that a website is secure.
- The scanner does not perform authenticated testing, application workflow testing, source-code analysis, dependency auditing, or comprehensive vulnerability exploitation.
- Explanation generation is currently rule-based; it does not represent a live LLM integration.

## Responsible Use

Use ThreatScope only on websites that you own or have explicit permission to assess.

The tool is intended for defensive security assessment and educational purposes. Findings should be manually reviewed and verified before making security decisions.

## Disclaimer

ThreatScope is an experimental security assessment prototype. It is not a replacement for a professional penetration test, comprehensive security audit, or continuous security monitoring.