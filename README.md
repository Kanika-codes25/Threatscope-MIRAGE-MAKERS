
# ThreatScope

**Website Security Assessment and Threat Intelligence Platform**

ThreatScope is a prototype platform for carrying out automated, non-invasive checks on a website. It presents security findings with severity levels, a heuristic risk score, confidence indicators, and remediation recommendations.

The project includes a React frontend and a Python/FastAPI backend. It also includes **RAKSHA**, a rule-based assistant that explains scan findings and recommendations.

# Prototype 
https://drive.google.com/file/d/1q87aAFA0WdJg1WGq0u7AEUhsZhgKLFVT/view?usp=sharing

## Key Features

- Website security assessment through a FastAPI backend.
- HTTP security header checks.
- Cookie security attribute checks.
- TLS/HTTPS-related checks.
- Optional URL reputation lookup using URLhaus.
- Heuristic risk scoring with severity weights.
- Rule-based explanations and remediation suggestions through RAKSHA.
- Scan history and individual scan reports.
- SQLite database for storing scan records.
- Automated backend tests using pytest.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React 18, React Router, Vite |
| Styling | Tailwind CSS |
| Backend | Python, FastAPI |
| Database | SQLite |
| ORM | SQLAlchemy |
| HTTP Client | HTTPX |
| External Reputation Service | URLhaus (optional) |
| Testing | Pytest |
| Security Standards & References | OWASP WSTG and OWASP ASVS 5.0 |

## Project Structure

```text
Threatscope-MIRAGE-MAKERS-main/
├── backend/
│   ├── app/
│   │   ├── routes/
│   │   │   └── scans.py
│   │   ├── services/
│   │   │   ├── ai_explainer.py
│   │   │   ├── reputation.py
│   │   │   ├── scanner.py
│   │   │   └── scoring.py
│   │   ├── config.py
│   │   ├── database.py
│   │   ├── main.py
│   │   ├── models.py
│   │   └── schemas.py
│   ├── tests/
│   ├── requirements.txt
│   └── README.md
├── src/
│   ├── Charts.jsx
│   ├── History.jsx
│   ├── Home.jsx
│   ├── Raksha.jsx
│   ├── Report.jsx
│   ├── api.js
│   ├── main.jsx
│   └── ...
├── package.json
├── vite.config.js
├── index.html
├── index.css
├── Raksha.jsx
├── Mascot.jsx
├── .env.example
└── _headers
```

## Requirements

Install the following before running the project:

- Python
- Node.js and npm

## Installation and Setup

Open a terminal in the project root directory.

### 1. Set Up the Backend

Move into the backend folder:

```bash
cd backend
```

Create a virtual environment:

```bash
python -m venv venv
```

Activate it on Windows:

```cmd
venv\Scripts\activate
```

On macOS/Linux:

```bash
source venv/bin/activate
```

Install Python dependencies:

```bash
pip install -r requirements.txt
```

Create a `.env` file in the project root or configure the backend environment according to `backend/app/config.py`.

The supplied `.env.example` contains:

```env
PROJECT_NAME=ThreatScope
VERSION=1.0.0
DATABASE_URL=sqlite:///./threatscope.db
URLHAUS_AUTH_KEY=
```

The URLhaus authentication key is optional.

Start the backend from the `backend` directory:

```bash
uvicorn app.main:app --reload
```

The API runs at:

```text
http://127.0.0.1:8000
```

Interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

### 2. Set Up the Frontend

Open a second terminal and return to the project root.

Install frontend dependencies:

```bash
npm install
```

Start the development server:

```bash
npm run dev
```

The Vite development server is configured for:

```text
http://localhost:5173
```

The frontend uses `http://127.0.0.1:8000` as its default backend URL. To change it, configure `VITE_API_URL` in the frontend environment.

The API client also supports `VITE_USE_SAMPLE=true` for sample data mode.

To create a production build:

```bash
npm run build
```

## How ThreatScope Works

1. **URL Input:** The user enters a website address in the frontend.
2. **Validation:** The backend validates and normalizes the submitted URL and checks that the target host is publicly routable.
3. **Website Assessment:** The scanner makes HTTP requests and inspects selected response headers, cookies, HTTPS/TLS-related behaviour, and redirects.
4. **Reputation Check:** When configured, the project can query URLhaus for URL reputation information.
5. **Risk Calculation:** The scoring service assigns weighted points to findings and calculates a risk score.
6. **Saving Results:** Scan information and findings are stored in the SQLite database through SQLAlchemy.
7. **Report Display:** The frontend presents the score, findings, recommendations, and scan history.
8. **RAKSHA Assistance:** The assistant provides rule-based explanations based on scan findings.

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/v1/scans/` | Create a website scan |
| `GET` | `/api/v1/scans/` | Retrieve scan history |
| `GET` | `/api/v1/scans/{scan_id}` | Retrieve a specific scan |

The frontend assistant request is sent to `/api/v1/assistant`.

## Risk Scoring

ThreatScope uses an internal heuristic scoring model. It is **not a CVSS score** and is not a formal security rating.

### Severity Weights

| Severity | Points |
|---|---:|
| Critical | 40 |
| High | 25 |
| Medium | 10 |
| Low | 3 |
| Informational | 0 |

Additional scoring rules:

- A known malicious reputation match contributes 70 points.
- Related security-header findings (TS-003 to TS-006) share a combined score cap of 20 points.
- The final risk score is capped at 100.
- The security score is calculated as 100 minus the risk score.

### Risk Levels

| Risk Score | Risk Level |
|---|---|
| 0–14 | Low |
| 15–39 | Medium |
| 40–100 | High |

A known malicious reputation match also results in a High risk classification.

## Findings and Confidence

A finding can include:

- Rule ID and check name.
- Status and severity.
- Explanation and supporting evidence.
- Remediation recommendation.
- References, where available.
- A qualitative confidence indicator.

Confidence indicators are not calibrated probabilities. Unavailable or inconclusive checks are distinguished from completed checks when assessment coverage is calculated.

## OWASP References

Selected checks are partially mapped to relevant OWASP standards and guidelines:

- **OWASP Web Security Testing Guide (WSTG):** Provides guidance for testing website security.
- **OWASP Application Security Verification Standard (ASVS 5.0):** Provides security verification requirements and references.

These mappings provide testing context only. They do not establish complete OWASP coverage or prove compliance.

## Future Scope

ThreatScope can be enhanced in the future through the following improvements:

- **Advanced Vulnerability Detection:** Include more comprehensive security checks to identify additional website vulnerabilities.
- **AI-Powered Analysis:** Improve RAKSHA with advanced AI capabilities for more detailed explanations and recommendations.
- **Detailed TLS Analysis:** Add deeper SSL/TLS configuration and certificate checks.
- **Real-Time Monitoring:** Enable continuous website security monitoring and alerts.
- **PDF Report Generation:** Allow users to download detailed security assessment reports.
- **Expanded Threat Intelligence:** Integrate additional threat intelligence sources for better URL reputation analysis.
- **Improved Dashboard:** Add more visual analytics and security trends.

These improvements can make ThreatScope a more comprehensive and effective website security assessment platform.

## Testing

Run the backend tests from the `backend` directory:

```bash
pytest -v
```

The backend README records a test result of **36 tests passed**. Tests cover API behaviour, scanner checks, risk scoring, and explanation generation.

This is the result documented in the project files; it is not a claim that the tests were rerun during this README preparation.

## Limitations

ThreatScope is an experimental prototype:

- Security-header checks primarily assess header presence and selected values.
- TLS checks are not a comprehensive protocol or cipher-suite audit.
- Cookie checks use heuristic evaluation.
- Reputation lookup depends on external service availability.
- The scanner does not perform authenticated testing, application workflow testing, source-code analysis, dependency auditing, or comprehensive vulnerability exploitation.
- RAKSHA's explanation generation is rule-based; it is not a live large-language-model integration.
- A clean scan does not guarantee that a website is secure.

## Responsible Use

Use ThreatScope only on websites that you own or have explicit permission to assess. Manually review and verify findings before making security decisions.

## Disclaimer

ThreatScope is an experimental security assessment prototype. It is not a replacement for a professional penetration test, a comprehensive security audit, or continuous security monitoring.

