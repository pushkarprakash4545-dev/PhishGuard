# 🛡️ PhishGuard – Email & URL Security Scanner

PhishGuard is a Python-based cybersecurity project designed to analyze suspicious emails and URLs, identify potential phishing indicators, assess security risks, and generate detailed security reports.

The project combines email security analysis with external threat intelligence to help users investigate potentially malicious emails and links.

## 🚀 Features

### 1. Email & MIME Security Analysis
- Extract sender, Subject, and Return-Path information.
- Analyze available SPF, DKIM, and DMARC authentication results strictly from email headers (ignoring spoofed body headers).
- Parse full `.eml` MIME multipart emails (decode `text/plain` and `text/html` bodies).
- Detect deceptive HTML `<a href>` hyperlinks where visible display text spoofs a different domain.
- Safely hash email attachments in memory (**SHA-256**) and flag high-risk executable/script/macro extensions.
- Extract URLs from email content and HTML anchors.
- Identify suspicious urgent language and domain inconsistencies.

### 2. Full-Stack SOC Dashboard, Persistence & Security
- **FastAPI REST Backend (`api/`)** with Pydantic validation and Swagger/OpenAPI docs (`/docs`).
- **SQLite Persistence (`SQLAlchemy`)** storing scan reports, user accounts, security audit logs, and an indexed **IOC Explorer** (`sender`, `domain`, `url`, `sha256`).
- **JWT Authentication & RBAC** (`analyst` and `admin` roles), PBKDF2-HMAC-SHA256 password hashing, per-IP sliding-window rate limiting, and defensive HTTP security headers.
- **React + Vite SOC UI (`frontend/`)** with Dark/Light themes, risk gauges, analytics charts, defanged IOC tables, Phishunt signal heatmaps, and print-ready PDF briefs.

### 2. URL Threat Intelligence
- Investigate URLs using the Phishunt threat intelligence API.
- Retrieve available threat intelligence information.
- Evaluate URL risk indicators.
- Display threat intelligence findings and confidence levels.
- Identify URLs with available malicious activity evidence.

### 3. Risk Assessment
- Evaluate suspicious email indicators.
- Calculate email risk scores.
- Retrieve separate URL risk assessments.
- Classify security risks.
- Display security findings and recommended actions.

**Note:** Email risk scoring and external URL threat intelligence are reported separately. URL risk information may also contribute to the overall email risk score according to the configured scoring logic.

### 4. Security Reports
- Generate TXT security reports.
- Generate structured JSON reports.
- Save reports locally for further analysis.
- Include email information, authentication results, and risk assessments.

## 🛠️ Technologies Used

- Python (standard-library core scanner)
- FastAPI, Pydantic, SQLAlchemy & PyJWT (REST API, SQLite ORM, JWT RBAC)
- React & Vite (SOC Analyst Web Dashboard)
- Docker & GitHub Actions CI
- Regular Expressions
- JSON
- HTTP requests using Python standard library
- Phishunt Threat Intelligence API
- Python Unit Testing
- Git and GitHub

## 📂 Project Structure

```text
PhishGuard/
│
├── api/                     # FastAPI REST backend & schemas
│   ├── __init__.py
│   ├── app.py
│   └── schemas.py
│
├── frontend/                # React + Vite SOC Analyst Dashboard
│   ├── src/
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
│
├── src/
│   ├── email_analyzer.py
│   ├── threat_intel.py
│   ├── report_generator.py
│   └── main.py
│
├── tests/
│   ├── test_api.py
│   ├── test_email_analyzer.py
│   ├── test_integration.py
│   ├── test_report_generator.py
│   └── test_threat_intel.py
│
├── samples/
│   ├── legitimate_email.txt
│   ├── suspicious_email.txt
│   └── lab_phishing_email.txt
│
├── reports/                 # Generated reports (gitignored)
│
├── docs/
│   ├── email-scan.png
│   ├── url-scan.png
│   └── test-results.png
│
├── .gitignore
├── requirements.txt
├── requirements-api.txt
└── README.md
```

## ⚙️ Installation

### 1. Clone the repository

```bash
git clone https://github.com/pushkarprakash4545-dev/PhishGuard.git
```

### 2. Navigate to the project directory

```bash
cd PhishGuard
```

### 3. Create a virtual environment (recommended)

```bash
python -m venv venv
```

Activate it on Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

PhishGuard currently uses Python standard-library modules and does not require external Python packages.

An internet connection is required for external threat intelligence lookups.

## ▶️ Usage

### Scan an email

Analyze a legitimate email:

```bash
python src/main.py --email samples/legitimate_email.txt
```

Analyze a suspicious email:

```bash
python src/main.py --email samples/suspicious_email.txt
```

Analyze a lab phishing email:

```bash
python src/main.py --email samples/lab_phishing_email.txt
```

### Scan a URL

```bash
python src/threat_intel.py https://example.com
```

The URL scanner validates the input and queries the Phishunt threat intelligence API.

### Run the Full-Stack Web Dashboard (FastAPI + React)

1. Install API dependencies inside your virtual environment:

```powershell
.\venv\Scripts\Activate.ps1
pip install -r requirements-api.txt
```

2. Build the React frontend (first time or after editing `frontend/`):

```powershell
cd frontend
npm install
npm run build
cd ..
```

3. Start the PhishGuard server (`http://127.0.0.1:8000`, OpenAPI docs at `http://127.0.0.1:8000/docs`):

```powershell
uvicorn api.app:app --port 8000
```

Local demo accounts seeded on first startup (override via `PHISHGUARD_DEMO_ANALYST_PASS` / `PHISHGUARD_DEMO_ADMIN_PASS`):
- **Analyst**: `analyst` / `Analyst@123!` (scan emails/URLs, view reports & IOCs)
- **Admin**: `admin` / `Admin@123!` (full access including deleting reports & viewing `/api/audit`)

### Run with Docker

```bash
docker compose up --build
```

### Generated Reports

After email analysis, PhishGuard generates:

- TXT security report
- JSON security report

Reports are saved in the local `reports/` directory.

## 📸 Project Screenshots

### 1. Email Security Analysis

![PhishGuard Email Scan](docs/email-scan.png)

### 2. URL Threat Intelligence

![PhishGuard URL Scan](docs/url-scan.png)

### 3. Automated Test Results

![PhishGuard Test Results](docs/test-results.png)

## 📊 Security Analysis

PhishGuard provides security information including:

- Sender and Return-Path information.
- SPF, DKIM, and DMARC results.
- Extracted URLs.
- Suspicious email indicators.
- External threat intelligence findings.
- Email risk classification.
- URL risk assessment.
- Recommended security actions.

Risk assessments are based on available analysis and threat intelligence evidence.

## 🧪 Testing

Run the automated test suite:

```bash
python -m unittest discover -s tests -v
```

**Latest verified test results: 16/16 tests passed.**

The test suite covers:

- Legitimate and suspicious email analysis.
- Email authentication checks.
- Authentication-like text in the email body being ignored.
- URL threat intelligence.
- Email scanning workflows.
- URL scanning workflows.
- API error handling.
- Network failure handling.
- TXT and JSON report generation.

## ⚠️ Limitations

- Threat intelligence results depend on the availability and coverage of external sources.
- A URL receiving a `no_evidence` verdict should not automatically be considered safe.
- Authentication results are extracted from supplied email headers. A text-based email file can contain forged headers, so PhishGuard cannot independently establish that authentication results came from a trusted receiving mail server.
- Risk scores are indicators for investigation, not definitive proof of malicious activity.
- Sender and Return-Path domain differences are observations, not proof of phishing.
- Sample email files are test fixtures and do not represent all real-world phishing campaigns.

## 🔐 Responsible Use

PhishGuard is developed for educational purposes, cybersecurity learning, and defensive email security analysis.

Use the tool only on emails and URLs you are authorized to investigate.

Do not use its results as the sole basis for security decisions.

## 👨‍💻 Author

**Pushkar Prakash**

GitHub: [pushkarprakash4545-dev](https://github.com/pushkarprakash4545-dev)

Project Repository: [PhishGuard](https://github.com/pushkarprakash4545-dev/PhishGuard)

---

**PhishGuard – Investigate. Analyze. Protect.**