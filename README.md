# 🛡️ PhishGuard – Email & URL Security Scanner

PhishGuard is a Python-based cybersecurity project designed to analyze suspicious emails and URLs, identify potential phishing indicators, assess security risks, and generate detailed security reports.

The project combines email security analysis with external threat intelligence to help users investigate potentially malicious emails and links.

## 🚀 Features

### 1. Email Security Analysis
- Extract sender and Return-Path information.
- Analyze available SPF, DKIM, and DMARC authentication results.
- Extract URLs from email content.
- Identify suspicious email indicators.

### 2. URL Threat Intelligence
- Investigate URLs using the Phishunt threat intelligence API.
- Retrieve available threat intelligence information.
- Evaluate URL risk levels.
- Generate URL security assessments.

### 3. Risk Assessment
- Evaluate suspicious indicators.
- Calculate email and URL risk scores.
- Classify security risks.
- Display security findings.

### 4. Security Reports
- Generate TXT security reports.
- Generate structured JSON reports.
- Save reports locally for further analysis.

## 🛠️ Technologies Used

- Python
- Regular Expressions
- JSON
- HTTP Requests using Python standard library
- Phishunt Threat Intelligence API
- Unit Testing

## 📂 Project Structure

```text
PhishGuard/
│
├── src/
│   ├── email_analyzer.py
│   ├── threat_intel.py
│   ├── report_generator.py
│   └── main.py
│
├── tests/
│   ├── test_email_analyzer.py
│   ├── test_integration.py
│   ├── test_report_generator.py
│   └── test_threat_intel.py
│
├── samples/
│   └── suspicious_email.txt
│
├── reports/
│
├── .gitignore
├── requirements.txt
└── README.md
```

## ⚙️ Installation

### 1. Clone the repository

```bash
git clone https://github.com/pushkarprakash4545-dev/PhishGuard.git```

### 2. Navigate to the project directory

```bash
cd PhishGuard
```

### 3. Create a virtual environment (recommended)

```bash
python -m venv venv
```

Activate it on Windows:

```powershell
.\venv\Scripts\Activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

PhishGuard currently uses Python standard-library modules and does not require external Python packages.

## ▶️ Usage

### Scan an email

```bash
python src/main.py --email samples/suspicious_email.txt
```

### Scan a URL

```bash
python src/threat_intel.py https://example.com
```

## 📊 Security Analysis

PhishGuard provides security information such as:

- Sender information
- Email authentication results
- Extracted URLs
- Threat intelligence findings
- URL risk assessment
- Overall security findings

Risk assessments are based on available analysis and threat intelligence evidence.

## 🧪 Testing

Run the automated test suite:

```bash
python -m unittest discover -s tests -v
```

**Current test results: 15/15 tests passing.**

The test suite covers email analysis, URL threat intelligence, report generation, error handling, and integration workflows.

## ⚠️ Limitations

- Threat intelligence results depend on external API availability.
- An absence of threat intelligence evidence does not guarantee that a URL is safe.
- Email authentication analysis depends on the authentication information available in the analyzed email.
- Risk scores are indicators, not definitive proof of malicious activity.

## 🔮 Future Improvements

- Add more threat intelligence sources.
- Improve phishing detection and risk scoring.
- Introduce a graphical user interface.
- Add domain reputation analysis.
- Improve security report visualization.
- Expand automated test coverage.

## 👨‍💻 Author

**Pushkar Prakash**

Cybersecurity and Software Development Enthusiast

---

*PhishGuard is an educational cybersecurity project intended for defensive security analysis and awareness.*