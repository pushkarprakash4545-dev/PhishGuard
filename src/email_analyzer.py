
import re
import sys
from pathlib import Path
from email.utils import parseaddr
from urllib.parse import urlparse

try:
    from .threat_intel import check_url, display_url_report
except ImportError:
    from threat_intel import check_url, display_url_report


def extract_field(pattern, text):
    match = re.search(
        pattern,
        text,
        re.IGNORECASE | re.MULTILINE
    )

    if match:
        return match.group(1).strip()

    return "Not found"


def get_domain(email_address):
    if "@" in email_address:
        return email_address.rsplit("@", 1)[1].lower()

    return None


def analyze_email(file_path):

    file_path = Path(file_path)

    if not file_path.exists():
        print(f"[ERROR] Email file not found: {file_path}")
        return None

    with open(file_path, "r", encoding="utf-8") as file:
        email_data = file.read()

    # STEP 1: Extract email information

    sender_raw = extract_field(r"^From:\s*(.*)$", email_data)

    return_path_raw = extract_field(
        r"^Return-Path:\s*(.*)$",
        email_data
    )

    sender = parseaddr(sender_raw)[1]
    return_path = parseaddr(return_path_raw)[1]

    spf = extract_field(r"\bspf=(\w+)", email_data).lower()
    dkim = extract_field(r"\bdkim=(\w+)", email_data).lower()
    dmarc = extract_field(r"\bdmarc=(\w+)", email_data).lower()

    sender_domain = get_domain(sender)
    return_path_domain = get_domain(return_path)

    # STEP 2: Extract unique URLs

    extracted_urls = re.findall(
        r"https?://[^\s<>\"']+",
        email_data
    )

    extracted_urls = [
        url.rstrip(".,;:!?)")
        for url in extracted_urls
    ]

    urls = list(dict.fromkeys(extracted_urls))

    # STEP 3: Initialize assessment

    risk_score = 0
    findings = []
    observations = []
    url_reports = []

    # STEP 4: Analyze SPF

    if spf == "fail":
        risk_score += 25
        findings.append("SPF authentication failed")

    elif spf == "softfail":
        risk_score += 10
        findings.append("SPF returned softfail")

    elif spf == "pass":
        observations.append("SPF authentication passed")

    elif spf == "none":
        observations.append("SPF result unavailable")

    # STEP 5: Analyze DKIM

    if dkim == "fail":
        risk_score += 15
        findings.append("DKIM authentication failed")

    elif dkim == "pass":
        observations.append("DKIM authentication passed")

    elif dkim == "none":
        observations.append(
            "No DKIM signature reported; investigate if relevant"
        )

    # STEP 6: Analyze DMARC

    if dmarc == "fail":
        risk_score += 20
        findings.append("DMARC authentication failed")

    elif dmarc == "pass":
        observations.append("DMARC authentication passed")

    elif dmarc == "none":
        observations.append("DMARC result unavailable")

    # STEP 7: Compare sender and Return-Path

    if sender_domain and return_path_domain:

        if sender_domain != return_path_domain:
            observations.append(
                "Sender and Return-Path domains differ"
            )

    # STEP 8: Inspect URL domains

    url_domains = set()

    for url in urls:
        domain = urlparse(url).hostname

        if domain:
            url_domains.add(domain.lower())

    for domain in sorted(url_domains):

        if sender_domain and domain != sender_domain:
            observations.append(
                f"External URL domain detected: {domain}"
            )

    # STEP 9: Detect urgent language

    urgent_words = [
        "urgent",
        "immediately",
        "suspended",
        "suspension",
        "verify your account",
        "failure to verify"
    ]

    email_lower = email_data.lower()

    if any(word in email_lower for word in urgent_words):
        risk_score += 10
        findings.append(
            "Urgent or threatening language detected"
        )

    # STEP 10: Limit score

    risk_score = min(risk_score, 100)

    # STEP 11: Classify risk

    if risk_score >= 60:
        classification = "HIGH REVIEW PRIORITY"
        recommended_action = (
            "Escalate for investigation and review."
        )

    elif risk_score >= 30:
        classification = "MEDIUM REVIEW PRIORITY"
        recommended_action = (
            "Investigate the reported risk indicators."
        )

    else:
        classification = "LOW REVIEW PRIORITY"
        recommended_action = (
            "No configured high-risk indicators detected."
        )

    # STEP 12: Collect threat intelligence

    for url in urls:

        print("\nConnecting to Phishunt...")
        print("Investigating:", url)

        result = check_url(url)

        url_reports.append({
            "url": url,
            "result": result
        })

        display_url_report(url, result)

    # STEP 13: Build structured report data

    report_data = {
        "report_type": "PhishGuard Email Security Analysis",
        "analyzed_file": file_path.name,

        "email_information": {
            "sender": sender or "Not found",
            "return_path": return_path or "Not found",
            "sender_domain": sender_domain,
            "return_path_domain": return_path_domain
        },

        "authentication": {
            "spf": spf,
            "dkim": dkim,
            "dmarc": dmarc
        },

        "extracted_urls": urls,

        "threat_intelligence": url_reports,

        "security_findings": findings,

        "observations": observations,

        "risk_assessment": {
            "score": risk_score,
            "classification": classification,
            "recommended_action": recommended_action
        },

        "important_notes": [
            "Email risk score does not include Phishunt's URL score.",
            "Threat intelligence results are separate evidence.",
            "No evidence does not mean the URL or email is safe."
        ]
    }

    # STEP 14: Display email report

    print("\n" + "=" * 48)
    print("          PHISHGUARD v3.1 REPORT")
    print("=" * 48)

    print("\nAnalyzed File:", file_path.name)

    print("\nEmail Information")
    print("-" * 35)
    print("Sender:", sender or "Not found")
    print("Return-Path:", return_path or "Not found")

    print("\nAuthentication Results")
    print("-" * 35)
    print("SPF:", spf)
    print("DKIM:", dkim)
    print("DMARC:", dmarc)

    print("\nExtracted URLs")
    print("-" * 35)

    if urls:
        for url in urls:
            print(url)
    else:
        print("No URLs found")

    print("\n" + "=" * 48)
    print("       URL THREAT INTELLIGENCE")
    print("=" * 48)

    if not urls:
        print("No URLs available for investigation.")

    print("\nSecurity Findings")
    print("-" * 35)

    if findings:
        for finding in findings:
            print("[!] ", finding)
    else:
        print("No configured risk indicators detected")

    print("\nObservations")
    print("-" * 35)

    if observations:
        for observation in observations:
            print("[i] ", observation)
    else:
        print("No additional observations")

    print("\nEmail Risk Assessment")
    print("-" * 35)
    print("Risk Score:", risk_score, "/100")
    print("Classification:", classification)

    print("\nRecommended Action")
    print(recommended_action)

    print("\nImportant:")

    for note in report_data["important_notes"]:
        print(note)

    print("\n" + "=" * 48)
    print("             ANALYSIS COMPLETED")
    print("=" * 48)

    # STEP 15: Return structured data

    return report_data


if __name__ == "__main__":

    if len(sys.argv) > 1:
        email_file = sys.argv[1]
    else:
        email_file = "samples/suspicious_email.txt"

    analyze_email(email_file)
