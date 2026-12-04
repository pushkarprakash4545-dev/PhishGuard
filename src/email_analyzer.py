
import re
import sys
from pathlib import Path
from email.utils import parseaddr
from urllib.parse import urlparse

from threat_intel import check_url, display_url_report


# ==========================================
# PHISHGUARD v3.1
# Email + Threat Intelligence Integration
# ==========================================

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
        return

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

    elif risk_score >= 30:
        classification = "MEDIUM REVIEW PRIORITY"

    else:
        classification = "LOW REVIEW PRIORITY"

    # STEP 12: Generate email report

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

    # STEP 13: Threat intelligence investigation

    print("\n" + "=" * 48)
    print("       URL THREAT INTELLIGENCE")
    print("=" * 48)

    if urls:

        for url in urls:

            print("\nConnecting to Phishunt...")
            print("Investigating:", url)

            result = check_url(url)

            display_url_report(url, result)

    else:
        print("No URLs available for investigation.")

    # STEP 14: Display security findings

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

    # STEP 15: Final email risk assessment

    print("\nEmail Risk Assessment")
    print("-" * 35)
    print("Risk Score:", risk_score, "/100")
    print("Classification:", classification)

    print("\nRecommended Action")

    if classification == "HIGH REVIEW PRIORITY":
        print("Escalate for investigation and review.")

    elif classification == "MEDIUM REVIEW PRIORITY":
        print("Investigate the reported risk indicators.")

    else:
        print("No configured high-risk indicators detected.")

    print("\nImportant:")
    print("Email risk score does not include Phishunt's URL score.")
    print("Threat intelligence results are separate evidence.")
    print("No evidence does not mean the URL or email is safe.")

    print("\n" + "=" * 48)
    print("             ANALYSIS COMPLETED")
    print("=" * 48)


# ==========================================
# PROGRAM ENTRY POINT
# ==========================================

if __name__ == "__main__":

    if len(sys.argv) > 1:
        email_file = sys.argv[1]
    else:
        email_file = "samples/suspicious_email.txt"

    analyze_email(email_file)
