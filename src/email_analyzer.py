
import re
from email.utils import parseaddr
from urllib.parse import urlparse

# =====================================
# PHISHGUARD v2.0
# Automated Email Risk Assessment
# =====================================

# STEP 1: Read email sample

with open("samples/suspicious_email.txt", "r", encoding="utf-8") as file:
    email_data = file.read()


# STEP 2: Extract email information

def extract_field(pattern, text):
    match = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)

    if match:
        return match.group(1).strip()

    return "Not found"


sender_raw = extract_field(r"^From:\s*(.*)$", email_data)
return_path_raw = extract_field(r"^Return-Path:\s*(.*)$", email_data)

sender = parseaddr(sender_raw)[1]
return_path = parseaddr(return_path_raw)[1]

spf = extract_field(r"\bspf=(\w+)", email_data).lower()
dkim = extract_field(r"\bdkim=(\w+)", email_data).lower()
dmarc = extract_field(r"\bdmarc=(\w+)", email_data).lower()


# STEP 3: Extract domains and URLs

def get_domain(email_address):
    if "@" in email_address:
        return email_address.rsplit("@", 1)[1].lower()

    return None


sender_domain = get_domain(sender)
return_path_domain = get_domain(return_path)

urls = re.findall(r"https?://[^\s<>\"']+", email_data)

urls = [url.rstrip(".,;:!?)") for url in urls]


# STEP 4: Initialize risk assessment

risk_score = 0
findings = []


# STEP 5: Check SPF

if spf == "fail":
    risk_score += 25
    findings.append("SPF authentication failed")

elif spf == "pass":
    findings.append("SPF authentication passed")


# STEP 6: Check DKIM

if dkim == "none":
    risk_score += 5
    findings.append("DKIM signature not present")

elif dkim == "fail":
    risk_score += 15
    findings.append("DKIM authentication failed")

elif dkim == "pass":
    findings.append("DKIM authentication passed")


# STEP 7: Check DMARC

if dmarc == "fail":
    risk_score += 20
    findings.append("DMARC authentication failed")

elif dmarc == "pass":
    findings.append("DMARC authentication passed")


# STEP 8: Compare sender and Return-Path

if sender_domain and return_path_domain:

    if sender_domain != return_path_domain:
        risk_score += 15
        findings.append("Sender and Return-Path domains differ")


# STEP 9: Inspect URL domains

for url in urls:

    url_domain = urlparse(url).hostname

    if url_domain:
        url_domain = url_domain.lower()

        if sender_domain and url_domain != sender_domain:
            risk_score += 15
            findings.append(
                f"URL domain differs from sender domain: {url_domain}"
            )


# STEP 10: Detect urgent language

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
    findings.append("Urgent or threatening language detected")


# STEP 11: Limit score to 100

risk_score = min(risk_score, 100)


# STEP 12: Classify risk

if risk_score >= 60:
    classification = "HIGH RISK"

elif risk_score >= 30:
    classification = "MEDIUM RISK"

else:
    classification = "LOW RISK"


# STEP 13: Generate report

print("\n" + "=" * 45)
print("       PHISHGUARD SECURITY REPORT")
print("=" * 45)

print("\nSender:", sender or "Not found")
print("Return-Path:", return_path or "Not found")

print("\nAuthentication Results")
print("-" * 30)
print("SPF:", spf)
print("DKIM:", dkim)
print("DMARC:", dmarc)

print("\nExtracted URLs")
print("-" * 30)

for url in urls:
    print(url)

print("\nSecurity Findings")
print("-" * 30)

if findings:
    for finding in findings:
        print("[!] ", finding)
else:
    print("No configured warning indicators detected.")

print("\nRisk Assessment")
print("-" * 30)
print("Risk Score:", risk_score, "/100")
print("Classification:", classification)

print("\nRecommended Action:")

if classification == "HIGH RISK":
    print("Escalate for investigation and quarantine pending review.")

elif classification == "MEDIUM RISK":
    print("Investigate suspicious indicators before delivery.")

else:
    print("No configured high-risk indicators detected. Continue normal checks.")

print("\n" + "=" * 45)
print("       ANALYSIS COMPLETED")
print("=" * 45)
