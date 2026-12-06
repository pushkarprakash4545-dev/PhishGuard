
import re
import sys
from pathlib import Path
from email.utils import parseaddr
from email import policy
from email.parser import Parser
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


def parse_email_headers(email_data):
    """
    Parse only the email header section.

    Leading blank lines and a UTF-8 BOM are ignored.
    The parser stops at the first blank line, so
    authentication-looking text in the body is ignored.
    """

    cleaned_data = email_data.lstrip("\ufeff")

    lines = cleaned_data.splitlines()

    # Ignore blank lines before the first header.
    while lines and not lines[0].strip():
        lines.pop(0)

    header_lines = []

    # Collect headers only, stopping at the first blank line.
    for line in lines:

        if not line.strip():
            break

        header_lines.append(line)

    header_text = "\n".join(header_lines)

    message = Parser(
        policy=policy.default
    ).parsestr(header_text + "\n\n")

    return message


def analyze_email_content(email_data, source_name="email_input.txt", verbose=True):
    """Analyze raw email text and return a structured security report."""

    # STEP 1: Extract email information from headers only

    message = parse_email_headers(email_data)

    sender_raw = message.get("From", "")

    return_path_raw = message.get(
        "Return-Path",
        ""
    )

    subject_raw = message.get("Subject", "")

    sender = parseaddr(str(sender_raw))[1] or "Not found"

    return_path = (
        parseaddr(str(return_path_raw))[1] or "Not found"
    )

    subject = str(subject_raw).strip() or "Not found"

    # Read authentication results only from email headers.

    authentication_headers = message.get_all(
        "Authentication-Results",
        []
    )

    authentication_data = " ".join(
        str(header) for header in authentication_headers
    )

    spf = extract_field(
        r"\bspf=(\w+)",
        authentication_data
    ).lower()

    dkim = extract_field(
        r"\bdkim=(\w+)",
        authentication_data
    ).lower()

    dmarc = extract_field(
        r"\bdmarc=(\w+)",
        authentication_data
    ).lower()

    sender_domain = get_domain(sender) if sender != "Not found" else None

    return_path_domain = (
        get_domain(return_path)
        if return_path != "Not found"
        else None
    )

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

    email_score = 0
    url_contribution = 0

    findings = []
    observations = []
    url_reports = []

    # STEP 4: Analyze SPF

    if spf == "fail":
        email_score += 25
        findings.append("SPF authentication failed")

    elif spf == "softfail":
        email_score += 10
        findings.append("SPF returned softfail")

    elif spf == "pass":
        observations.append("SPF authentication passed")

    else:
        observations.append("SPF result unavailable or not found")

    # STEP 5: Analyze DKIM

    if dkim == "fail":
        email_score += 15
        findings.append("DKIM authentication failed")

    elif dkim == "pass":
        observations.append("DKIM authentication passed")

    else:
        observations.append("DKIM result unavailable or not found")

    # STEP 6: Analyze DMARC

    if dmarc == "fail":
        email_score += 20
        findings.append("DMARC authentication failed")

    elif dmarc == "pass":
        observations.append("DMARC authentication passed")

    else:
        observations.append("DMARC result unavailable or not found")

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

        email_score += 10

        findings.append(
            "Urgent or threatening language detected"
        )

    # STEP 10: Collect URL threat intelligence

    for url in urls:

        if verbose:
            print("\nConnecting to Phishunt...")
            print("Investigating:", url)

        result = check_url(url)

        url_reports.append({
            "url": url,
            "result": result
        })

        if verbose:
            display_url_report(url, result)

    # STEP 11: Calculate URL risk contribution

    valid_url_scores = []

    for report in url_reports:

        result = report.get("result") or {}

        if not isinstance(result, dict):
            continue

        if "error" in result:
            continue

        live = result.get("live_analysis") or {}

        if not isinstance(live, dict):
            continue

        score = live.get("url_risk_score")

        if (
            isinstance(score, (int, float))
            and not isinstance(score, bool)
            and 0 <= score <= 100
        ):

            valid_url_scores.append(score)

    if valid_url_scores:

        highest_url_score = max(valid_url_scores)

        # Only URLs with a score of 30 or higher
        # contribute to the overall email risk score.

        if highest_url_score >= 30:

            url_contribution = round(
                highest_url_score * 0.40
            )

        else:

            url_contribution = 0

        observations.append(
            f"Highest URL risk score: {highest_url_score}/100"
        )

    else:

        highest_url_score = None
        url_contribution = 0

        observations.append(
            "URL threat intelligence score unavailable"
        )

    # STEP 12: Calculate final risk score

    risk_score = min(
        email_score + url_contribution,
        100
    )

    # STEP 13: Classify risk

    if risk_score >= 60:

        classification = "HIGH REVIEW PRIORITY"

        recommended_action = (
            "Escalate for investigation. "
            "Do not click suspicious links or provide credentials."
        )

    elif risk_score >= 30:

        classification = "MEDIUM REVIEW PRIORITY"

        recommended_action = (
            "Investigate suspicious indicators before trusting "
            "the email."
        )

    else:

        classification = "LOW REVIEW PRIORITY"

        recommended_action = (
            "No configured high-risk indicators detected. "
            "Low risk does not establish that the email is safe."
        )

    # STEP 14: Build structured report data

    report_data = {

        "report_type": "PhishGuard Email Security Analysis",

        "analyzed_file": source_name,

        "email_information": {

            "sender": sender,

            "return_path": return_path,

            "subject": subject,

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

            "recommended_action": recommended_action,

            "email_indicator_score": email_score,

            "url_risk_contribution": url_contribution,

            "highest_url_risk_score": highest_url_score

        },

        "important_notes": [

            "Final risk score combines email indicators and URL threat intelligence.",

            "URL contribution uses the highest available URL risk score.",

            "URL scores below 30 do not contribute to the final score.",

            "Missing authentication results are not automatically treated as failures.",

            "Sender and Return-Path domain differences are observations, not proof of phishing.",

            "No evidence does not mean the URL or email is safe.",

            "Automated risk scores do not replace manual investigation."

        ]

    }

    # STEP 15: Display email report

    if verbose:
        print("\n" + "=" * 48)
        print("          PHISHGUARD v3.2 REPORT")
        print("=" * 48)

        print("\nAnalyzed File:", source_name)

        print("\nEmail Information")
        print("-" * 35)

        print("Sender:", sender)
        print("Return-Path:", return_path)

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
        print("       EMAIL SECURITY ASSESSMENT")
        print("=" * 48)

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

        print("\nRisk Score Breakdown")
        print("-" * 35)

        print("Email Indicator Score:", email_score, "/100")
        print("URL Risk Contribution:", url_contribution, "/40")

        if highest_url_score is not None:

            print("Highest URL Risk:", highest_url_score, "/100")

        else:

            print("Highest URL Risk: Unavailable")

        print("\nFinal Email Risk Assessment")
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

    # STEP 16: Return structured data

    return report_data


def analyze_email(file_path, verbose=True):

    file_path = Path(file_path)

    if not file_path.exists():
        if verbose:
            print(f"[ERROR] Email file not found: {file_path}")
        return None

    with open(file_path, "r", encoding="utf-8-sig") as file:
        email_data = file.read()

    return analyze_email_content(
        email_data,
        source_name=file_path.name,
        verbose=verbose,
    )


if __name__ == "__main__":

    if len(sys.argv) > 1:
        email_file = sys.argv[1]
    else:
        email_file = "samples/suspicious_email.txt"

    analyze_email(email_file)
