
import hashlib
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from email.utils import parseaddr
from email import policy
from email.parser import Parser
from urllib.parse import urlparse

try:
    from .threat_intel import check_url, display_url_report
except ImportError:
    from threat_intel import check_url, display_url_report


HIGH_RISK_ATTACHMENT_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".hta", ".msi", ".iso", ".img",
    ".dll", ".xlsm", ".docm", ".pptm", ".zip", ".rar", ".7z",
}


class _AnchorLinkExtractor(HTMLParser):
    """Extract <a href="..."> elements and their visible anchor text from HTML."""

    def __init__(self):
        super().__init__()
        self.links = []
        self._current_href = None
        self._text_parts = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            attr_map = dict(attrs)
            href = attr_map.get("href")
            if href:
                self._current_href = href.strip()
                self._text_parts = []

    def handle_data(self, data):
        if self._current_href is not None:
            self._text_parts.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._current_href is not None:
            visible_text = " ".join("".join(self._text_parts).split())
            self.links.append((self._current_href, visible_text))
            self._current_href = None
            self._text_parts = []


def _extract_visible_domain(text):
    """Return a domain if anchor visible text appears to display a URL or hostname."""
    if not text:
        return None
    url_match = re.search(r"https?://[^\s<>\"']+", text, re.IGNORECASE)
    if url_match:
        parsed = urlparse(url_match.group(0))
        return parsed.hostname.lower() if parsed.hostname else None
    domain_match = re.fullmatch(
        r"(?:www\.)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)",
        text.strip(),
    )
    if domain_match:
        return domain_match.group(0).lower()
    return None


def extract_mime_forensics(email_data):
    """
    Parse MIME parts to decode plain/HTML bodies, inspect <a href> links
    for display-text spoofing, and safely hash attachments in memory.
    """
    cleaned = email_data.lstrip("\ufeff")
    lines = cleaned.splitlines()
    while lines and not lines[0].strip():
        lines.pop(0)
    normalized = "\n".join(lines)

    message = Parser(policy=policy.default).parsestr(normalized)

    decoded_texts = []
    html_urls = []
    spoofed_links = []
    attachments = []

    parts = message.walk() if message.is_multipart() else [message]
    for part in parts:
        if part.is_multipart():
            continue

        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        content_type = (part.get_content_type() or "application/octet-stream").lower()

        if disposition == "attachment" or filename:
            safe_name = Path(filename).name if filename else "unnamed_attachment"
            payload = part.get_payload(decode=True)
            if payload is None:
                raw_payload = part.get_payload()
                payload = (
                    raw_payload.encode("utf-8", errors="replace")
                    if isinstance(raw_payload, str)
                    else b""
                )
            sha256_hash = hashlib.sha256(payload).hexdigest()
            ext = Path(safe_name).suffix.lower()
            attachments.append({
                "filename": safe_name,
                "content_type": content_type,
                "size_bytes": len(payload),
                "sha256": sha256_hash,
                "high_risk": ext in HIGH_RISK_ATTACHMENT_EXTENSIONS,
            })
            continue

        if content_type in ("text/plain", "text/html"):
            try:
                body_text = part.get_content()
            except Exception:
                raw_bytes = part.get_payload(decode=True) or b""
                body_text = raw_bytes.decode("utf-8", errors="replace")

            if isinstance(body_text, bytes):
                body_text = body_text.decode("utf-8", errors="replace")

            if body_text:
                decoded_texts.append(body_text)

            if content_type == "text/html" and body_text:
                extractor = _AnchorLinkExtractor()
                extractor.feed(body_text)
                for href, visible_text in extractor.links:
                    parsed_href = urlparse(href)
                    if parsed_href.scheme.lower() in ("http", "https") and parsed_href.hostname:
                        html_urls.append(href)
                        actual_domain = parsed_href.hostname.lower()
                        visible_domain = _extract_visible_domain(visible_text)
                        if (
                            visible_domain
                            and visible_domain != actual_domain
                            and not actual_domain.endswith("." + visible_domain)
                        ):
                            spoofed_links.append({
                                "display_text": visible_text,
                                "href": href,
                                "display_domain": visible_domain,
                                "actual_domain": actual_domain,
                            })

    return {
        "decoded_body_text": "\n".join(decoded_texts),
        "html_urls": list(dict.fromkeys(html_urls)),
        "spoofed_links": spoofed_links,
        "attachments": attachments,
    }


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

    # STEP 2: Parse MIME bodies, attachments, and unique URLs

    mime_forensics = extract_mime_forensics(email_data)
    decoded_body = mime_forensics["decoded_body_text"]
    analysis_text = f"{email_data}\n{decoded_body}" if decoded_body else email_data

    extracted_urls = re.findall(
        r"https?://[^\s<>\"']+",
        analysis_text
    )

    extracted_urls = [
        url.rstrip(".,;:!?)")
        for url in extracted_urls
    ] + mime_forensics["html_urls"]

    urls = list(dict.fromkeys(extracted_urls))
    attachments = mime_forensics["attachments"]
    spoofed_links = mime_forensics["spoofed_links"]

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

    # STEP 9: Detect urgent language, deceptive HTML links, and risky attachments

    urgent_words = [
        "urgent",
        "immediately",
        "suspended",
        "suspension",
        "verify your account",
        "failure to verify"
    ]

    email_lower = analysis_text.lower()

    if any(word in email_lower for word in urgent_words):

        email_score += 10

        findings.append(
            "Urgent or threatening language detected"
        )

    if spoofed_links:
        email_score += 15
        findings.append(
            f"Deceptive hyperlink detected ({len(spoofed_links)} link(s) mask destination domain)"
        )

    high_risk_attachments = [att for att in attachments if att.get("high_risk")]
    if high_risk_attachments:
        email_score += 15
        names = ", ".join(att["filename"] for att in high_risk_attachments)
        findings.append(
            f"Suspicious attachment extension detected: {names}"
        )
    elif attachments:
        observations.append(
            f"Email contains {len(attachments)} attachment(s) hashed for IOC inspection"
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

        "attachments": attachments,

        "spoofed_links": spoofed_links,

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
