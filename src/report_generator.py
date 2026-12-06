
import json
from datetime import datetime
from pathlib import Path


def generate_txt_report(data, output_path):

    email = data["email_information"]
    authentication = data["authentication"]
    assessment = data["risk_assessment"]

    lines = [
        "=" * 60,
        "              PHISHGUARD SECURITY REPORT",
        "=" * 60,
        "",
        f"Generated At: {data['generated_at']}",
        f"Analyzed File: {data['analyzed_file']}",
        "",
        "EMAIL INFORMATION",
        "-" * 40,
        f"Sender: {email['sender']}",
        f"Return-Path: {email['return_path']}",
        f"Sender Domain: {email['sender_domain']}",
        f"Return-Path Domain: {email['return_path_domain']}",
        "",
        "AUTHENTICATION RESULTS",
        "-" * 40,
        f"SPF: {authentication['spf']}",
        f"DKIM: {authentication['dkim']}",
        f"DMARC: {authentication['dmarc']}",
        "",
        "EXTRACTED URLS",
        "-" * 40,
    ]

    if data["extracted_urls"]:
        lines.extend(data["extracted_urls"])
    else:
        lines.append("No URLs found")

    attachments = data.get("attachments") or []
    if attachments:
        lines.extend(["", "ATTACHMENTS (SHA-256)", "-" * 40])
        for att in attachments:
            risk_tag = " [HIGH RISK]" if att.get("high_risk") else ""
            lines.append(
                f"{att.get('filename')} ({att.get('size_bytes', 0)} bytes){risk_tag} | SHA-256: {att.get('sha256')}"
            )

    spoofed_links = data.get("spoofed_links") or []
    if spoofed_links:
        lines.extend(["", "DECEPTIVE HYPERLINKS", "-" * 40])
        for link in spoofed_links:
            lines.append(
                f"Displayed: {link.get('display_domain')} -> Actual: {link.get('href')}"
            )

    lines.extend([
        "",
        "THREAT INTELLIGENCE",
        "-" * 40
    ])

    if data["threat_intelligence"]:

        for item in data["threat_intelligence"]:
            result = item["result"] or {}

            lines.append(f"URL: {item['url']}")

            if "error" in result:
                lines.append(f"Lookup Error: {result['error']}")
            else:
                live = result.get("live_analysis") or {}

                lines.append(
                    f"Verdict: {result.get('verdict', 'Unknown')}"
                )

                lines.append(
                    f"Confidence: {result.get('verdict_confidence', 'Unknown')}"
                )

                lines.append(
                    f"URL Risk: {live.get('url_risk', 'Unknown')}"
                )

                lines.append(
                    f"URL Risk Score: {live.get('url_risk_score', 'Unknown')}"
                )

            lines.append("")

    else:
        lines.append("No URL intelligence available.")

    lines.extend([
        "SECURITY FINDINGS",
        "-" * 40
    ])

    if data["security_findings"]:
        for finding in data["security_findings"]:
            lines.append(f"[!] {finding}")
    else:
        lines.append("No configured risk indicators detected")

    lines.extend([
        "",
        "OBSERVATIONS",
        "-" * 40
    ])

    if data["observations"]:
        for observation in data["observations"]:
            lines.append(f"[i] {observation}")
    else:
        lines.append("No additional observations")

    lines.extend([
        "",
        "RISK ASSESSMENT",
        "-" * 40,
        f"Risk Score: {assessment['score']} /100",
        f"Classification: {assessment['classification']}",
        f"Recommended Action: {assessment['recommended_action']}",
        "",
        "IMPORTANT NOTES",
        "-" * 40
    ])

    lines.extend(data["important_notes"])

    lines.extend([
        "",
        "=" * 60,
        "                  END OF REPORT",
        "=" * 60
    ])

    output_path.write_text(
        "\n".join(lines),
        encoding="utf-8"
    )


def save_reports(data, output_dir="reports"):

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().astimezone().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    report_data = dict(data)
    report_data["generated_at"] = datetime.now().astimezone().isoformat()

    base_name = (
        f"email_report_{Path(data['analyzed_file']).stem}_{timestamp}"
    )

    json_path = output_dir / f"{base_name}.json"
    txt_path = output_dir / f"{base_name}.txt"

    # Generate JSON report

    json_path.write_text(
        json.dumps(report_data, indent=4, ensure_ascii=False),
        encoding="utf-8"
    )

    # Generate TXT report

    generate_txt_report(report_data, txt_path)

    return {
        "json": json_path,
        "txt": txt_path
    }
