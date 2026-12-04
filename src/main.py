
import argparse
from pathlib import Path

try:
    from .email_analyzer import analyze_email
    from .threat_intel import check_url, display_url_report
    from .report_generator import save_reports
except ImportError:
    from email_analyzer import analyze_email
    from threat_intel import check_url, display_url_report
    from report_generator import save_reports


def print_banner():
    print("\n" + "=" * 55)
    print("             PHISHGUARD SECURITY SCANNER")
    print("=" * 55)


def scan_email(email_file):

    file_path = Path(email_file)

    if not file_path.exists():
        print(f"\n[ERROR] Email file not found: {file_path}")
        return

    print("\n[+] Starting email security analysis...")

    try:
        report_data = analyze_email(file_path)

        if report_data is None:
            return

        print("\n[+] Generating security reports...")

        saved_files = save_reports(report_data)

        print("\n" + "=" * 48)
        print("       REPORT GENERATION COMPLETED")
        print("=" * 48)

        print("\nTXT Report:")
        print(saved_files["txt"])

        print("\nJSON Report:")
        print(saved_files["json"])

    except Exception as error:
        print(f"\n[ERROR] Email analysis failed: {error}")


def scan_url(url):

    print("\n[+] Starting URL threat investigation...")
    print("[+] Connecting to threat intelligence API...")

    try:
        result = check_url(url)
        display_url_report(url, result)

        print("\n[+] URL investigation completed.")

    except Exception as error:
        print(f"\n[ERROR] URL investigation failed: {error}")


def main():

    parser = argparse.ArgumentParser(
        description="PhishGuard - Email and URL Security Scanner"
    )

    parser.add_argument(
        "--email",
        help="Path to an email file"
    )

    parser.add_argument(
        "--url",
        help="URL to investigate"
    )

    args = parser.parse_args()

    if args.email and args.url:
        parser.error("Use either --email or --url, not both.")

    print_banner()

    if args.email:
        scan_email(args.email)

    elif args.url:
        scan_url(args.url)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
