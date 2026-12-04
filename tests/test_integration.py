
import unittest
from unittest.mock import patch
from io import StringIO
from contextlib import redirect_stdout
from pathlib import Path

from src.main import scan_email, scan_url


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = PROJECT_ROOT / "samples"


MOCK_REPORT_DATA = {
    "email_information": {
        "sender": "support@example.com",
        "return_path": "support@example.com",
        "subject": "Security Alert"
    },
    "authentication": {
        "spf": "pass",
        "dkim": "pass",
        "dmarc": "pass"
    },
    "risk_assessment": {
        "risk_score": 0,
        "priority": "LOW REVIEW PRIORITY"
    },
    "security_findings": [],
    "extracted_urls": []
}


MOCK_INTEL_RESPONSE = {
    "verdict": "no_evidence",
    "verdict_confidence": "low",
    "live_analysis": {
        "url_risk": "minimal",
        "url_risk_score": 5
    },
    "known": {
        "in_active_feed": False,
        "previously_active": False
    },
    "external_feeds": {
        "openphish": False,
        "phishtank": False
    },
    "probability": {
        "percent": 2,
        "coverage": "passive_url_only"
    },
    "verdict_basis": [
        "URL shape has a low risk score"
    ]
}


class TestPhishGuardIntegration(unittest.TestCase):

    @patch("src.main.save_reports")
    @patch("src.main.analyze_email")
    def test_email_scanning_workflow(
        self,
        mock_analyze,
        mock_save
    ):

        mock_analyze.return_value = MOCK_REPORT_DATA

        mock_save.return_value = {
            "txt": "reports/test_report.txt",
            "json": "reports/test_report.json"
        }

        output = StringIO()

        with redirect_stdout(output):
            scan_email(SAMPLES / "legitimate_email.txt")

        result = output.getvalue()

        mock_analyze.assert_called_once()
        mock_save.assert_called_once_with(MOCK_REPORT_DATA)

        self.assertIn(
            "Starting email security analysis",
            result
        )

        self.assertIn(
            "REPORT GENERATION COMPLETED",
            result
        )

        self.assertIn(
            "test_report.txt",
            result
        )

        self.assertIn(
            "test_report.json",
            result
        )

    @patch("src.main.display_url_report")
    @patch("src.main.check_url")
    def test_url_scanning_workflow(
        self,
        mock_check,
        mock_display
    ):

        mock_check.return_value = MOCK_INTEL_RESPONSE

        output = StringIO()

        test_url = "https://example.com"

        with redirect_stdout(output):
            scan_url(test_url)

        result = output.getvalue()

        mock_check.assert_called_once_with(test_url)

        mock_display.assert_called_once_with(
            test_url,
            MOCK_INTEL_RESPONSE
        )

        self.assertIn(
            "Starting URL threat investigation",
            result
        )

        self.assertIn(
            "URL investigation completed",
            result
        )

    def test_missing_email_file(self):

        output = StringIO()

        missing_file = SAMPLES / "does_not_exist.txt"

        with redirect_stdout(output):
            scan_email(missing_file)

        self.assertIn(
            "Email file not found",
            output.getvalue()
        )

    @patch("src.main.analyze_email")
    def test_email_analysis_error(self, mock_analyze):

        mock_analyze.side_effect = Exception(
            "Test analysis error"
        )

        output = StringIO()

        with redirect_stdout(output):
            scan_email(SAMPLES / "legitimate_email.txt")

        self.assertIn(
            "Email analysis failed",
            output.getvalue()
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
