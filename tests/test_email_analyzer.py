
import unittest
from io import StringIO
from contextlib import redirect_stdout
from unittest.mock import patch
from pathlib import Path

from src.email_analyzer import analyze_email


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = PROJECT_ROOT / "samples"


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


class TestPhishGuard(unittest.TestCase):

    def run_analyzer(self, sample_file):

        sample_path = SAMPLES / sample_file
        output = StringIO()

        with patch(
            "src.email_analyzer.check_url",
            return_value=MOCK_INTEL_RESPONSE
        ):
            with redirect_stdout(output):
                analyze_email(sample_path)

        return output.getvalue()

    def test_suspicious_email(self):

        output = self.run_analyzer("suspicious_email.txt")

        self.assertIn("Risk Score: 55 /100", output)
        self.assertIn("MEDIUM REVIEW PRIORITY", output)
        self.assertIn("SPF authentication failed", output)
        self.assertIn("DMARC authentication failed", output)
        self.assertIn("no_evidence", output)

    def test_legitimate_email(self):

        output = self.run_analyzer("legitimate_email.txt")

        self.assertIn("Risk Score: 0 /100", output)
        self.assertIn("LOW REVIEW PRIORITY", output)
        self.assertIn("SPF authentication passed", output)
        self.assertIn("DMARC authentication passed", output)
        self.assertNotIn(
            "[!]  External URL domain",
            output
        )
        self.assertNotIn(
            "[!]  Sender and Return-Path domains differ",
            output
        )

    def test_missing_email_file(self):

        output = StringIO()
        missing_file = SAMPLES / "does_not_exist.txt"

        with redirect_stdout(output):
            analyze_email(missing_file)

        self.assertIn("Email file not found", output.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
