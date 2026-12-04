
import json
import tempfile
import unittest
from pathlib import Path

try:
    from src.report_generator import save_reports
except ImportError:
    from report_generator import save_reports


class TestReportGenerator(unittest.TestCase):

    def setUp(self):
        self.sample_data = {
            "report_type": "PhishGuard Email Security Analysis",
            "analyzed_file": "suspicious_email.txt",

            "email_information": {
                "sender": "test@example.com",
                "return_path": "bounce@example.com",
                "sender_domain": "example.com",
                "return_path_domain": "example.com"
            },

            "authentication": {
                "spf": "fail",
                "dkim": "pass",
                "dmarc": "fail"
            },

            "extracted_urls": [
                "https://example.com/login"
            ],

            "threat_intelligence": [
                {
                    "url": "https://example.com/login",
                    "result": {
                        "verdict": "no_evidence",
                        "verdict_confidence": "low",
                        "live_analysis": {
                            "url_risk": "minimal",
                            "url_risk_score": 5
                        }
                    }
                }
            ],

            "security_findings": [
                "SPF authentication failed"
            ],

            "observations": [
                "DKIM authentication passed"
            ],

            "risk_assessment": {
                "score": 45,
                "classification": "MEDIUM REVIEW PRIORITY",
                "recommended_action": "Investigate the reported risk indicators."
            },

            "important_notes": [
                "No evidence does not mean the URL or email is safe."
            ]
        }

        self.temp_dir = tempfile.TemporaryDirectory()
        self.output_dir = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_generate_txt_and_json_reports(self):

        saved_files = save_reports(
            self.sample_data,
            self.output_dir
        )

        self.assertTrue(saved_files["txt"].exists())
        self.assertTrue(saved_files["json"].exists())

    def test_json_report_contains_analysis_data(self):

        saved_files = save_reports(
            self.sample_data,
            self.output_dir
        )

        with open(saved_files["json"], "r", encoding="utf-8") as file:
            data = json.load(file)

        self.assertEqual(
            data["email_information"]["sender"],
            "test@example.com"
        )

        self.assertEqual(
            data["risk_assessment"]["score"],
            45
        )

        self.assertIn("generated_at", data)

    def test_txt_report_contains_security_findings(self):

        saved_files = save_reports(
            self.sample_data,
            self.output_dir
        )

        content = saved_files["txt"].read_text(
            encoding="utf-8"
        )

        self.assertIn("PHISHGUARD SECURITY REPORT", content)
        self.assertIn("SPF authentication failed", content)
        self.assertIn("MEDIUM REVIEW PRIORITY", content)


if __name__ == "__main__":
    unittest.main()
