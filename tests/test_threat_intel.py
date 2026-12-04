
import unittest
import json
from io import StringIO
from contextlib import redirect_stdout
from unittest.mock import patch, MagicMock
from urllib.error import HTTPError, URLError

from src.threat_intel import check_url, display_url_report


class TestThreatIntelligence(unittest.TestCase):

    def test_successful_api_response(self):

        mock_response = MagicMock()
        mock_response.__enter__.return_value = mock_response

        mock_response.read.return_value = json.dumps({
            "verdict": "no_evidence",
            "verdict_confidence": "low",
            "live_analysis": {
                "url_risk": "minimal",
                "url_risk_score": 5
            }
        }).encode("utf-8")

        with patch(
            "src.threat_intel.urllib.request.urlopen",
            return_value=mock_response
        ):

            result = check_url("https://example.com")

        self.assertEqual(result["verdict"], "no_evidence")

    def test_http_error(self):

        error = HTTPError(
            "https://phishunt.io",
            429,
            "Too Many Requests",
            None,
            None
        )

        with patch(
            "src.threat_intel.urllib.request.urlopen",
            side_effect=error
        ):

            result = check_url("https://example.com")

        self.assertIn("error", result)
        self.assertIn("429", result["error"])

    def test_network_error(self):

        with patch(
            "src.threat_intel.urllib.request.urlopen",
            side_effect=URLError("Network unavailable")
        ):

            result = check_url("https://example.com")

        self.assertIn("error", result)
        self.assertIn("Network error", result["error"])

    def test_invalid_json_response(self):

        mock_response = MagicMock()
        mock_response.__enter__.return_value = mock_response
        mock_response.read.return_value = b"invalid json"

        with patch(
            "src.threat_intel.urllib.request.urlopen",
            return_value=mock_response
        ):

            result = check_url("https://example.com")

        self.assertIn("error", result)
        self.assertEqual(
            result["error"],
            "Invalid API response"
        )

    def test_display_url_report(self):

        sample_data = {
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

        output = StringIO()

        with redirect_stdout(output):
            display_url_report(
                "https://example.com",
                sample_data
            )

        report = output.getvalue()

        self.assertIn("no_evidence", report)
        self.assertIn("Confidence: low", report)
        self.assertIn("No evidence does not mean safe", report)


if __name__ == "__main__":
    unittest.main(verbosity=2)
