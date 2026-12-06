"""API integration tests for PhishGuard FastAPI endpoints."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

try:
    from fastapi.testclient import TestClient
    from api import app as api_module

    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False


MOCK_INTEL_RESPONSE = {
    "verdict": "likely_phishing",
    "verdict_confidence": "medium",
    "live_analysis": {
        "url_risk": "high",
        "url_risk_score": 64,
        "brand_match": "microsoft",
        "impersonation": True,
    },
    "known": {
        "in_active_feed": False,
        "previously_active": False,
    },
    "external_feeds": {
        "openphish": False,
        "phishtank": False,
    },
    "probability": {
        "percent": 13,
        "coverage": "passive_url_only",
    },
    "verdict_basis": ["the URL shape scores 64/100"],
}


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI dependencies not installed in current Python environment")
class TestPhishGuardAPI(unittest.TestCase):

    def setUp(self):
        self.temp_dir = TemporaryDirectory()
        self.reports_dir = Path(self.temp_dir.name)
        self.orig_reports_dir = api_module.REPORTS_DIR
        api_module.REPORTS_DIR = self.reports_dir
        self.client = TestClient(api_module.app)

    def tearDown(self):
        api_module.REPORTS_DIR = self.orig_reports_dir
        self.temp_dir.cleanup()

    def test_health_and_samples(self):
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["status"], "ok")

        samples = self.client.get("/api/samples")
        self.assertEqual(samples.status_code, 200)
        filenames = [item["filename"] for item in samples.json()]
        self.assertIn("lab_phishing_email.txt", filenames)

    def test_scan_email_and_report_lifecycle(self):
        sample_email = (
            "From: security@micros0ft-support.example\n"
            "Return-Path: bounce@unknown.example\n"
            "Subject: URGENT Account Verification\n\n"
            "Verify your account immediately at https://micros0ft-security.example/verify\n"
        )

        with patch("src.email_analyzer.check_url", return_value=MOCK_INTEL_RESPONSE):
            res = self.client.post(
                "/api/scan/email",
                json={
                    "content": sample_email,
                    "filename": "lab_test.txt",
                    "save_report": True,
                },
            )

        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["report"]["risk_assessment"]["score"], 36)
        self.assertEqual(body["report"]["email_information"]["subject"], "URGENT Account Verification")
        self.assertIsNotNone(body["saved_files"])

        report_id = Path(body["saved_files"]["json"]).stem

        list_res = self.client.get("/api/reports")
        self.assertEqual(list_res.status_code, 200)
        self.assertEqual(len(list_res.json()), 1)
        self.assertEqual(list_res.json()[0]["id"], report_id)

        get_res = self.client.get(f"/api/reports/{report_id}")
        self.assertEqual(get_res.status_code, 200)
        self.assertEqual(get_res.json()["analyzed_file"], "lab_test.txt")

        dl_res = self.client.get(f"/api/reports/{report_id}/download?format=txt")
        self.assertEqual(dl_res.status_code, 200)
        self.assertIn("PHISHGUARD SECURITY REPORT", dl_res.text)

        del_res = self.client.delete(f"/api/reports/{report_id}")
        self.assertEqual(del_res.status_code, 200)
        self.assertEqual(len(self.client.get("/api/reports").json()), 0)

    def test_upload_email_file(self):
        with patch("src.email_analyzer.check_url", return_value=MOCK_INTEL_RESPONSE):
            res = self.client.post(
                "/api/scan/email/upload",
                files={"file": ("uploaded.eml", b"From: a@example.com\n\nUrgent check https://example.com", "text/plain")},
                data={"save_report": "false"},
            )

        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["report"]["analyzed_file"], "uploaded.eml")
        self.assertIsNone(res.json()["saved_files"])

    def test_scan_url_validation_and_lookup(self):
        bad_res = self.client.post("/api/scan/url", json={"url": "ftp://invalid.example"})
        self.assertEqual(bad_res.status_code, 400)

        with patch("api.app.check_url", return_value=MOCK_INTEL_RESPONSE):
            ok_res = self.client.post("/api/scan/url", json={"url": "https://micros0ft-security.example/verify"})
        self.assertEqual(ok_res.status_code, 200)
        self.assertEqual(ok_res.json()["result"]["verdict"], "likely_phishing")

    def test_path_traversal_rejected(self):
        for bad_id in ["foo..bar", "bad$id", "..%5CREADME"]:
            res = self.client.get(f"/api/reports/{bad_id}")
            self.assertEqual(res.status_code, 400)


if __name__ == "__main__":
    unittest.main()
