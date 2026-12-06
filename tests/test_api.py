"""API integration tests for PhishGuard FastAPI, SQLite, JWT RBAC, and rate limiting."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

try:
    from fastapi.testclient import TestClient
    from api import app as api_module
    from api import database as db_module
    from api.security import auth_rate_limiter, scan_rate_limiter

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
        self.temp_path = Path(self.temp_dir.name)
        self.reports_dir = self.temp_path / "reports"
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.temp_path / "test_phishguard.db"

        self.orig_reports_dir = api_module.REPORTS_DIR
        api_module.REPORTS_DIR = self.reports_dir

        scan_rate_limiter.reset()
        auth_rate_limiter.reset()
        api_module.initialize_app_state(f"sqlite:///{self.db_path.as_posix()}")

        self.client = TestClient(api_module.app)

    def tearDown(self):
        if db_module._engine is not None:
            db_module._engine.dispose()
        api_module.REPORTS_DIR = self.orig_reports_dir
        self.temp_dir.cleanup()

    def _login_headers(self, username: str, password: str) -> dict[str, str]:
        res = self.client.post(
            "/api/auth/login",
            json={"username": username, "password": password},
        )
        self.assertEqual(res.status_code, 200)
        token = res.json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    def test_health_security_headers_and_unauth_gate(self):
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["status"], "ok")
        self.assertEqual(health.json()["database"], "sqlite")
        self.assertEqual(health.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(health.headers.get("x-frame-options"), "DENY")

        unauth_samples = self.client.get("/api/samples")
        self.assertEqual(unauth_samples.status_code, 401)

    def test_register_login_and_samples(self):
        reg = self.client.post(
            "/api/auth/register",
            json={
                "username": "soc_tester",
                "email": "soc_tester@example.com",
                "password": "StrongPassword#1",
            },
        )
        self.assertEqual(reg.status_code, 201)
        self.assertEqual(reg.json()["user"]["role"], "analyst")
        headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

        samples = self.client.get("/api/samples", headers=headers)
        self.assertEqual(samples.status_code, 200)
        filenames = [item["filename"] for item in samples.json()]
        self.assertIn("lab_phishing_email.txt", filenames)
        self.assertIn("phishing_mime_sample.eml", filenames)

    def test_scan_email_iocs_rbac_and_audit(self):
        analyst_headers = self._login_headers("analyst", "Analyst@123!")
        admin_headers = self._login_headers("admin", "Admin@123!")

        sample_email = (
            "From: security@micros0ft-support.example\n"
            "Return-Path: bounce@unknown.example\n"
            "Subject: URGENT Account Verification\n\n"
            "Verify your account immediately at https://micros0ft-security.example/verify\n"
        )

        with patch("src.email_analyzer.check_url", return_value=MOCK_INTEL_RESPONSE):
            res = self.client.post(
                "/api/scan/email",
                headers=analyst_headers,
                json={
                    "content": sample_email,
                    "filename": "lab_test.txt",
                    "save_report": True,
                },
            )

        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["report"]["risk_assessment"]["score"], 36)
        self.assertIsNotNone(body["saved_files"])

        report_id = Path(body["saved_files"]["json"]).stem

        list_res = self.client.get("/api/reports?priority=MEDIUM", headers=analyst_headers)
        self.assertEqual(list_res.status_code, 200)
        self.assertEqual(len(list_res.json()), 1)
        self.assertEqual(list_res.json()[0]["id"], report_id)
        self.assertEqual(list_res.json()[0]["created_by"], "analyst")

        iocs_res = self.client.get("/api/iocs?ioc_type=url", headers=analyst_headers)
        self.assertEqual(iocs_res.status_code, 200)
        self.assertEqual(len(iocs_res.json()), 1)
        self.assertIn("hxxps://micros0ft-security[.]example/verify", iocs_res.json()[0]["defanged_value"])

        # Analyst cannot delete reports or view admin audit logs (RBAC 403)
        self.assertEqual(
            self.client.delete(f"/api/reports/{report_id}", headers=analyst_headers).status_code,
            403,
        )
        self.assertEqual(
            self.client.get("/api/audit", headers=analyst_headers).status_code,
            403,
        )

        # Admin can download, delete, and inspect audit logs
        dl_res = self.client.get(
            f"/api/reports/{report_id}/download?format=txt",
            headers=admin_headers,
        )
        self.assertEqual(dl_res.status_code, 200)
        self.assertIn("PHISHGUARD SECURITY REPORT", dl_res.text)

        del_res = self.client.delete(f"/api/reports/{report_id}", headers=admin_headers)
        self.assertEqual(del_res.status_code, 200)
        self.assertEqual(len(self.client.get("/api/reports", headers=admin_headers).json()), 0)

        audit_res = self.client.get("/api/audit", headers=admin_headers)
        self.assertEqual(audit_res.status_code, 200)
        actions = [entry["action"] for entry in audit_res.json()]
        self.assertIn("EMAIL_SCAN", actions)
        self.assertIn("REPORT_DELETE", actions)

    def test_upload_mime_eml_file(self):
        analyst_headers = self._login_headers("analyst", "Analyst@123!")
        eml_bytes = (Path(__file__).resolve().parent.parent / "samples" / "phishing_mime_sample.eml").read_bytes()

        with patch("src.email_analyzer.check_url", return_value=MOCK_INTEL_RESPONSE):
            res = self.client.post(
                "/api/scan/email/upload",
                headers=analyst_headers,
                files={"file": ("phishing_mime_sample.eml", eml_bytes, "message/rfc822")},
                data={"save_report": "true"},
            )

        self.assertEqual(res.status_code, 200)
        report = res.json()["report"]
        self.assertEqual(len(report["attachments"]), 1)
        self.assertEqual(len(report["spoofed_links"]), 1)

        sha_iocs = self.client.get("/api/iocs?ioc_type=sha256", headers=analyst_headers)
        self.assertEqual(sha_iocs.status_code, 200)
        self.assertEqual(len(sha_iocs.json()), 1)

    def test_scan_url_validation_and_lookup(self):
        analyst_headers = self._login_headers("analyst", "Analyst@123!")
        bad_res = self.client.post(
            "/api/scan/url",
            headers=analyst_headers,
            json={"url": "ftp://invalid.example"},
        )
        self.assertEqual(bad_res.status_code, 400)

        with patch("api.app.check_url", return_value=MOCK_INTEL_RESPONSE):
            ok_res = self.client.post(
                "/api/scan/url",
                headers=analyst_headers,
                json={"url": "https://micros0ft-security.example/verify"},
            )
        self.assertEqual(ok_res.status_code, 200)
        self.assertEqual(ok_res.json()["result"]["verdict"], "likely_phishing")

    def test_path_traversal_and_rate_limit(self):
        analyst_headers = self._login_headers("analyst", "Analyst@123!")
        for bad_id in ["foo..bar", "bad$id", "..%5CREADME"]:
            res = self.client.get(f"/api/reports/{bad_id}", headers=analyst_headers)
            self.assertEqual(res.status_code, 400)

        orig_limit = auth_rate_limiter.max_requests
        auth_rate_limiter.max_requests = 2
        auth_rate_limiter.reset()
        try:
            self.client.post("/api/auth/login", json={"username": "x", "password": "y"})
            self.client.post("/api/auth/login", json={"username": "x", "password": "y"})
            limited = self.client.post("/api/auth/login", json={"username": "x", "password": "y"})
            self.assertEqual(limited.status_code, 429)
        finally:
            auth_rate_limiter.max_requests = orig_limit
            auth_rate_limiter.reset()


if __name__ == "__main__":
    unittest.main()
