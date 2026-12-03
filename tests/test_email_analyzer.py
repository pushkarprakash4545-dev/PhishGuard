
import unittest
import subprocess
import sys
from pathlib import Path

# Project directory
PROJECT_ROOT = Path(__file__).resolve().parent.parent

ANALYZER = PROJECT_ROOT / "src" / "email_analyzer.py"


class TestPhishGuard(unittest.TestCase):

    def run_analyzer(self, sample_file):

        sample_path = PROJECT_ROOT / "samples" / sample_file

        result = subprocess.run(
            [
                sys.executable,
                str(ANALYZER),
                str(sample_path)
            ],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True
        )

        return result.stdout + result.stderr

    def test_suspicious_email(self):

        output = self.run_analyzer("suspicious_email.txt")

        self.assertIn("Risk Score: 55 /100", output)
        self.assertIn("MEDIUM REVIEW PRIORITY", output)
        self.assertIn("SPF authentication failed", output)
        self.assertIn("DMARC authentication failed", output)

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
