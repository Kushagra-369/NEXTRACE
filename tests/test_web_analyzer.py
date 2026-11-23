import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

import requests

from nextrace.web_analyzer import (
    validate_url,
    analyze_web,
    export_json,
)


class TestWebAnalyzer(unittest.TestCase):

    def test_valid_url(self):
        self.assertTrue(validate_url("http://127.0.0.1:3000"))

    def test_reject_invalid_url(self):
        self.assertFalse(validate_url("not-a-url"))

    def test_reject_unsupported_scheme(self):
        self.assertFalse(validate_url("ftp://127.0.0.1"))

    @patch("nextrace.web_analyzer.requests.get")
    def test_analyze_headers(self, mock_get):
        response = Mock()
        response.status_code = 200
        response.url = "https://example.test"
        response.headers = {
            "Content-Type": "text/html",
            "X-Frame-Options": "SAMEORIGIN",
            "Strict-Transport-Security": "max-age=31536000",
        }
        mock_get.return_value = response

        result = analyze_web("https://example.test")

        self.assertEqual(result["status_code"], 200)

        headers = {
            item["header"]: item["status"]
            for item in result["headers"]
        }

        self.assertEqual(headers["x-frame-options"], "present")
        self.assertEqual(headers["content-security-policy"], "missing")
        self.assertEqual(headers["strict-transport-security"], "present")

    @patch("nextrace.web_analyzer.requests.get")
    def test_hsts_not_applicable_on_http(self, mock_get):
        response = Mock()
        response.status_code = 200
        response.url = "http://127.0.0.1:3000"
        response.headers = {}
        mock_get.return_value = response

        result = analyze_web("http://127.0.0.1:3000")

        hsts = next(
            item for item in result["headers"]
            if item["header"] == "strict-transport-security"
        )
        self.assertEqual(hsts["status"], "not_applicable")

    @patch("nextrace.web_analyzer.requests.get")
    def test_network_error(self, mock_get):
        mock_get.side_effect = requests.ConnectionError("Connection refused")

        with self.assertRaises(RuntimeError):
            analyze_web("http://127.0.0.1:3000")

    def test_json_export(self):
        sample = {"tool": "NEXTRACE", "status_code": 200}

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "reports" / "report.json"
            saved_path = export_json(sample, output)

            self.assertTrue(saved_path.exists())

            with saved_path.open(encoding="utf-8") as file:
                loaded = json.load(file)

            self.assertEqual(loaded, sample)


if __name__ == "__main__":
    unittest.main()
