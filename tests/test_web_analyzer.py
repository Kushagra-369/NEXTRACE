import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

import requests

from nextrace.web_analyzer import validate_url, analyze_web, export_json


PUBLIC_DNS = [(None, None, None, None, ("93.184.216.34", 0))]


class TestWebAnalyzer(unittest.TestCase):

    def test_valid_public_url(self):
        with patch("nextrace.web_analyzer.socket.getaddrinfo", return_value=PUBLIC_DNS):
            self.assertTrue(validate_url("https://example.test"))

    def test_private_ip_blocked_by_default(self):
        self.assertFalse(validate_url("http://127.0.0.1:3000"))

    def test_private_ip_allowed_only_with_opt_in(self):
        self.assertTrue(validate_url("http://127.0.0.1:3000", allow_private=True))

    def test_reject_invalid_url(self):
        self.assertFalse(validate_url("not-a-url"))

    def test_reject_unsupported_scheme(self):
        self.assertFalse(validate_url("ftp://example.test"))

    def test_reject_private_dns_resolution(self):
        private_dns = [(None, None, None, None, ("10.0.0.5", 0))]
        with patch("nextrace.web_analyzer.socket.getaddrinfo", return_value=private_dns):
            self.assertFalse(validate_url("https://internal.test"))

    @patch("nextrace.web_analyzer.requests.Session.get")
    def test_analyze_headers(self, mock_get):
        response = Mock()
        response.status_code = 200
        response.url = "https://example.test"
        response.headers = {
            "Content-Type": "text/html",
            "X-Frame-Options": "SAMEORIGIN",
            "Strict-Transport-Security": "max-age=31536000",
        }
        response.is_redirect = False
        response.is_permanent_redirect = False
        mock_get.return_value = response

        with patch("nextrace.web_analyzer.socket.getaddrinfo", return_value=PUBLIC_DNS):
            result = analyze_web("https://example.test")

        self.assertEqual(result["status_code"], 200)
        headers = {item["header"]: item["status"] for item in result["headers"]}
        self.assertEqual(headers["x-frame-options"], "present")
        self.assertEqual(headers["content-security-policy"], "missing")
        self.assertEqual(headers["strict-transport-security"], "present")
        self.assertFalse(mock_get.call_args.kwargs["allow_redirects"])

    @patch("nextrace.web_analyzer.requests.Session.get")
    def test_hsts_not_applicable_on_http(self, mock_get):
        response = Mock()
        response.status_code = 200
        response.url = "http://127.0.0.1:3000"
        response.headers = {}
        response.is_redirect = False
        response.is_permanent_redirect = False
        mock_get.return_value = response

        result = analyze_web("http://127.0.0.1:3000", allow_private=True)
        hsts = next(item for item in result["headers"]
                    if item["header"] == "strict-transport-security")
        self.assertEqual(hsts["status"], "not_applicable")

    @patch("nextrace.web_analyzer.requests.Session.get")
    def test_blocks_redirect_to_private_ip(self, mock_get):
        response = Mock()
        response.status_code = 302
        response.url = "https://example.test"
        response.headers = {"Location": "http://127.0.0.1/admin"}
        response.is_redirect = True
        response.is_permanent_redirect = False
        mock_get.return_value = response

        with patch("nextrace.web_analyzer.socket.getaddrinfo", return_value=PUBLIC_DNS):
            with self.assertRaises(ValueError):
                analyze_web("https://example.test")

        self.assertEqual(mock_get.call_count, 1)

    @patch("nextrace.web_analyzer.requests.Session.get")
    def test_network_error(self, mock_get):
        mock_get.side_effect = requests.ConnectionError("Connection refused")
        with patch("nextrace.web_analyzer.socket.getaddrinfo", return_value=PUBLIC_DNS):
            with self.assertRaises(RuntimeError):
                analyze_web("https://example.test")

    def test_json_export(self):
        sample = {"tool": "NEXTRACE", "status_code": 200}
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "reports" / "report.json"
            saved_path = export_json(sample, output)
            self.assertTrue(saved_path.exists())
            with saved_path.open(encoding="utf-8") as file:
                self.assertEqual(json.load(file), sample)


if __name__ == "__main__":
    unittest.main()
