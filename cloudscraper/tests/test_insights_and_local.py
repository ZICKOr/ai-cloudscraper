"""Tests for local domain insights and basic request flow."""
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import cloudscraper
from cloudscraper.domain_insights import DomainInsights


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        body = b"hello from local server"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestDomainInsights(unittest.TestCase):
    def test_records_and_reports(self):
        insights = DomainInsights()
        response = type("Resp", (), {"status_code": 200})()
        insights.record("https://example.com/a", response, 0.25)
        insights.record("https://example.com/b", type("Resp", (), {"status_code": 503})(), 0.75)

        report = insights.get_domain_insights("example.com")
        self.assertEqual(report["total_requests"], 2)
        self.assertEqual(report["success_count"], 1)
        self.assertEqual(report["failure_count"], 1)
        self.assertAlmostEqual(report["success_rate"], 0.5)
        self.assertEqual(report["status_counts"], {200: 1, 503: 1})
        self.assertIn("example.com", insights.get_optimization_report()["domains"])

    def test_reset(self):
        insights = DomainInsights()
        response = type("Resp", (), {"status_code": 200})()
        insights.record("example.com", response, 0.1)
        insights.reset("example.com")
        self.assertEqual(insights.get_domain_insights("example.com")["total_requests"], 0)


class TestLocalRequest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_get_and_insights_without_ai_urllib4(self):
        scraper = cloudscraper.create_scraper(
            enable_stealth=False,
            min_request_interval=0,
            rotate_tls_ciphers=False,
            ai_optimize=True,
        )
        try:
            response = scraper.get(self.url, timeout=10)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.text, "hello from local server")
            insights = scraper.get_domain_insights(f"127.0.0.1:{self.port}")
            self.assertEqual(insights["total_requests"], 1)
            self.assertEqual(insights["success_rate"], 1.0)
        finally:
            scraper.close()

    def test_unified_session_uses_local_insights(self):
        scraper = cloudscraper.UnifiedSession(
            enable_stealth=False,
            min_request_interval=0,
            rotate_tls_ciphers=False,
        )
        try:
            self.assertIsInstance(scraper.ai_client, DomainInsights)
            response = scraper.get(self.url, timeout=10)
            self.assertEqual(response.status_code, 200)
        finally:
            scraper.close()


if __name__ == "__main__":
    unittest.main()
