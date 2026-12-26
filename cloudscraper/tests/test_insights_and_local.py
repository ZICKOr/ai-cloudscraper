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


class TestWarmResponseAndSession(unittest.TestCase):
    def test_warm_response_helpers(self):
        from cloudscraper.trust_builder import WarmResponse
        resp = WarmResponse(200, '{"ok": true}', 'https://example.com', {'cf_clearance': 'x'})
        self.assertTrue(resp.ok)
        self.assertEqual(resp.json(), {"ok": True})
        self.assertEqual(resp.content, b'{"ok": true}')
        bad = WarmResponse(403, 'no', 'https://example.com', {})
        self.assertFalse(bad.ok)
        with self.assertRaises(RuntimeError):
            bad.raise_for_status()

    def test_scraper_warm_get_syncs_cookies_and_ua(self):
        from cloudscraper.trust_builder import WarmResponse
        from unittest.mock import patch
        scraper = cloudscraper.create_scraper(enable_stealth=False)
        fake = WarmResponse(200, '<html>ok</html>', 'https://example.com', {'cf_clearance': 'abc'}, 'MyUA/1.0')
        try:
            with patch('cloudscraper.trust_builder.warm_get', return_value=fake):
                resp = scraper.warm_get('https://example.com', depth=1)
            self.assertIs(resp, fake)
            self.assertEqual(scraper.cookies.get('cf_clearance'), 'abc')
            self.assertEqual(scraper.headers['User-Agent'], 'MyUA/1.0')
        finally:
            scraper.close()


    def test_warm_get_engine_dispatch(self):
        from unittest.mock import patch
        from cloudscraper.browser_engines import EngineResult
        from cloudscraper.trust_builder import warm_get
        result = EngineResult(
            cookies={'cf_clearance': 'xyz'}, user_agent='UA', engine='patchright',
            status_code=200, title='Protected page', text='<html>real</html>',
        )
        with patch('cloudscraper.browser_engines.run_engine', return_value=result):
            resp = warm_get('https://example.com/protected', engine='patchright')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.cookies, {'cf_clearance': 'xyz'})
        self.assertEqual(resp.text, '<html>real</html>')


    def test_trust_builder_fallback_returns_synthetic_response(self):
        import requests
        from unittest.mock import patch
        from cloudscraper.trust_builder import WarmResponse
        scraper = cloudscraper.create_scraper(
            enable_stealth=False, min_request_interval=0,
            trust_builder_fallback=True,
        )
        original = requests.Response()
        original.status_code = 403
        original._content = b'<html>Just a moment...</html>'
        original.headers['cf-mitigated'] = 'challenge'
        original.url = 'https://example.com/protected'
        warm = WarmResponse(
            200, '<html>real warmed page</html>', 'https://example.com/protected',
            {'cf_clearance': 'warm-cookie'}, 'WarmUA/1.0',
            {'content-type': 'text/html', 'x-warm': '1'},
        )
        try:
            with patch('cloudscraper.trust_builder.warm_get', return_value=warm) as mocked:
                result = scraper._trust_builder_escalate(
                    'GET', 'https://example.com/protected', original
                )
            self.assertIsNotNone(result)
            self.assertEqual(result.status_code, 200)
            self.assertIn('real warmed page', result.text)
            self.assertEqual(result.headers['X-CloudScraper-Source'], 'trust_builder')
            self.assertEqual(scraper.cookies.get('cf_clearance'), 'warm-cookie')
            self.assertEqual(scraper.headers['User-Agent'], 'WarmUA/1.0')
            mocked.assert_called_once()
        finally:
            scraper.close()

    def test_trust_builder_skips_hard_blocks(self):
        import requests
        scraper = cloudscraper.create_scraper(
            enable_stealth=False, trust_builder_fallback=True,
        )
        blocked = requests.Response()
        blocked.status_code = 403
        blocked._content = b'Attention Required! | Cloudflare Error 1020'
        blocked.headers['Server'] = 'cloudflare'
        try:
            self.assertIsNone(scraper._trust_builder_escalate(
                'GET', 'https://example.com/', blocked
            ))
        finally:
            scraper.close()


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
