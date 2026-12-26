"""Live Cloudflare/anti-bot tests.

Opt in with: CLOUDSCRAPER_LIVE=1 pytest -m integration cloudscraper/tests/test_live_antibot.py
These hit real third-party sites, so they are skipped by default.
"""
import os
import unittest

import pytest

import cloudscraper

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.environ.get("CLOUDSCRAPER_LIVE") != "1",
        reason="Set CLOUDSCRAPER_LIVE=1 to run live anti-bot tests",
    ),
]

TARGETS = [
    "https://nowsecure.nl/",
    "https://nopecha.com/demo/cloudflare",
    "https://www.hathitrust.org/",
]


class TestLiveAntiBot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scraper = cloudscraper.create_scraper(
            solveDepth=3,
            max_403_retries=1,
        )

    @classmethod
    def tearDownClass(cls):
        cls.scraper.close()

    def test_nowsecure_bypass(self):
        response = self.scraper.get("https://nowsecure.nl/", timeout=25)
        self.assertGreaterEqual(response.status_code, 200)
        self.assertLess(response.status_code, 500)
        if response.status_code == 200:
            self.assertGreater(len(response.content), 5000)
            self.assertNotIn("Just a moment", response.text[:500])

    def test_protected_sites_return_clean_responses(self):
        for url in TARGETS:
            with self.subTest(url=url):
                response = self.scraper.get(url, timeout=25)
                self.assertGreaterEqual(response.status_code, 200)
                self.assertLess(response.status_code, 500)
                self.assertTrue(response.content)
                if "cf-mitigated" in response.headers:
                    self.assertEqual(response.headers.get("cf-mitigated"), "challenge")

    def test_warm_get_bypass_turns_403_to_200(self):
        from cloudscraper.trust_builder import warm_get

        response = warm_get(
            "https://nowsecure.nl/",
            disguise=True,
            depth=5,
            debug=False,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("cf_clearance", response.cookies)
        self.assertGreater(len(response.text), 5000)
        self.assertNotIn("Just a moment", response.text[:500])

    def test_domain_insights_recorded_live(self):
        scraper = cloudscraper.create_scraper(
            solveDepth=2, max_403_retries=0, ai_optimize=True
        )
        try:
            scraper.get("https://nowsecure.nl/", timeout=25)
            report = scraper.get_optimization_report()
            self.assertIn("nowsecure.nl", report["domains"])
            self.assertGreaterEqual(report["domains"]["nowsecure.nl"]["total_requests"], 1)
        finally:
            scraper.close()


if __name__ == "__main__":
    unittest.main()
