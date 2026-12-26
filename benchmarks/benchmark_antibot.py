#!/usr/bin/env python3
"""Benchmark CloudScraper strategies against anti-bot URLs.

Usage:
    python benchmarks/benchmark_antibot.py https://site1 https://site2 --json out.json
    python benchmarks/benchmark_antibot.py --file urls.txt --strategies requests,cloudscraper,curl_cffi,warm_get
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

import cloudscraper


def _is_challenge(response: Any) -> bool:
    headers = getattr(response, "headers", {}) or {}
    if str(headers.get("cf-mitigated", "")).lower() == "challenge":
        return True
    text = (getattr(response, "text", "") or "")[:4000].lower()
    return any(m in text for m in ("just a moment", "cf-mitigated", "_cf_chl_opt"))


def _run_strategy(name: str, url: str, timeout: float) -> dict[str, Any]:
    started = time.time()
    try:
        if name == "requests":
            import requests
            r = requests.get(url, timeout=timeout)
            return _result(r.status_code, r.text, r, started)
        if name == "curl_cffi":
            from curl_cffi import requests as creq
            r = creq.get(url, impersonate="chrome", timeout=timeout)
            return _result(r.status_code, r.text, r, started)
        if name == "cloudscraper":
            s = cloudscraper.create_scraper(transport="requests", enable_stealth=False,
                                            min_request_interval=0,
                                            enable_cookie_persistence=False)
            try:
                r = s.get(url, timeout=timeout)
                return _result(r.status_code, r.text, r, started)
            finally:
                s.close()
        if name == "cloudscraper_auto":
            s = cloudscraper.create_scraper(mode="auto", enable_stealth=False,
                                            min_request_interval=0,
                                            enable_cookie_persistence=False)
            try:
                r = s.get(url, timeout=timeout)
                return _result(r.status_code, r.text, r, started)
            finally:
                s.close()
        if name == "warm_get":
            from cloudscraper.trust_builder import warm_get
            r = warm_get(url, disguise=True, depth=2, debug=False)
            return _result(r.status_code, r.text, r, started)
        return {"strategy": name, "url": url, "error": "unknown strategy"}
    except Exception as exc:
        return {
            "strategy": name, "url": url, "status": None, "challenge": None,
            "ok": False, "seconds": round(time.time() - started, 3),
            "error": f"{type(exc).__name__}: {exc}",
        }


def _result(status: int, text: str, response: Any, started: float) -> dict[str, Any]:
    challenge = _is_challenge(response)
    return {
        "strategy": "",
        "url": "",
        "status": status,
        "challenge": challenge,
        "ok": 200 <= status < 300 and not challenge,
        "seconds": round(time.time() - started, 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("urls", nargs="*")
    parser.add_argument("--file", help="Text file with one URL per line")
    parser.add_argument(
        "--strategies",
        default="requests,cloudscraper,cloudscraper_auto,curl_cffi,warm_get",
    )
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--json")
    args = parser.parse_args()

    urls = list(args.urls)
    if args.file:
        urls.extend(
            line.strip() for line in Path(args.file).read_text().splitlines()
            if line.strip() and not line.startswith("#")
        )

    strategies = [s.strip() for s in args.strategies.split(",") if s.strip()]
    results = []
    for url in urls:
        for strategy in strategies:
            entry = _run_strategy(strategy, url, args.timeout)
            entry["strategy"] = strategy
            entry["url"] = url
            results.append(entry)
            print(
                f"{strategy:18s} {str(entry.get('status')):>4s} "
                f"{'OK' if entry.get('ok') else 'FAIL':4s} "
                f"{entry.get('seconds', 0):6.2f}s {url} "
                f"{entry.get('error', '')}"
            )

    summary = {}
    for strategy in strategies:
        rows = [r for r in results if r["strategy"] == strategy]
        if not rows:
            continue
        wins = sum(1 for r in rows if r.get("ok"))
        summary[strategy] = {
            "attempts": len(rows),
            "successes": wins,
            "success_rate": round(100.0 * wins / len(rows), 1),
            "avg_seconds": round(
                sum(r.get("seconds", 0) for r in rows) / len(rows), 2
            ),
        }

    print("\nSummary:")
    for name, row in summary.items():
        print(
            f"  {name:18s} {row['successes']}/{row['attempts']} "
            f"({row['success_rate']}%) avg {row['avg_seconds']}s"
        )

    if args.json:
        Path(args.json).write_text(
            json.dumps({"summary": summary, "results": results}, indent=2)
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
