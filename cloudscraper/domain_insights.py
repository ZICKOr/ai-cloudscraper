"""Lightweight per-domain request insights.

Replaces the optional ai-urllib4 SmartClient integration. Tracks success
rates, latency, and status codes per domain using local heuristics only.
"""
import threading
import time
from collections import Counter, deque
from urllib.parse import urlparse


class DomainInsights:
    """Thread-safe per-domain request statistics and hints."""

    def __init__(self, history_size=50):
        self.history_size = history_size
        self._lock = threading.RLock()
        self._domains = {}

    @staticmethod
    def _domain(value):
        return urlparse(value).netloc or value or ''

    def _entry(self, domain):
        entry = self._domains.get(domain)
        if entry is None:
            entry = {
                'total_requests': 0,
                'success_count': 0,
                'failure_count': 0,
                'status_counts': Counter(),
                'avg_response_time': 0.0,
                'last_status': None,
                'last_seen': 0.0,
                'history': deque(maxlen=self.history_size),
            }
            self._domains[domain] = entry
        return entry

    def record(self, domain_or_url, response, elapsed=0.0):
        """Record a response for a domain. Accepts a domain or full URL."""
        domain = self._domain(domain_or_url)
        status = getattr(response, 'status_code', None)
        if status is None:
            status = getattr(response, 'status', None)
        success = status is not None and 200 <= status < 400
        now = time.time()

        with self._lock:
            entry = self._entry(domain)
            entry['total_requests'] += 1
            entry['last_status'] = status
            entry['last_seen'] = now
            entry['status_counts'][status] += 1

            # Exponential moving average keeps recent latency relevant.
            if entry['avg_response_time'] == 0.0:
                entry['avg_response_time'] = elapsed
            else:
                entry['avg_response_time'] = (
                    entry['avg_response_time'] * 0.8 + elapsed * 0.2
                )

            if success:
                entry['success_count'] += 1
            else:
                entry['failure_count'] += 1

            entry['history'].append({
                'status': status,
                'elapsed': elapsed,
                'timestamp': now,
            })

    def get_domain_insights(self, domain_or_url):
        domain = self._domain(domain_or_url)
        with self._lock:
            entry = self._domains.get(domain)
            if entry is None:
                return {
                    'domain': domain,
                    'total_requests': 0,
                    'success_rate': 0.0,
                    'avg_response_time': 0.0,
                    'status_counts': {},
                    'last_status': None,
                }

            total = entry['total_requests']
            return {
                'domain': domain,
                'total_requests': total,
                'success_rate': entry['success_count'] / total if total else 0.0,
                'success_count': entry['success_count'],
                'failure_count': entry['failure_count'],
                'avg_response_time': entry['avg_response_time'],
                'status_counts': dict(entry['status_counts']),
                'last_status': entry['last_status'],
                'last_seen': entry['last_seen'],
                'recent_requests': list(entry['history']),
            }

    def get_optimization_report(self):
        with self._lock:
            return {
                'enabled': True,
                'domains': {
                    domain: {
                        'total_requests': entry['total_requests'],
                        'success_rate': (
                            entry['success_count'] / entry['total_requests']
                            if entry['total_requests'] else 0.0
                        ),
                        'avg_response_time': entry['avg_response_time'],
                    }
                    for domain, entry in self._domains.items()
                },
            }

    def reset(self, domain_or_url=None):
        with self._lock:
            if domain_or_url is None:
                self._domains.clear()
            else:
                self._domains.pop(self._domain(domain_or_url), None)
