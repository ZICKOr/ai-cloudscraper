"""
Smart Rate Limiter for CloudScraper
Adaptive per-domain throttling to avoid rate limits
"""

import threading
import time
from typing import Dict
from collections import defaultdict, deque


class SmartRateLimiter:
    """
    Adaptive rate limiter that learns optimal delays per domain
    """
    
    def __init__(self, default_delay: float = 1.0, max_delay: float = 10.0,
                 burst_limit: int = 10, burst_window: int = 60):
        """
        Initialize rate limiter
        
        Args:
            default_delay: Default delay between requests (seconds)
            max_delay: Maximum delay (seconds)
            burst_limit: Max requests per burst window
            burst_window: Burst window duration (seconds)
        """
        self.default_delay = default_delay
        self.max_delay = max_delay
        self.burst_limit = burst_limit
        self.burst_window = burst_window
        
        # Per-domain tracking
        self._lock = threading.Lock()
        self.delays: Dict[str, float] = defaultdict(lambda: default_delay)
        self.last_request_time: Dict[str, float] = {}
        self.request_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=burst_limit))
        self.rate_limit_hits: Dict[str, int] = defaultdict(int)
    
    def wait_if_needed(self, domain: str):
        """
        Wait if necessary to respect rate limits
        
        Args:
            domain: Domain name
        """
        stale_clock_ticks = 0
        prev_time = None
        while True:
            wait_time = 0.0
            with self._lock:
                current_time = time.monotonic()
                if prev_time is not None and current_time <= prev_time:
                    stale_clock_ticks += 1
                else:
                    stale_clock_ticks = 0

                # Check burst limit
                history = self.request_history[domain]
                if len(history) >= self.burst_limit:
                    oldest_request = history[0]
                    time_since_oldest = current_time - oldest_request
                    if time_since_oldest < self.burst_window:
                        wait_time = max(wait_time, self.burst_window - time_since_oldest)

                # Check minimum delay
                if domain in self.last_request_time:
                    time_since_last = current_time - self.last_request_time[domain]
                    delay = self.delays[domain]
                    if time_since_last < delay:
                        wait_time = max(wait_time, delay - time_since_last)

                if wait_time <= 0.0 or stale_clock_ticks >= 1:
                    self.last_request_time[domain] = current_time
                    self.request_history[domain].append(current_time)
                    return

                prev_time = current_time

            time.sleep(wait_time)
    
    def record_rate_limit(self, domain: str):
        """
        Record rate limit hit (429/503 response)
        Increases delay for this domain
        
        Args:
            domain: Domain name
        """
        with self._lock:
            self.rate_limit_hits[domain] += 1

            # Exponentially increase delay
            current_delay = self.delays[domain]
            new_delay = min(current_delay * 2, self.max_delay)
            self.delays[domain] = new_delay
    
    def record_success(self, domain: str):
        """
        Record successful request
        Gradually decreases delay
        
        Args:
            domain: Domain name
        """
        with self._lock:
            # Gradually decrease delay on success
            current_delay = self.delays[domain]

            if current_delay > self.default_delay:
                # Decrease by 10%
                new_delay = max(current_delay * 0.9, self.default_delay)
                self.delays[domain] = new_delay
    
    def get_delay(self, domain: str) -> float:
        """Get current delay for domain"""
        with self._lock:
            return self.delays.get(domain, self.default_delay)
    
    def reset_domain(self, domain: str):
        """Reset rate limit tracking for domain"""
        with self._lock:
            self.delays[domain] = self.default_delay
            if domain in self.last_request_time:
                del self.last_request_time[domain]
            if domain in self.request_history:
                self.request_history[domain].clear()
            self.rate_limit_hits[domain] = 0
    
    def get_stats(self, domain: str) -> Dict:
        """Get statistics for domain"""
        with self._lock:
            history = self.request_history.get(domain)
            return {
                'current_delay': self.delays.get(domain, self.default_delay),
                'rate_limit_hits': self.rate_limit_hits.get(domain, 0),
                'recent_requests': len(history) if history is not None else 0
            }
