"""
Session Pool for CloudScraper
Distributes requests across multiple sessions with different fingerprints
"""

import random
import time
from typing import List, Optional, Dict, Any
from threading import Lock


class SessionPool:
    """
    Pool of CloudScraper sessions with different fingerprints
    Distributes requests to avoid pattern detection
    """
    
    def __init__(self, pool_size: int = 5, rotation_strategy: str = 'round_robin',
                 **scraper_kwargs):
        """
        Initialize session pool
        
        Args:
            pool_size: Number of sessions in pool
            rotation_strategy: 'round_robin', 'random', or 'least_used'
            **scraper_kwargs: Arguments to pass to each CloudScraper instance
        """
        if pool_size < 1:
            raise ValueError("pool_size must be at least 1")

        self.pool_size = pool_size
        self.rotation_strategy = rotation_strategy
        self.scraper_kwargs = scraper_kwargs
        
        self.sessions: List[Any] = []
        self.session_stats: List[Dict] = []
        self.current_index = 0
        self.lock = Lock()
        
        self._initialize_pool()
    
    def _initialize_pool(self):
        """Create pool of scraper instances"""
        # Import here to avoid circular imports
        import cloudscraper
        
        browsers = ['chrome', 'firefox', 'edge', 'safari']
        
        for i in range(self.pool_size):
            # Vary browser for each session
            browser = browsers[i % len(browsers)]
            
            # Create scraper with unique fingerprint
            scraper = cloudscraper.create_scraper(
                browser=browser,
                **self.scraper_kwargs
            )
            
            self.sessions.append(scraper)
            self.session_stats.append({
                'requests': 0,
                'successes': 0,
                'failures': 0,
                'last_used': 0,
                'browser': browser
            })
    
    def _select_session_unlocked(self) -> int:
        """Select next session based on rotation strategy (caller must hold self.lock)"""
        if self.rotation_strategy == 'round_robin':
            index = self.current_index
            self.current_index = (self.current_index + 1) % self.pool_size
            return index

        elif self.rotation_strategy == 'random':
            return random.randint(0, self.pool_size - 1)

        elif self.rotation_strategy == 'least_used':
            # Select session with fewest requests
            requests_counts = [stats['requests'] for stats in self.session_stats]
            return requests_counts.index(min(requests_counts))

        else:
            return 0

    def _select_session(self) -> int:
        """Select next session based on rotation strategy"""
        with self.lock:
            return self._select_session_unlocked()

    def _request(self, method: str, url: str, **kwargs) -> Any:
        """Make HTTP request using a pooled session"""
        with self.lock:
            index = self._select_session_unlocked()
            scraper = self.sessions[index]
            self.session_stats[index]['requests'] += 1
            self.session_stats[index]['last_used'] = time.time()

        try:
            response = getattr(scraper, method.lower())(url, **kwargs)

            with self.lock:
                if response.status_code == 200:
                    self.session_stats[index]['successes'] += 1
                else:
                    self.session_stats[index]['failures'] += 1

            return response

        except Exception:
            with self.lock:
                self.session_stats[index]['failures'] += 1
            raise

    def get(self, url: str, **kwargs) -> Any:
        """
        Make GET request using pooled session
        
        Args:
            url: URL to request
            **kwargs: Additional arguments for request
        
        Returns:
            Response object
        """
        return self._request('GET', url, **kwargs)

    def post(self, url: str, **kwargs) -> Any:
        """Make POST request using pooled session"""
        return self._request('POST', url, **kwargs)

    def get_stats(self) -> List[Dict]:
        """Get usage statistics for all sessions"""
        with self.lock:
            return [dict(stats) for stats in self.session_stats]

    def refresh_session(self, index: int):
        """Refresh a specific session (create new instance)"""
        import cloudscraper

        with self.lock:
            old_scraper = self.sessions[index]
            browser = self.session_stats[index]['browser']

        if hasattr(old_scraper, 'close'):
            old_scraper.close()

        new_scraper = cloudscraper.create_scraper(
            browser=browser,
            **self.scraper_kwargs
        )

        with self.lock:
            self.sessions[index] = new_scraper
            # Reset stats but keep browser info
            self.session_stats[index] = {
                'requests': 0,
                'successes': 0,
                'failures': 0,
                'last_used': 0,
                'browser': browser
            }

    def refresh_all(self):
        """Refresh all sessions"""
        for i in range(self.pool_size):
            self.refresh_session(i)

    def close(self):
        """Close all pooled sessions"""
        with self.lock:
            sessions = list(self.sessions)
        for scraper in sessions:
            if hasattr(scraper, 'close'):
                scraper.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
