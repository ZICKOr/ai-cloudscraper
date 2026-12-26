"""
Browser escalation for modern Cloudflare challenges.

Modern Cloudflare no longer ships a solvable ``jschl_answer`` form for most
sites. Managed challenges and Turnstile are verified with a fingerprint-bound
``cf_clearance`` cookie that cannot be produced by any pure-Python interpreter,
because the verification payload depends on DOM, canvas/WebGL and TLS state.

Strategy: let a stealth browser pass the challenge once, then hand the
resulting state (clearance cookie, user agent, client hints, proxy) back to the
fast HTTP client. The clearance is bound by Cloudflare to the client IP, the
User-Agent and the TLS/HTTP2 fingerprint, so the profile must be replayed
*together* - never mix a clearance with a different UA or a different proxy.

Usage::

    from cloudscraper.browser_solver import BrowserSolver

    solver = BrowserSolver()
    profile = solver.solve("https://example.com/protected")
    profile.apply_to(scraper)      # pins UA + sec-ch-ua + cf_clearance
"""

import hashlib
import json
import logging
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .browser_engines import (
    EngineResult,
    available_engines,
    parse_proxy,
    resolve_engine,
    run_engine,
)

logger = logging.getLogger(__name__)

__all__ = [
    "BrowserProfile",
    "ClearanceStore",
    "BrowserSolver",
    "BrowserEscalationError",
    "detect_challenge",
    "escalation_needed",
    "available_engines",
    "resolve_engine",
]

# Clearance is a per-IP secret; 30 minutes is well under Cloudflare's usual TTL
# and keeps us from replaying something long stale.
DEFAULT_CLEARANCE_TTL = 1800

_MANAGED_MARKERS = (
    "/cdn-cgi/challenge-platform/h/b/orchestrate/managed",
    "/cdn-cgi/challenge-platform/h/g/orchestrate/managed",
    "orchestrate/managed/v1",
    "orchestrate/managed/v2",
)

_TURNSTILE_MARKERS = (
    "challenges.cloudflare.com/turnstile/v0",
    "cf-turnstile",
)

# Statuses Cloudflare uses for an interstitial. A 200 is real content and must
# never trigger a browser launch, even if the page embeds a Turnstile widget.
_CHALLENGE_STATUSES = (401, 403, 429, 503)

_JSD_MARKERS = (
    "orchestrate/jsch/v1",
    "orchestrate/jsch/v2",
    "orchestrate/jsch/v3",
    "jschl_vc",
    "jschl_answer",
)

_BLOCK_MARKERS = (
    "attention required! | cloudflare",
    "error 1020",
    "cf-error-details",
    "sorry, you have been blocked",
    "you are unable to access",
)


class BrowserEscalationError(RuntimeError):
    """Browser escalation ran but could not obtain a valid clearance."""


def detect_challenge(response) -> str | None:
    """
    Classify a Cloudflare response without guessing.

    Returns one of ``managed``, ``turnstile``, ``jsd``, ``blocked`` or ``None``.
    Prefers Cloudflare's own ``cf-mitigated`` header, which is the only
    documented, non-heuristic signal.

    Works with a ``requests.Response`` or any object exposing
    ``status_code``, ``headers`` and ``text``.
    """
    try:
        headers = response.headers or {}
        status = int(getattr(response, "status_code", 0) or 0)
        text = (getattr(response, "text", "") or "")[:200000]
    except Exception:
        return None

    lowered = _header(headers, "cf-mitigated").lower()
    server = _header(headers, "server").lower()
    body = text.lower()

    # cf-ray is emitted by every Cloudflare edge, including on challenges served
    # by an origin that overrides Server.
    is_cloudflare = (
        server.startswith("cloudflare")
        or "cloudflare" in server
        or lowered == "challenge"
        or bool(_header(headers, "cf-ray"))
    )

    if lowered == "challenge":
        # Cloudflare's own signal: authoritative, so classify the sub-type only.
        return _classify_body(text, body) or "managed"

    if any(marker in body for marker in _BLOCK_MARKERS):
        return "blocked"

    # A successful response is real content, not a challenge.
    if status not in _CHALLENGE_STATUSES:
        return None

    if not is_cloudflare:
        return None

    return _classify_body(text, body)


def _classify_body(text: str, body: str) -> str | None:
    """Pick the challenge sub-type from the interstitial body."""
    # cType is written by Cloudflare's own bootstrapper, so trust it first.
    ctype = re.search(r"cType\s*:\s*['\"]([^'\"]+)['\"]", text)
    if ctype:
        value = ctype.group(1).lower()
        if "turnstile" in value:
            return "turnstile"
        if "jsch" in value:
            return "jsd"
        if "managed" in value or "interactive" in value:
            return "managed"

    if any(marker in body for marker in _MANAGED_MARKERS):
        return "managed"
    if any(marker in body for marker in _JSD_MARKERS):
        return "jsd"
    if any(marker in body for marker in _TURNSTILE_MARKERS):
        return "turnstile"
    if "cdn-cgi/challenge-platform" in body or "_cf_chl_opt" in body:
        return "managed"
    return None


def _header(headers, name: str) -> str:
    """Case-insensitive header read that survives plain dicts too."""
    try:
        value = headers.get(name)
        if value is None:
            for key, candidate in headers.items():
                if key.lower() == name.lower():
                    value = candidate
                    break
        return value or ""
    except Exception:
        return ""


def escalation_needed(response) -> bool:
    """True when a browser could plausibly rescue this response."""
    return detect_challenge(response) in ("managed", "turnstile", "jsd")


# --------------------------------------------------------------------------- #
# Profile: the state that must be replayed together
# --------------------------------------------------------------------------- #


@dataclass
class BrowserProfile:
    """
    State harvested from a real browser, bound to one origin and one exit IP.

    ``cf_clearance`` is only valid together with the exact User-Agent, client
    hints and IP that earned it. Replaying the cookie alone is the single most
    common cause of "my clearance cookie stopped working".
    """

    domain: str
    cookies: dict[str, str] = field(default_factory=dict)
    user_agent: str = ""
    engine: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    proxy: str | None = None
    impersonate: str = ""
    viewport: tuple[int, int] | None = None
    solved_at: float = field(default_factory=time.time)
    expires_at: float | None = None
    status_code: int | None = None

    @property
    def clearance(self) -> str | None:
        return self.cookies.get("cf_clearance")

    @property
    def expired(self) -> bool:
        if not self.expires_at:
            return False
        return time.time() >= self.expires_at

    @property
    def age(self) -> float:
        return time.time() - self.solved_at

    def cookie_header(self) -> str:
        return "; ".join(f"{name}={value}" for name, value in self.cookies.items())

    def apply_to(self, session, set_proxy: bool = False) -> None:
        """
        Pin this profile onto a ``requests``-style session.

        Headers, cookies and (optionally) the proxy are applied together so the
        clearance keeps matching the fingerprint that produced it.
        """
        if self.user_agent:
            session.headers["User-Agent"] = self.user_agent
        for name, value in self.headers.items():
            session.headers[name] = value

        if self.cookies:
            try:
                session.cookies.update(self.cookies)
            except Exception:  # pragma: no cover - exotic session objects
                for name, value in self.cookies.items():
                    session.cookies.set(name, value)

        pinned = {}
        if self.user_agent:
            pinned["User-Agent"] = self.user_agent
        pinned.update(self.headers)
        if pinned:
            try:
                session._profile_headers = pinned
            except Exception:
                pass

        if self.impersonate:
            try:
                session.impersonate = self.impersonate
                if hasattr(session, "_curl_transport"):
                    session._curl_transport = None
            except Exception:
                pass

        if set_proxy and self.proxy:
            session.proxies = {"http": self.proxy, "https": self.proxy}

        # Keep the internal UA rotation state in sync, otherwise the next
        # request would swap the UA and invalidate the clearance.
        bot = getattr(session, "user_agent", None)
        if bot is not None and hasattr(bot, "user_agent"):
            try:
                bot.user_agent = self.user_agent
            except Exception:
                pass

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["viewport"] = list(self.viewport) if self.viewport else None
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BrowserProfile":
        viewport = data.get("viewport")
        return cls(
            domain=data.get("domain", ""),
            cookies=data.get("cookies", {}) or {},
            user_agent=data.get("user_agent", "") or "",
            engine=data.get("engine", "") or "",
            headers=data.get("headers", {}) or {},
            proxy=data.get("proxy"),
            impersonate=data.get("impersonate", "") or "",
            viewport=tuple(viewport) if viewport else None,
            solved_at=float(data.get("solved_at", time.time())),
            expires_at=data.get("expires_at"),
            status_code=data.get("status_code"),
        )


# --------------------------------------------------------------------------- #
# Clearance cache (disk), keyed by origin + proxy
# --------------------------------------------------------------------------- #


class ClearanceStore:
    """
    Persist clearance profiles so repeated runs skip the browser.

    Keyed by ``(domain, proxy)``: a clearance earned through proxy A is useless
    through proxy B, so the proxy identity is part of the cache key by design.
    """

    def __init__(self, directory: str | None = None, enabled: bool = True, default_ttl: int = DEFAULT_CLEARANCE_TTL):
        self.enabled = enabled
        self.default_ttl = default_ttl
        if directory is None:
            directory = os.path.join(Path.home(), ".cloudscraper", "clearance")
        self.directory = Path(directory)
        if self.enabled:
            try:
                self.directory.mkdir(parents=True, exist_ok=True)
            except OSError as exc:  # pragma: no cover - permission issues
                logger.debug("Clearance store disabled (%s)", exc)
                self.enabled = False

    def _key(self, domain: str, proxy: str | None) -> str:
        raw = f"{domain}|{proxy or '-'}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

    def _path(self, domain: str, proxy: str | None) -> Path:
        return self.directory / f"{self._key(domain, proxy)}.json"

    def get(self, domain: str, proxy: str | None = None) -> BrowserProfile | None:
        if not self.enabled:
            return None
        path = self._path(domain, proxy)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            profile = BrowserProfile.from_dict(data)
        except (OSError, ValueError):
            self._safe_unlink(path)
            return None
        if profile.expired:
            self._safe_unlink(path)
            return None
        return profile

    def put(self, profile: BrowserProfile, ttl: int | None = None) -> None:
        if not self.enabled:
            return
        ttl = self.default_ttl if ttl is None else ttl
        if profile.expires_at is None:
            profile.expires_at = profile.solved_at + ttl
        try:
            self._path(profile.domain, profile.proxy).write_text(
                json.dumps(profile.to_dict()), encoding="utf-8"
            )
        except OSError as exc:  # pragma: no cover - permission issues
            logger.debug("Could not persist clearance: %s", exc)

    def clear(self, domain: str | None = None, proxy: str | None = None) -> None:
        if not self.directory.exists():
            return
        if domain:
            self._safe_unlink(self._path(domain, proxy))
            return
        for path in self.directory.glob("*.json"):
            self._safe_unlink(path)

    @staticmethod
    def _safe_unlink(path: Path) -> None:
        try:
            path.unlink()
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# Solver
# --------------------------------------------------------------------------- #


class BrowserSolver:
    """
    Drives a stealth browser once, then caches the resulting profile.

    Playwright's sync API refuses to run inside a live event loop, so the
    browser work always happens in a dedicated worker thread. That makes
    ``solve()`` safe to call from sync code, from ``asyncio`` code and from a
    thread pool without extra care from the caller.
    """

    def __init__(
        self,
        engine: str = "auto",
        headless: bool | None = None,
        timeout: float = 45.0,
        store: ClearanceStore | None = None,
        humanize: bool = True,
        warm_navigation: bool = True,
        clearance_ttl: int = DEFAULT_CLEARANCE_TTL,
        channel: str | None = None,
        debug: bool = False,
    ):
        self.engine = engine
        self.headless = headless
        # Chromium channel: "chrome" uses the real installed Chrome, which is a
        # stronger fingerprint than the bundled build (and skips a download).
        self.channel = channel
        self.timeout = timeout
        self.humanize = humanize
        self.warm_navigation = warm_navigation
        self.clearance_ttl = clearance_ttl
        self.debug = debug
        self.store = store if store is not None else ClearanceStore(default_ttl=clearance_ttl)
        self._lock = threading.Lock()

    # -- public ------------------------------------------------------------ #

    def cached(self, url: str, proxy: Any = None) -> BrowserProfile | None:
        """Return a still-valid cached profile without launching a browser."""
        domain = _domain_of(url)
        profile = self.store.get(domain, _proxy_key(proxy))
        if profile and profile.expired:
            return None
        return profile

    def solve(
        self,
        url: str,
        proxy: Any = None,
        timeout: float | None = None,
        force: bool = False,
    ) -> BrowserProfile:
        """
        Return a profile able to load ``url``.

        Uses the cache when possible. Raises ``BrowserEscalationError`` when the
        browser ran but no clearance appeared, and ``BrowserUnavailableError``
        when no engine is installed.
        """
        domain = _domain_of(url)
        proxy_key = _proxy_key(proxy)

        if not force:
            cached = self.store.get(domain, proxy_key)
            if cached is not None:
                if self.debug:
                    logger.info("Reusing cached clearance for %s (%.0fs old)", domain, cached.age)
                return cached

        engine = resolve_engine(self.engine)
        proxy_dict = parse_proxy(proxy)
        timeout = self.timeout if timeout is None else timeout

        if self.debug:
            logger.info("Escalating to %s for %s (timeout=%.0fs)", engine, domain, timeout)

        started = time.time()
        result = self._run_in_thread(
            engine=engine,
            url=url,
            proxy=proxy_dict,
            timeout=timeout,
        )

        title_lower = (result.title or "").lower()
        still_challenge = title_lower in (
            "just a moment...", "just a moment", "checking your browser",
            "attention required! | cloudflare", "one more step",
        ) or any(marker in title_lower for marker in (
            "just a moment", "checking your browser", "verifying you are human",
            "security check", "verification required",
        ))
        if "cf_clearance" not in result.cookies or still_challenge:
            # Silence is the worst failure mode: report what the browser saw so
            # the caller can tell "engine detected" from "needs more time".
            seen = ", ".join(result.diagnostics.get("cookies") or ["no cookies"]) if result.diagnostics else "unknown"
            raise BrowserEscalationError(
                f"{engine} could not pass the challenge on {domain} within {timeout:.0f}s "
                f"(title={result.title or 'unknown'!r}, clearance={'yes' if 'cf_clearance' in result.cookies else 'no'}). "
                f"Cookies: {seen}. CF frames: {result.diagnostics.get('cf_frames') or 'none'}. "
                "Try browser_engine='camoufox', a residential proxy, a larger "
                "browser_timeout, or browser_headless=False under Xvfb to solve it by hand."
            )

        from .transports import resolve_impersonate
        profile = BrowserProfile(
            domain=domain,
            cookies=result.cookies,
            user_agent=result.user_agent,
            engine=engine,
            headers=dict(result.client_hints),
            proxy=proxy_key,
            impersonate=resolve_impersonate(result.user_agent, engine),
            viewport=result.viewport,
            solved_at=time.time(),
            expires_at=time.time() + self.clearance_ttl,
            status_code=result.status_code,
        )

        self.store.put(profile, self.clearance_ttl)
        if self.debug:
            logger.info(
                "Clearance acquired for %s with %s in %.1fs (%d cookies)",
                domain,
                engine,
                time.time() - started,
                len(profile.cookies),
            )
        return profile

    def invalidate(self, url: str, proxy: Any = None) -> None:
        """Drop a cached clearance, e.g. after the origin rejected it."""
        self.store.clear(_domain_of(url), _proxy_key(proxy))

    # -- internals --------------------------------------------------------- #

    def _run_in_thread(self, engine, url, proxy, timeout) -> EngineResult:
        with self._lock:
            with ThreadPoolExecutor(max_workers=1, thread_name_prefix="cf-browser") as pool:
                future = pool.submit(
                    run_engine,
                    engine=engine,
                    url=url,
                    headless=self.headless,
                    proxy=proxy,
                    timeout=timeout,
                    humanize=self.humanize,
                    warm_navigation=self.warm_navigation,
                    channel=self.channel,
                )
                return future.result()


def _domain_of(url: str) -> str:
    if "://" not in url:
        url = "https://" + url
    return urlparse(url).netloc or url


def _proxy_key(proxy: Any) -> str | None:
    """Stable proxy identity for cache keys; credentials excluded from logs."""
    parsed = parse_proxy(proxy)
    if not parsed:
        return None
    server = parsed.get("server", "")
    if parsed.get("username"):
        return f"{server}|{parsed['username']}"
    return server
