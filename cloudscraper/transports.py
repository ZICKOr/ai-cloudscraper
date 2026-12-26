"""Optional TLS-impersonating HTTP transports.

Uses curl_cffi when installed to match Chrome/Firefox TLS and HTTP/2
fingerprints. Falls back to requests otherwise.
"""
from __future__ import annotations

import logging
from typing import Any, Optional

logger = logging.getLogger(__name__)

try:
    from curl_cffi import requests as _curl_requests
    HAS_CURL_CFFI = True
except Exception:  # pragma: no cover - optional dependency
    _curl_requests = None
    HAS_CURL_CFFI = False


_CHROME_PROFILES = [
    "chrome99", "chrome100", "chrome101", "chrome104", "chrome107", "chrome110",
    "chrome116", "chrome119", "chrome120", "chrome123", "chrome124", "chrome131",
    "chrome133a", "chrome136", "chrome142", "chrome145", "chrome146", "chrome150",
    "chrome151", "chrome152", "chrome154",
]
_FIREFOX_PROFILES = [
    "firefox133", "firefox135", "firefox144", "firefox147", "firefox153",
    "firefox154", "firefox155", "firefox160",
]
_SAFARI_PROFILES = [
    "safari153", "safari155", "safari170", "safari172_ios", "safari180",
    "safari184", "safari260", "safari2601", "safari270",
]


def curl_cffi_available() -> bool:
    return HAS_CURL_CFFI


_UNRELIABLE_PROFILES = {"chrome142", "safari153", "edge99", "edge101"}


def _nearest(profiles: list[str], prefix: str, major: int) -> str:
    parsed = []
    for name in profiles:
        try:
            parsed.append((int(name[len(prefix):].split("_")[0]), name))
        except ValueError:
            continue
    usable = [item for item in parsed if item[1] not in _UNRELIABLE_PROFILES]
    if usable:
        parsed = usable
    if not parsed:
        return profiles[-1]
    parsed.sort()
    lower = [item for item in parsed if item[0] <= major]
    if lower:
        return lower[-1][1]
    return parsed[0][1]


def resolve_impersonate(user_agent: str = "", engine: str = "", requested: Optional[str] = None) -> str:
    """Pick a curl_cffi impersonation profile matching the browser/UA."""
    if requested:
        return requested
    ua = (user_agent or "").lower()
    eng = (engine or "").lower()
    if "firefox" in ua or "camoufox" in eng:
        import re
        match = re.search(r"firefox/(\d+)", ua)
        return _nearest(_FIREFOX_PROFILES, "firefox", int(match.group(1))) if match else "firefox"
    import re
    match = re.search(r"(?:chrome|chromium|edg)/(\d+)", ua)
    if match:
        return _nearest(_CHROME_PROFILES, "chrome", int(match.group(1)))
    if "safari" in ua or "crios" in ua:
        match = re.search(r"version/(\d+)", ua)
        return _nearest(_SAFARI_PROFILES, "safari", int(match.group(1))) if match else "safari"
    return "chrome"


class CurlCffiTransport:
    """Thin requests-compatible wrapper around curl_cffi.requests.Session."""

    def __init__(self, impersonate: str = "chrome"):
        if not HAS_CURL_CFFI:
            raise RuntimeError("curl_cffi is not installed. Install it with: pip install curl_cffi")
        self.impersonate = impersonate or "chrome"
        self._session = _curl_requests.Session(impersonate=self.impersonate)

    def set_impersonate(self, impersonate: str) -> None:
        if not impersonate or impersonate == self.impersonate:
            return
        self.impersonate = impersonate
        self._session = _curl_requests.Session(impersonate=self.impersonate)

    def request(self, method: str, url: str, **kwargs: Any):
        kwargs = dict(kwargs)
        impersonate = kwargs.pop("impersonate", None)
        if impersonate:
            self.set_impersonate(impersonate)
        # curl_cffi does not accept requests-only hook/cert arguments.
        kwargs.pop("hooks", None)
        kwargs.pop("cert", None)
        timeout = kwargs.get("timeout")
        if isinstance(timeout, tuple):
            # curl_cffi accepts a tuple in recent versions; normalise defensively.
            connect, read = (timeout + (None,))[:2]
            kwargs["timeout"] = read if read is not None else connect
        return self._session.request(method, url, **kwargs)

    def close(self) -> None:
        try:
            self._session.close()
        except Exception:
            pass
