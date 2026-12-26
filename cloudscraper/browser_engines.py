"""
Stealth browser engine adapters for CloudScraper browser escalation.

Each adapter drives a real browser long enough to pass a Cloudflare managed
challenge or Turnstile, then hands back the session state so the fast HTTP
client can reuse the resulting ``cf_clearance``.

Engine preference (best -> worst):

1. ``camoufox``   - patched Firefox, fingerprint generated at the C++ level.
2. ``patchright`` - patched Playwright Chromium (leak-patched).
3. ``playwright`` - stock Playwright. Detectable, last resort only.

Every adapter returns a plain ``EngineResult`` so the caller never touches a
browser object.
"""

import logging
import random
import sys
import time
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

__all__ = [
    "EngineResult",
    "BrowserUnavailableError",
    "ENGINE_PREFERENCE",
    "available_engines",
    "resolve_engine",
    "run_engine",
]

# Ordered by stealth quality, not alphabetical.
ENGINE_PREFERENCE = ("camoufox", "patchright", "playwright")

_ENGINE_MODULES = {
    "camoufox": "camoufox.sync_api",
    "patchright": "patchright.sync_api",
    "playwright": "playwright.sync_api",
}

_INSTALL_HINTS = {
    "camoufox": "pip install camoufox && camoufox fetch",
    "patchright": "pip install patchright && patchright install chrome",
    "playwright": "pip install playwright && playwright install chromium",
}

# Strings that show up on Cloudflare interstitials. Kept narrow on purpose:
# matching warnings above the fold avoids false positives on ordinary pages.
_CHALLENGE_TITLES = (
    "just a moment",
    "attention required",
    "checking your browser",
    "verifying you are human",
    "one more step",
    "security check",
    "additional verification",
    "verification required",
    "verification supplementaire",
    "un momento",
    "pruefung",
)

_CHALLENGE_SELECTORS = (
    "#challenge-form",
    "#challenge-stage",
    "#cf-please-wait",
    "iframe[src*='challenges.cloudflare.com']",
    "div.cf-turnstile",
)


class BrowserUnavailableError(RuntimeError):
    """No usable stealth browser engine is installed."""


@dataclass
class EngineResult:
    """Raw state scraped from a browser after a challenge was passed."""

    cookies: dict[str, str] = field(default_factory=dict)
    user_agent: str = ""
    viewport: tuple[int, int] | None = None
    client_hints: dict[str, str] = field(default_factory=dict)
    url: str = ""
    engine: str = ""
    status_code: int | None = None
    title: str = ""
    text: str = ""
    diagnostics: dict[str, Any] = field(default_factory=dict)


def available_engines() -> dict[str, bool]:
    """Report which stealth engines can actually be imported."""
    import importlib.util

    result: dict[str, bool] = {}
    for name, module in _ENGINE_MODULES.items():
        try:
            result[name] = importlib.util.find_spec(module) is not None
        except (ImportError, ModuleNotFoundError, ValueError):
            result[name] = False
    return result


def resolve_engine(preferred: str = "auto") -> str:
    """
    Pick the most stealthy available engine.

    Args:
        preferred: ``auto``, or an explicit engine name.

    Raises:
        BrowserUnavailableError: when nothing usable is installed.
    """
    available = available_engines()

    if preferred and preferred != "auto":
        if preferred not in available:
            raise ValueError(
                f"Unknown browser engine {preferred!r}. Choose from: auto, {', '.join(ENGINE_PREFERENCE)}"
            )
        if not available[preferred]:
            raise BrowserUnavailableError(
                f"Browser engine {preferred!r} is not installed. Install it with: {_INSTALL_HINTS[preferred]}"
            )
        return preferred

    for candidate in ENGINE_PREFERENCE:
        if available[candidate]:
            return candidate

    hints = "\n  ".join(_INSTALL_HINTS[name] for name in ENGINE_PREFERENCE)
    raise BrowserUnavailableError(
        "Browser escalation needs a stealth browser engine. Install one of:\n  " + hints
    )


def parse_proxy(proxy: Any) -> dict[str, str] | None:
    """
    Normalise a proxy into the dict Playwright expects.

    Accepts the usual ``requests`` shapes: ``"http://user:pass@host:port"``,
    ``{"http": ..., "https": ...}`` and an already-normalised dict.
    """
    if not proxy:
        return None

    if isinstance(proxy, str):
        return _proxy_from_url(proxy)

    if isinstance(proxy, dict):
        if "server" in proxy:
            return {k: v for k, v in proxy.items() if v}
        for scheme in ("https", "http"):
            if proxy.get(scheme):
                return _proxy_from_url(proxy[scheme])

    return None


def _proxy_from_url(url: str) -> dict[str, str]:
    from urllib.parse import unquote, urlparse

    if "://" not in url:
        url = "http://" + url

    parsed = urlparse(url)
    server = f"{parsed.scheme}://{parsed.hostname}"
    if parsed.port:
        server += f":{parsed.port}"

    result = {"server": server}
    if parsed.username:
        result["username"] = unquote(parsed.username)
    if parsed.password:
        result["password"] = unquote(parsed.password)
    return result


# --------------------------------------------------------------------------- #
# Page-level helpers
# --------------------------------------------------------------------------- #


def looks_like_challenge(page, has_clearance: bool = False) -> bool:
    """
    Decide whether the interstitial is still up.

    Cloudflare localises interstitials, so English title matching alone is not
    enough (an Indeed challenge reads "Verification supplementaire requise" in
    French). The reliable signals are structural: a ``challenges.cloudflare.com``
    frame and Cloudflare's own challenge DOM. Frames are only treated as a
    signal while no ``cf_clearance`` exists, otherwise a legitimate page that
    embeds a login Turnstile widget would look like a challenge forever.
    """
    try:
        title = (page.title() or "").lower()
    except Exception:
        title = ""

    if any(marker in title for marker in _CHALLENGE_TITLES):
        return True

    for selector in _CHALLENGE_SELECTORS:
        try:
            if page.query_selector(selector) is not None:
                return True
        except Exception:
            continue

    if not has_clearance:
        try:
            for frame in page.frames:
                if "challenges.cloudflare.com" in (frame.url or ""):
                    return True
        except Exception:
            pass
        try:
            html = page.content()
        except Exception:
            html = ""
        if "_cf_chl_opt" in html or "/cdn-cgi/challenge-platform/" in html:
            return True

    return False


def click_turnstile(page) -> bool:
    """
    Click the Turnstile checkbox.

    The widget lives in a cross-origin iframe, which is why camoufox needs
    ``disable_coop=True``. We try the inner checkbox first, then fall back to
    clicking the centre of the iframe box with a jittered, human-ish motion.
    """
    clicked = False

    for frame in list(page.frames):
        try:
            url = frame.url or ""
        except Exception:
            continue
        if "challenges.cloudflare.com" not in url:
            continue
        for selector in ("input[type='checkbox']", "#challenge-stage label", "label"):
            try:
                handle = frame.query_selector(selector)
                if handle is None:
                    continue
                box = handle.bounding_box()
                if not box:
                    continue
                _human_click(page, box)
                clicked = True
                break
            except Exception:
                continue
        if clicked:
            break

    if not clicked:
        try:
            for handle in page.query_selector_all("iframe[src*='challenges.cloudflare.com']"):
                box = handle.bounding_box()
                if box and box.get("width"):
                    # Checkbox sits left of centre in the standard widget.
                    target = {
                        "x": box["x"] + 30,
                        "y": box["y"] + box["height"] / 2,
                        "width": 1,
                        "height": 1,
                    }
                    _human_click(page, target)
                    clicked = True
                    break
        except Exception:
            pass

    return clicked


def _human_click(page, box: dict[str, float]) -> None:
    """Move the cursor along a rough path, then click, with jitter."""
    x = box["x"] + min(12.0, box["width"] / 2)
    y = box["y"] + box["height"] / 2
    try:
        page.mouse.move(x - random.uniform(80, 240), y + random.uniform(-120, 120))
        for step in range(1, 6):
            page.mouse.move(
                x - (x * (1 - step / 5)) * random.uniform(0.9, 1.0),
                y + random.uniform(-6, 6),
            )
            time.sleep(random.uniform(0.02, 0.06))
        page.mouse.click(x + random.uniform(-1.5, 1.5), y + random.uniform(-1.5, 1.5))
    except Exception as exc:  # pragma: no cover - browser dependent
        logger.debug("Humanised click failed, falling back to direct click: %s", exc)
        try:
            page.mouse.click(x, y)
        except Exception:
            pass


def wait_for_clearance(page, context, timeout: float) -> bool:
    """
    Block until ``cf_clearance`` exists and the interstitial is gone.

    Returns True when the challenge looks passed. We require *both* the cookie
    and a cleared page, because the cookie is sometimes issued before the
    origin answers with real content.
    """
    deadline = time.time() + timeout
    cleared_since = None

    while time.time() < deadline:
        cookies = {c["name"]: c["value"] for c in _safe_cookies(context)}
        has_clearance = "cf_clearance" in cookies

        if has_clearance and not looks_like_challenge(page, has_clearance=True):
            if cleared_since is None:
                cleared_since = time.time()
            # Let redirects and analytics settle; a premature snapshot yields a
            # clearance that the origin has not actually honoured yet.
            elif time.time() - cleared_since > 1.5:
                return True
        else:
            cleared_since = None
            if looks_like_challenge(page, has_clearance=has_clearance):
                click_turnstile(page)

        time.sleep(0.4)

    has_clearance = "cf_clearance" in {c["name"] for c in _safe_cookies(context)}
    return has_clearance and not looks_like_challenge(page, has_clearance=True)


def _safe_cookies(context) -> list[dict[str, Any]]:
    try:
        return context.cookies()
    except Exception:
        return []


def snapshot(context, page, engine: str, url: str, max_cookies: int = 60, status_code: int | None = None) -> EngineResult:
    """Collect cookies, UA, viewport and client hints from a live page."""
    cookies = {}
    for cookie in _safe_cookies(context)[:max_cookies]:
        cookies[cookie["name"]] = cookie["value"]

    user_agent = ""
    viewport = None
    client_hints: dict[str, str] = {}

    try:
        user_agent = page.evaluate("() => navigator.userAgent") or ""
    except Exception:
        pass

    try:
        size = page.evaluate(
            "() => ({w: window.innerWidth, h: window.innerHeight})"
        )
        if size:
            viewport = (int(size["w"]), int(size["h"]))
    except Exception:
        pass

    try:
        brands = page.evaluate(
            "() => (navigator.userAgentData ? navigator.userAgentData.brands : null)"
        )
    except Exception:
        brands = None

    if brands:
        # Only Chromium sends client hints. Rebuild the exact header shape so
        # the UA and sec-ch-ua never contradict each other downstream.
        client_hints["sec-ch-ua"] = ", ".join(
            f'"{b.get("brand", "")}";v="{b.get("version", "")}"' for b in brands if b.get("brand")
        )
        try:
            mobile = page.evaluate(
                "() => (navigator.userAgentData ? navigator.userAgentData.mobile : false)"
            )
            platform = page.evaluate(
                "() => (navigator.userAgentData ? navigator.userAgentData.platform : '')"
            )
            client_hints["sec-ch-ua-mobile"] = "?1" if mobile else "?0"
            if platform:
                client_hints["sec-ch-ua-platform"] = f'"{platform}"'
        except Exception:
            pass

    try:
        title = page.title() or ""
    except Exception:
        title = ""

    try:
        text = page.content() or ""
    except Exception:
        text = ""

    return EngineResult(
        cookies=cookies,
        user_agent=user_agent,
        viewport=viewport,
        client_hints=client_hints,
        url=url,
        engine=engine,
        status_code=status_code,
        title=title,
        text=text,
        diagnostics={
            "cookies": sorted(cookies),
            "title": title,
            "url": url,
            "cf_frames": [
                f.url
                for f in (page.frames or [])
                if "challenges.cloudflare.com" in (f.url or "")
            ][:3],
        },
    )


# --------------------------------------------------------------------------- #
# Engine dispatch
# --------------------------------------------------------------------------- #


def _resolve_headless(headless: bool | None) -> bool:
    """Avoid launching a visible window on headless Linux servers."""
    if headless is not None:
        return bool(headless)
    import os
    if sys.platform.startswith("linux"):
        return not bool(os.environ.get("DISPLAY"))
    return False


def run_engine(
    engine: str,
    url: str,
    headless: bool | None = None,
    proxy: dict[str, str] | None = None,
    timeout: float = 45.0,
    humanize: bool = True,
    warm_navigation: bool = True,
    channel: str | None = None,
) -> EngineResult:
    """Launch ``engine``, clear the challenge on ``url``, return the state."""
    if engine == "camoufox":
        return _run_camoufox(url, headless, proxy, timeout, humanize, warm_navigation)
    if engine == "patchright":
        return _run_patchright(url, headless, proxy, timeout, humanize, warm_navigation, channel)
    if engine == "playwright":
        return _run_playwright(url, headless, proxy, timeout, humanize, warm_navigation, channel)
    raise ValueError(f"Unsupported browser engine: {engine!r}")


def _run_camoufox(url, headless, proxy, timeout, humanize, warm_navigation) -> EngineResult:
    from camoufox.sync_api import Camoufox

    # Camoufox's offscreen "virtual" display is Linux-only; elsewhere plain
    # headless mode is the correct equivalent.
    if headless is None:
        headless_mode: bool | str = "virtual" if sys.platform.startswith("linux") else True
    else:
        headless_mode = bool(headless)

    options: dict[str, Any] = {
        "headless": headless_mode,
        "humanize": humanize,
        # Required to click a checkbox inside the cross-origin Turnstile frame.
        "disable_coop": True,
    }
    if proxy:
        options["proxy"] = proxy
        # Align timezone/locale with the exit IP; mismatches are a known signal.
        options["geoip"] = True

    with Camoufox(**options) as browser:
        context = browser.new_context()
        try:
            page = context.new_page()
            response = _navigate(page, url, warm_navigation)
            wait_for_clearance(page, context, timeout)
            return snapshot(context, page, "camoufox", url, status_code=getattr(response, "status", None))
        finally:
            try:
                context.close()
            except Exception:
                pass


def _run_patchright(url, headless, proxy, timeout, humanize, warm_navigation, channel=None) -> EngineResult:
    from patchright.sync_api import sync_playwright

    with sync_playwright() as pw:
        launch_args: dict[str, Any] = {"headless": _resolve_headless(headless)}
        if proxy:
            launch_args["proxy"] = proxy

        # Patchright's own guidance: real Chrome beats bundled Chromium, and a
        # persistent profile avoids the "fresh profile every run" signal.
        try:
            context = pw.chromium.launch_persistent_context(
                user_data_dir=_profile_dir("patchright"),
                channel=channel or "chrome",
                no_viewport=True,
                **launch_args,
            )
        except Exception:
            context = pw.chromium.launch_persistent_context(
                user_data_dir=_profile_dir("patchright-default"),
                no_viewport=True,
                **launch_args,
            )

        try:
            page = context.pages[0] if context.pages else context.new_page()
            response = _navigate(page, url, warm_navigation)
            wait_for_clearance(page, context, timeout)
            return snapshot(context, page, "patchright", url, status_code=getattr(response, "status", None))
        finally:
            try:
                context.close()
            except Exception:
                pass


def _run_playwright(url, headless, proxy, timeout, humanize, warm_navigation, channel=None) -> EngineResult:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        # Headless Chromium is reliably detected by managed challenges; a real
        # window is the difference between pass and fail. Use Xvfb on servers.
        launch_args: dict[str, Any] = {"headless": _resolve_headless(headless)}
        if proxy:
            launch_args["proxy"] = proxy
        if channel:
            # A real Chrome install beats bundled Chromium for fingerprinting and
            # avoids downloading a separate build.
            launch_args["channel"] = channel

        browser = pw.chromium.launch(
            args=[
                "--disable-blink-features=AutomationControlled",
                "--no-sandbox",
                "--disable-dev-shm-usage",
            ],
            **launch_args,
        )
        # Minimal hardening: stock Playwright is detected anyway, but the flag
        # below removes the most trivial tell.
        context = browser.new_context(viewport={"width": 1920, "height": 1080})
        try:
            context.add_init_script(
                "Object.defineProperty(navigator, 'webdriver', {get: () => undefined});"
            )
            page = context.new_page()
            response = _navigate(page, url, warm_navigation)
            wait_for_clearance(page, context, timeout)
            return snapshot(context, page, "playwright", url, status_code=getattr(response, "status", None))
        finally:
            try:
                context.close()
            except Exception:
                pass
            try:
                browser.close()
            except Exception:
                pass


def _navigate(page, url: str, warm_navigation: bool) -> None:
    """
    Optional pre-visit to look like a referral rather than a cold direct hit.

    Landing directly on a deep URL with no referer is a mild bot signal, so we
    touch the origin root first when the target is a deep path.
    """
    from urllib.parse import urlparse

    target = urlparse(url)
    if warm_navigation and target.path not in ("", "/"):
        root = f"{target.scheme}://{target.netloc}/"
        try:
            page.goto(root, wait_until="domcontentloaded", timeout=20000)
            time.sleep(random.uniform(0.4, 1.1))
        except Exception:
            pass

    try:
        return page.goto(url, wait_until="domcontentloaded", timeout=30000)
    except Exception as exc:
        logger.debug("Navigation warning for %s: %s", url, exc)
    return None


def _profile_dir(name: str) -> str:
    from pathlib import Path

    path = Path.home() / ".cloudscraper" / "profiles" / name
    path.mkdir(parents=True, exist_ok=True)
    return str(path)
