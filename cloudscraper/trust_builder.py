"""
Trust Builder - Progressive Trust Accumulation System
=====================================================
Innovative bypass system that builds trust with hard sites by:
1. Visiting easy pages first (homepage, about, public articles)
2. Accumulating cookies & trust signals with realistic timing
3. Simulating human behavior (scroll, read time, mouse movement)
4. Accessing protected pages with a "warm" session
Usage:
    from cloudscraper.trust_builder import warm_get
    response = warm_get("https://hard-site.com/protected", depth=3)
"""
from __future__ import annotations
import asyncio
import os
import random
import time
import logging
import json
import re
import math
from typing import List, Dict, Optional, Any
from urllib.parse import urlparse, urljoin
from pathlib import Path
import io
try:
    from PIL import Image, ImageDraw
    HAS_PILLOW = True
except ImportError:
    HAS_PILLOW = False
try:
    from playwright.async_api import async_playwright, Page, Browser, Frame
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False
    # Define dummy types to avoid NameError in type hints
    Page = Any
    Browser = Any
    Frame = Any
try:
    from py_parkour import ParkourBot
    HAS_PARKOUR = True
except ImportError:
    ParkourBot = None
    HAS_PARKOUR = False
logger = logging.getLogger(__name__)
class GhostCursor:
    """Generates human-like mouse movements using Bezier curves."""
    @staticmethod
    def _get_bezier_point(points, t):
        """Calculate a point on a Bezier curve at time t."""
        n = len(points) - 1
        x = sum(math.comb(n, i) * (1 - t)**(n - i) * t**i * points[i][0] for i in range(len(points)))
        y = sum(math.comb(n, i) * (1 - t)**(n - i) * t**i * points[i][1] for i in range(len(points)))
        return x, y
    @classmethod
    async def move(cls, page: Page, x2, y2, steps=None):
        """Move mouse to (x2, y2) in a human-like curve."""
        try:
            # We assume current mouse position is somewhere, jitter start
            x1, y1 = 0, 0
            # Create control points for Bezier curve
            mid_x1 = x1 + (x2 - x1) * random.uniform(0.1, 0.4) + random.randint(-50, 50)
            mid_y1 = y1 + (y2 - y1) * random.uniform(0.1, 0.4) + random.randint(-50, 50)
            mid_x2 = x1 + (x2 - x1) * random.uniform(0.6, 0.9) + random.randint(-50, 50)
            mid_y2 = y1 + (y2 - y1) * random.uniform(0.6, 0.9) + random.randint(-50, 50)
            points = [(x1, y1), (mid_x1, mid_y1), (mid_x2, mid_y2), (x2, y2)]
            if steps is None:
                distance = math.sqrt((x2-x1)**2 + (y2-y1)**2)
                steps = max(int(distance / 10), 10)
            for i in range(steps + 1):
                t = i / steps
                t_smooth = 3 * t**2 - 2 * t**3
                px, py = cls._get_bezier_point(points, t_smooth)
                await page.mouse.move(px, py)
                await asyncio.sleep(random.uniform(0.001, 0.01))
        except Exception:
            await page.mouse.move(x2, y2)
class AIVisionSolver:
    """Uses computer vision to detect UI elements without querying the DOM."""
    @staticmethod
    async def find_checkbox(page: Page, debug: bool = False, clip: Optional[Dict[str, float]] = None) -> Optional[Dict[str, float]]:
        """Find the Cloudflare Turnstile checkbox visually (optionally inside clip)."""
        if not HAS_PILLOW:
            return None
        try:
            kwargs = {'type': 'png'}
            if clip:
                kwargs['clip'] = clip
            screenshot_bytes = await page.screenshot(**kwargs)
            img = Image.open(io.BytesIO(screenshot_bytes))
            pixels = img.load()
            width, height = img.size
            target_color = (26, 115, 232)
            tolerance = 35
            found_points = []
            for y in range(0, height, 3):
                for x in range(0, width, 3):
                    r, g, b = pixels[x, y][:3]
                    if abs(r - target_color[0]) < tolerance and \
                       abs(g - target_color[1]) < tolerance and \
                       abs(b - target_color[2]) < tolerance:
                        found_points.append((x, y))
            if len(found_points) >= 8:
                avg_x = sum(p[0] for p in found_points) / len(found_points)
                avg_y = sum(p[1] for p in found_points) / len(found_points)
                scale = await page.evaluate("window.devicePixelRatio")
                off_x = (clip or {}).get('x', 0)
                off_y = (clip or {}).get('y', 0)
                return {
                    'x': off_x + avg_x / scale,
                    'y': off_y + avg_y / scale,
                }
            return None
        except Exception as e:
            if debug: print(f"AIVision: Vision solve error: {e}")
            return None
class DeepStealthAI:
    """Sophisticated browser patching to hide automation signals."""
    @staticmethod
    def get_scripts() -> str:
        return """
        (() => {
            // 1. Hide WebDriver
            Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
            // 2. Mock Plugins (Empty array usually flags automation)
            Object.defineProperty(navigator, 'plugins', {
                get: () => [
                    { name: 'Chrome PDF Viewer', filename: 'internal-pdf-viewer' },
                    { name: 'Chromium PDF Viewer', filename: 'internal-pdf-viewer' }
                ]
            });
            // 3. Fake WebGL Fingerprint
            const getParameter = WebGLRenderingContext.prototype.getParameter;
            WebGLRenderingContext.prototype.getParameter = function(parameter) {
                if (parameter === 37445) return 'Intel Inc.';
                if (parameter === 37446) return 'Intel(R) Iris(TM) Graphics 6100';
                return getParameter.apply(this, arguments);
            };
            // 4. Hide CDP (Chrome DevTools Protocol) artifacts
            delete window.cdc_adoQtmx087e_Array;
            delete window.cdc_adoQtmx087e_Promise;
            delete window.cdc_adoQtmx087e_Symbol;
        })();
        """
class TrustBuilder:
    """Builds trust with hard sites by warming sessions."""
    def __init__(self, cloudscraper=None, headless: bool = True):
        self.cloudscraper = cloudscraper
        self.headless = headless
        self.warmth_level = 0
        self.debug = getattr(cloudscraper, 'debug', False) if cloudscraper else False
        self.session_dir = Path.home() / '.cloudscraper' / 'warm_sessions'
        self.session_dir.mkdir(parents=True, exist_ok=True)
    def warm_session(self, domain: str, depth: int = 3, strategy: str = 'organic', disguise: bool = False) -> Dict[str, Any]:
        req = WarmRequest(headless=self.headless, debug=self.debug)
        # We manually use the domain logic here or just call the get on homepage
        res = req.get(f"https://{domain}", warm_first=True, depth=depth, disguise=disguise)
        if self.cloudscraper:
            for name, value in res.cookies.items():
                self.cloudscraper.cookies.set(name, value)
            if res.user_agent:
                self.cloudscraper.headers['User-Agent'] = res.user_agent
                if self.debug:
                    print(f"TrustBuilder: Synchronized User-Agent: {res.user_agent[:50]}...")
        return res.cookies
class WarmRequest:
    """Makes requests through a fully warmed browser session."""
    def __init__(self, headless: bool = True, debug: bool = False, proxy: str = None, engine: Optional[str] = None):
        self.headless = headless
        self.debug = debug
        self.proxy = proxy
        self.engine = engine
        self._warmth_level = 0
        if engine is None and not HAS_PLAYWRIGHT:
            raise RuntimeError("Playwright required.")
    def get(self, url: str, warm_first: bool = True, depth: int = 3, disguise: bool = False, proxy: str = None, engine: Optional[str] = None) -> 'WarmResponse':
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        if loop.is_closed():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        if loop.is_running():
            import nest_asyncio
            nest_asyncio.apply()
        return loop.run_until_complete(self._get_async(url, warm_first, depth, disguise, proxy, engine))
    def _store_clearance(self, url: str, cookies: Dict[str, str], user_agent: str = '', engine: str = '', proxy: Any = None, headers: Optional[Dict[str, str]] = None, ttl: int = 1800) -> None:
        if not cookies or 'cf_clearance' not in cookies:
            return
        try:
            from .browser_solver import BrowserProfile, ClearanceStore, _domain_of, _proxy_key
            store = ClearanceStore()
            now = time.time()
            from .transports import resolve_impersonate
            profile = BrowserProfile(
                domain=_domain_of(url),
                cookies=dict(cookies),
                user_agent=user_agent or '',
                engine=engine,
                headers=dict(headers or {}),
                proxy=_proxy_key(proxy),
                impersonate=resolve_impersonate(user_agent or '', engine),
                solved_at=now,
                expires_at=now + ttl,
                status_code=200,
            )
            store.put(profile, ttl)
            if self.debug: print(f"WarmRequest: Cached clearance for {profile.domain} ({engine}).")
        except Exception as exc:
            if self.debug: print(f"WarmRequest: Clearance cache store failed: {exc}")

    def _cached_clearance_response(self, url: str, proxy: Any = None) -> Optional['WarmResponse']:
        try:
            from .browser_solver import ClearanceStore, _domain_of, _proxy_key
            store = ClearanceStore()
            domain = _domain_of(url)
            proxy_key = _proxy_key(proxy)
            profile = store.get(domain, proxy_key)
            if profile is None or profile.expired or 'cf_clearance' not in profile.cookies:
                return None
            headers = dict(profile.headers or {})
            if profile.user_agent:
                headers['User-Agent'] = profile.user_agent
            headers['Cookie'] = profile.cookie_header()
            proxies = None
            if proxy:
                if isinstance(proxy, str):
                    proxies = {'http': proxy, 'https': proxy}
                elif isinstance(proxy, dict):
                    proxies = proxy

            from .transports import CurlCffiTransport, curl_cffi_available
            if curl_cffi_available():
                # Replay with the same TLS/browser fingerprint that solved it.
                from .transports import resolve_impersonate
                transport = CurlCffiTransport(
                    profile.impersonate or resolve_impersonate(profile.user_agent, profile.engine)
                )
                try:
                    resp = transport.request('GET', url, headers=headers, proxies=proxies, timeout=15)
                finally:
                    transport.close()
            else:
                import requests
                resp = requests.get(url, headers=headers, proxies=proxies, timeout=15)
            text = resp.text or ''
            lowered = text[:3000].lower()
            if resp.status_code == 200 and 'just a moment' not in lowered and 'challenges.cloudflare.com' not in lowered:
                cookies = dict(profile.cookies)
                cookies.update(resp.cookies.get_dict())
                if self.debug:
                    print(f"WarmRequest: Reused cached clearance for {domain} ({profile.age:.0f}s old).")
                return WarmResponse(200, text, resp.url, cookies, profile.user_agent, dict(resp.headers))
            if self.debug:
                print(f"WarmRequest: Cached clearance rejected (HTTP {resp.status_code}); refreshing.")
            store.clear(domain, proxy_key)
        except Exception as exc:
            if self.debug: print(f"WarmRequest: Cached clearance check failed: {exc}")
        return None

    async def _get_async(self, url: str, warm_first: bool, depth: int, disguise: bool = False, proxy: str = None, engine: Optional[str] = None) -> 'WarmResponse':
        domain = urlparse(url).netloc
        # Use instance proxy if parameter is None
        current_proxy = proxy or self.proxy
        cached = await asyncio.to_thread(self._cached_clearance_response, url, current_proxy)
        if cached is not None:
            return cached
        chosen_engine = engine or self.engine
        if chosen_engine and chosen_engine != 'trust_builder':
            from .browser_engines import run_engine
            result = await asyncio.to_thread(
                run_engine,
                engine=chosen_engine,
                url=url,
                headless=self.headless,
                proxy=current_proxy,
                timeout=45.0,
                humanize=True,
                warm_navigation=warm_first,
            )
            title = (result.title or '').lower()
            challenge = any(m in title for m in (
                'just a moment', 'checking your browser', 'verifying you are human',
                'attention required', 'security check', 'verification',
            ))
            status = result.status_code
            if not status or challenge:
                status = 403 if challenge else 200
            if self.debug:
                print(f"WarmRequest: engine={result.engine} title={result.title!r} status={status} cookies={list(result.cookies)}")
            if status == 200:
                self._store_clearance(url, result.cookies, result.user_agent, result.engine, current_proxy, result.client_hints)
            return WarmResponse(
                status_code=status,
                text=result.text,
                url=url,
                cookies=result.cookies,
                user_agent=result.user_agent,
                headers=result.client_hints,
            )
        if disguise and HAS_PARKOUR:
            if self.debug: print(f"WarmRequest: Identity Masking (Disguise) enabled for {domain}")
            # ParkourBot (v3.1) doesn't take 'proxy' in __init__, so we use environment variables
            old_http_proxy = os.environ.get('HTTP_PROXY')
            old_https_proxy = os.environ.get('HTTPS_PROXY')
            if current_proxy:
                os.environ['HTTP_PROXY'] = current_proxy
                os.environ['HTTPS_PROXY'] = current_proxy
            bot = ParkourBot(
                headless=self.headless,
                gadgets=['ghost_cursor', 'shadow', 'disguises', 'fingerprint_sync']
            )
            try:
                await bot.start()
            finally:
                # Restore environment variables
                if old_http_proxy: os.environ['HTTP_PROXY'] = old_http_proxy
                elif 'HTTP_PROXY' in os.environ: del os.environ['HTTP_PROXY']
                if old_https_proxy: os.environ['HTTPS_PROXY'] = old_https_proxy
                elif 'HTTPS_PROXY' in os.environ: del os.environ['HTTPS_PROXY']
            page = bot.driver.page
            context = bot.driver.context
            # Inject Deep Stealth AI masking into page
            await page.add_init_script(DeepStealthAI.get_scripts())
            try:
                if warm_first:
                    await bot.goto(f"https://{domain}")
                    await self._simulate_human(page)
                    # For simplicity in Parkour mode, we just do one warm visit
                await bot.goto(url)
                await asyncio.sleep(3)
                content = await page.content()
                title = await page.title()
                if 'Just a moment' in title or 'cf-turnstile' in content:
                    if self.debug: print("WarmRequest: Challenge detected. Attempting solve...")
                    await self._try_solve_turnstile(page)
                    await self._wait_for_clearance(context, timeout=20)
                    try:
                        await bot.goto(url)
                        await asyncio.sleep(1)
                        content = await page.content()
                    except Exception:
                        pass
                status = 200
                ua_string = await page.evaluate("navigator.userAgent")
                return WarmResponse(
                    status_code=status,
                    text=content,
                    url=page.url,
                    cookies={c['name']: c['value'] for c in await context.cookies()},
                    user_agent=ua_string
                )
            finally:
                await bot.close()
        # Fallback to standard Playwright logic if not disguise or Parkour missing
        viewports = [
            {'width': 1920, 'height': 1080},
            {'width': 1366, 'height': 768},
            {'width': 1536, 'height': 864},
            {'width': 1440, 'height': 900}
        ]
        chosen_viewport = random.choice(viewports)
        async with async_playwright() as p:
            launch_kwargs = {
                "headless": self.headless,
                "args": [
                    '--disable-blink-features=AutomationControlled',
                    '--no-sandbox',
                    '--disable-infobars',
                    '--disable-dev-shm-usage',
                    '--lang=en-US,en;q=0.9'
                ]
            }
            if current_proxy:
                try:
                    from .browser_engines import parse_proxy
                    parsed_proxy = parse_proxy(current_proxy)
                    if parsed_proxy:
                        launch_kwargs["proxy"] = parsed_proxy
                except Exception:
                    launch_kwargs["proxy"] = {"server": current_proxy}
            # Prefer full Chromium new headless mode when available.
            try:
                browser = await p.chromium.launch(channel='chromium', **launch_kwargs)
            except Exception:
                browser = await p.chromium.launch(**launch_kwargs)
            version = getattr(browser, 'version', '') or '131.0.0.0'
            major = version.split('.')[0]
            ua_string = (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                f"(KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
            )
            # More realistic hardware simulation
            context = await browser.new_context(
                viewport=chosen_viewport,
                user_agent=ua_string,
                locale='en-US',
                timezone_id=random.choice(['America/New_York', 'Europe/London', 'Europe/Paris']),
                device_scale_factor=random.choice([1, 1.25, 1.5]),
                has_touch=random.choice([True, False]),
            )
            # Deep Stealth Injections
            await context.add_init_script(f"""
                Object.defineProperty(navigator, 'webdriver', {{get: () => undefined}});
                window.chrome = {{runtime: {{}}}};
                Object.defineProperty(navigator, 'hardwareConcurrency', {{get: () => {random.choice([4, 8, 12, 16])}}});
                Object.defineProperty(navigator, 'deviceMemory', {{get: () => {random.choice([4, 8, 16])}}});
                Object.defineProperty(navigator, 'plugins', {{get: () => [1,2,3,4,5]}});
                Object.defineProperty(navigator, 'languages', {{get: () => ['en-US', 'en']}});
                try {{
                    Object.defineProperty(Navigator.prototype, 'userAgentData', {{
                        get: () => ({{
                            brands: [
                                {{brand: 'Chromium', version: '{major}'}},
                                {{brand: 'Google Chrome', version: '{major}'}},
                                {{brand: 'Not_A Brand', version: '24'}}
                            ],
                            mobile: false,
                            platform: 'Linux',
                            getHighEntropyValues: async (hints) => ({{
                                brands: [
                                    {{brand: 'Chromium', version: '{major}'}},
                                    {{brand: 'Google Chrome', version: '{major}'}},
                                    {{brand: 'Not_A Brand', version: '24'}}
                                ],
                                mobile: false,
                                platform: 'Linux',
                                platformVersion: '6.5.0',
                                architecture: 'x86',
                                bitness: '64',
                                uaFullVersion: '{major}.0.0.0',
                                fullVersionList: [
                                    {{brand: 'Chromium', version: '{major}.0.0.0'}},
                                    {{brand: 'Google Chrome', version: '{major}.0.0.0'}},
                                    {{brand: 'Not_A Brand', version: '24.0.0.0'}}
                                ]
                            }})
                        }})
                    }});
                }} catch (e) {{}}
                // Canvas Spoofing (slight noise)
                const originalGetContext = HTMLCanvasElement.prototype.getContext;
                HTMLCanvasElement.prototype.getContext = function(type, attributes) {{
                    const context = originalGetContext.call(this, type, attributes);
                    if (type === '2d' && context) {{
                        const originalGetImageData = context.getImageData;
                        context.getImageData = function(x, y, w, h) {{
                            const imageData = originalGetImageData.call(this, x, y, w, h);
                            for (let i = 0; i < imageData.data.length; i += 4) {{
                                imageData.data[i] = imageData.data[i] + (Math.random() > 0.5 ? 1 : -1);
                            }}
                            return imageData;
                        }};
                    }}
                    return context;
                }};
            """)
            page = await context.new_page()
            # 2. Inject Deep Stealth AI Masking
            await page.add_init_script(DeepStealthAI.get_scripts())
            try:
                if warm_first:
                    try:
                        await page.goto(f"https://{domain}", wait_until='domcontentloaded')
                        await self._simulate_human(page)
                    except Exception:
                        pass
                    links = await self._find_easy_links(page)
                    for link in links[:max(0, depth-1)]:
                        try:
                            await page.goto(link, wait_until='domcontentloaded')
                            await self._simulate_human(page)
                            await asyncio.sleep(random.uniform(1.5, 3.0))
                        except Exception:
                            pass
                response = await page.goto(url, wait_until='domcontentloaded')
                await asyncio.sleep(3)
                content = await page.content()
                title = await page.title()
                challenge = (
                    'Just a moment' in title
                    or 'Just a moment' in content[:2000]
                    or 'Performing security verification' in content[:3000]
                    or 'challenges.cloudflare.com' in content[:20000]
                )
                if challenge:
                    if self.debug: print("WarmRequest: Challenge detected. Attempting solve...")
                    solved = await self._try_solve_turnstile(page)
                    if self.debug: print("WarmRequest: Waiting for clearance cookies...")
                    cleared = await self._wait_for_clearance(context, timeout=20)
                    if not cleared and not solved:
                        # Give auto-resolving managed challenges extra time.
                        deadline = time.time() + 10
                        while time.time() < deadline:
                            await asyncio.sleep(1)
                            try:
                                title = await page.title()
                                if 'Just a moment' not in title and 'Checking' not in title:
                                    break
                            except Exception:
                                pass
                        cleared = await self._wait_for_clearance(context, timeout=1)
                    if not cleared and not solved and not self.headless:
                        print("Please solve manually and press ENTER...")
                        import sys; sys.stdin.readline()
                        cleared = await self._wait_for_clearance(context, timeout=5)
                    if cleared or solved:
                        # Reload with the new clearance cookies to get the real page/status.
                        try:
                            await asyncio.sleep(random.uniform(0.8, 1.8))
                            refreshed = await page.goto(url, wait_until='domcontentloaded')
                            if refreshed is not None:
                                response = refreshed
                            await asyncio.sleep(1.5)
                        except Exception:
                            pass
                    content = await page.content()
                    title = await page.title()
                status = response.status if response else 200
                if (
                    'Just a moment' in title
                    or 'Access denied' in content
                    or 'Performing security verification' in content[:3000]
                ):
                    status = 403
                final_cookies = {c['name']: c['value'] for c in await context.cookies()}
                if status == 200:
                    self._store_clearance(url, final_cookies, ua_string, 'trust_builder', current_proxy)
                return WarmResponse(
                    status_code=status,
                    text=content,
                    url=page.url,
                    cookies=final_cookies,
                    user_agent=ua_string
                )
            finally:
                await browser.close()
    async def _wait_for_clearance(self, context, timeout: float = 20) -> bool:
        """Poll browser cookies for Cloudflare clearance, including HttpOnly cookies."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                names = {c['name'] for c in await context.cookies()}
                if 'cf_clearance' in names or 'cf_chl_2' in names or 'cf_chl_3' in names:
                    if self.debug:
                        print(f"WarmRequest: Clearance received ({', '.join(sorted(names & {'cf_clearance', 'cf_chl_2', 'cf_chl_3'}))}).")
                    return True
            except Exception:
                pass
            await asyncio.sleep(0.5)
        return False

    async def _try_solve_turnstile(self, page: Page) -> bool:
        """Attempt to auto-solve an interactive Turnstile challenge."""
        try:
            await asyncio.sleep(2)
            frame = None
            for f in page.frames:
                if 'challenges.cloudflare.com' in f.url:
                    frame = f
                    if self.debug:
                        print(f"WarmRequest: Detected Cloudflare Turnstile Frame! URL: {f.url[:100]}...")
                    break
            if not frame:
                content = await page.content()
                if 'cf-turnstile' in content or 'request-id' in content:
                    if self.debug: print("WarmRequest: Possible hidden Turnstile/Managed challenge detected.")
                return False

            # Auto-resolving challenges have no interactive control; just wait.
            try:
                frame_html = await frame.content()
                if 'Checking your Browser' in frame_html or 'security verification' in frame_html.lower():
                    if self.debug:
                        print("WarmRequest: Non-interactive challenge detected; waiting for auto-resolution.")
                    return False
            except Exception:
                pass

            frame_box = None
            try:
                iframe = page.locator('iframe[src*="challenges.cloudflare.com"]').first
                frame_box = await iframe.bounding_box()
            except Exception:
                frame_box = None

            for sel in ['input[type="checkbox"]', '.cb-i', '[role="checkbox"]', 'label', '#challenge-stage']:
                try:
                    checkbox = await frame.wait_for_selector(sel, timeout=1500)
                    if checkbox:
                        if self.debug:
                            print(f"WarmRequest: Found interactive element ({sel}). Moving mouse like a human...")
                        box = await checkbox.bounding_box()
                        if box:
                            await GhostCursor.move(page, box['x'] + box['width']/2, box['y'] + box['height']/2)
                            await page.mouse.move(
                                box['x'] + box['width']/2 + random.randint(-4, 4),
                                box['y'] + box['height']/2 + random.randint(-4, 4)
                            )
                            await page.mouse.down()
                            await asyncio.sleep(random.uniform(0.1, 0.2))
                            await page.mouse.up()
                            if self.debug: print("WarmRequest: Performed human-like click.")
                            await asyncio.sleep(3)
                            if 'Success' in await frame.content():
                                if self.debug: print("WarmRequest: Turnstile SUCCESS!")
                                return True
                            return True
                except Exception:
                    continue

            # Coordinate click inside the widget area if DOM controls are absent.
            if frame_box:
                x = frame_box['x'] + min(35, max(20, frame_box['width'] * 0.1))
                y = frame_box['y'] + frame_box['height'] / 2
                try:
                    await GhostCursor.move(page, x, y)
                    await page.mouse.click(x, y)
                    if self.debug: print("WarmRequest: Clicked Turnstile widget area.")
                    await asyncio.sleep(2)
                except Exception:
                    pass

            # AI Vision fallback restricted to the widget crop.
            if HAS_PILLOW and frame_box:
                if self.debug: print("WarmRequest: AI Vision Mode - Searching for checkbox visually...")
                vision_coords = await AIVisionSolver.find_checkbox(page, self.debug, clip=frame_box)
                if vision_coords:
                    if self.debug: print(f"WarmRequest: AI Vision found target at {vision_coords}. Moving mouse...")
                    await GhostCursor.move(page, vision_coords['x'], vision_coords['y'])
                    await page.mouse.move(vision_coords['x'] + random.randint(-2, 2), vision_coords['y'] + random.randint(-2, 2))
                    await page.mouse.down()
                    await asyncio.sleep(random.uniform(0.1, 0.3))
                    await page.mouse.up()
                    await asyncio.sleep(2)
                    return True
            return False
        except Exception as e:
            if self.debug: print(f"WarmRequest: Turnstile solve error: {e}")
            return False
    async def _simulate_human(self, page: Page):
        await page.evaluate("window.scrollTo(0, document.body.scrollHeight * 0.4)")
        await asyncio.sleep(random.uniform(1, 2))
        await page.mouse.move(random.randint(100, 500), random.randint(100, 500))
    async def _find_easy_links(self, page: Page) -> List[str]:
        try:
            return await page.evaluate("() => Array.from(document.querySelectorAll('a[href]')).map(a => a.href).filter(h => h.startsWith(window.location.origin)).slice(0, 5)")
        except: return []
class WarmResponse:
    def __init__(self, status_code: int, text: str, url: str, cookies: Dict[str, str], user_agent: str = '', headers: Optional[Dict[str, str]] = None):
        self.status_code = status_code
        self.text = text or ''
        self.url = url
        self.cookies = cookies or {}
        self.user_agent = user_agent
        self.headers = headers or {}

    @property
    def content(self) -> bytes:
        return self.text.encode('utf-8')

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 400

    def json(self):
        return json.loads(self.text)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f'HTTP {self.status_code} for {self.url}')

    def __repr__(self):
        return f'<WarmResponse [{self.status_code}] {self.url}>'

def warm_get(url: str, depth: int = 3, headless: bool = True, debug: bool = False, disguise: bool = False, proxy: str = None, engine: Optional[str] = None) -> WarmResponse:
    return WarmRequest(headless=headless, debug=debug, proxy=proxy, engine=engine).get(url, warm_first=True, depth=depth, disguise=disguise)

async def warm_batch_get(urls: List[str], concurrency: int = 2, depth: int = 3, headless: bool = True, debug: bool = False, disguise: bool = False, proxy: str = None, engine: Optional[str] = None) -> List[WarmResponse]:
    """Bypasses multiple pages in parallel with a concurrency limit."""
    sem = asyncio.Semaphore(concurrency)
    async def _solve(url):
        async with sem:
            if debug: print(f"warm_batch_get: Processing {url}")
            wr = WarmRequest(headless=headless, debug=debug, proxy=proxy, engine=engine)
            return await wr._get_async(url, warm_first=True, depth=depth, disguise=disguise)
    tasks = [_solve(url) for url in urls]
    return await asyncio.gather(*tasks)
def create_trust_builder(cloudscraper=None, headless: bool = True) -> TrustBuilder:
    return TrustBuilder(cloudscraper=cloudscraper, headless=headless)