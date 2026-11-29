# Browser Escalation (Managed Challenges & Turnstile)

Managed challenges and Turnstile are the two Cloudflare modes that **cannot** be
answered from Python. Since 2024 the interstitial no longer contains a solvable
`jschl_answer` form: the browser must produce a signed payload derived from the
DOM, canvas/WebGL, fonts and the TLS stack, and Cloudflare then issues a
`cf_clearance` cookie bound to the client.

Browser escalation handles exactly this case. It launches a *stealth* browser
once, passes the challenge, then hands the resulting state back to the fast HTTP
client so subsequent requests stay on the cheap path.

```
requests (fast, no browser)
        │  403 + cf-mitigated: challenge
        ▼
cloudscraper.browser_solver  ──►  camoufox / patchright / playwright
        │                          (passes the challenge once)
        ▼
BrowserProfile: cf_clearance + User-Agent + client hints + proxy
        │  pinned together on the session
        ▼
requests  ──►  200
```

## Install

```bash
pip install "ai-cloudscraper[escalation]"
```

That pulls in the stealth engines. You then need one browser binary:

```bash
camoufox fetch              # patched Firefox (best fingerprint)
patchright install chrome   # patched Playwright driving real Chrome
```

Engine quality, best first:

| Engine | Notes |
|---|---|
| `camoufox` | Patched Firefox; fingerprint generated at the C++ level. Strongest option. |
| `patchright` | Patched Playwright + real Chrome; closes the usual CDP leaks. |
| `playwright` | Stock Playwright. Detectable — use only as a last resort. |

`engine="auto"` picks the best one that is installed.

## Quick start

```python
import cloudscraper

scraper = cloudscraper.create_scraper(
    browser_escalation=True,     # opt in (default False)
    browser_engine="auto",       # camoufox -> patchright -> playwright
    browser_timeout=60,
)

response = scraper.get("https://www.patreon.com/")
print(response.status_code, len(response.text))
```

The first call may take ~20-30 s (browser launch + challenge). Later calls to the
same domain reuse the cached clearance and stay fast.

## Getting the clearance directly

```python
scraper = cloudscraper.create_scraper()          # no escalation needed
profile = scraper.get_clearance("https://example.com/protected")

profile.cookies        # {'cf_clearance': '...', '__cf_bm': '...', ...}
profile.user_agent     # the exact UA that earned the clearance
profile.headers        # sec-ch-ua, sec-ch-ua-mobile, sec-ch-ua-platform
profile.expired        # False
```

## Why the profile, not just the cookie

`cf_clearance` is bound by Cloudflare to:

1. the client **IP**,
2. the **User-Agent**, and
3. (on stricter sites) the TLS/HTTP2 fingerprint.

So the cookie, the UA and the client hints must be replayed **together, over the
same egress IP**. This is the number one cause of "my clearance cookie stopped
working":

```python
# Wrong: cookie from a browser, UA from somewhere else
scraper.cookies.set("cf_clearance", token)
# -> rejected

# Right: replay the bound trio
profile.apply_to(scraper)
```

Two consequences worth knowing:

- **Per-proxy jars.** A clearance earned through proxy A is worthless through
  proxy B. The clearance cache is keyed by `(domain, proxy)` for this reason.
- **No UA rotation while a clearance is live.** `apply_to()` also freezes the
  internal UA rotator, otherwise the next request would swap the UA and
  invalidate the cookie.

## Proxies

Pass the same proxy to the browser and the HTTP client:

```python
profile = scraper.get_clearance(
    "https://example.com",
    proxy="http://user:pass@1.2.3.4:8080",
)
profile.apply_to(scraper, set_proxy=True)   # keeps egress IP aligned
```

With `camoufox`, the solver also sets `geoip=True` so timezone, locale and
WebRTC IP match the proxy exit — a mismatch there is an independent signal.

## Options

| Kwarg | Default | Meaning |
|---|---|---|
| `browser_escalation` | `False` | Enable automatic escalation on a challenge. |
| `browser_engine` | `"auto"` | `auto`, `camoufox`, `patchright`, `playwright`. |
| `browser_channel` | `None` | Chromium channel, e.g. `"chrome"` for the real installed Chrome. |
| `browser_headless` | `None` | `None` = engine default (camoufox virtual, Chromium **headed**). |
| `browser_interactive` | `False` | Force a visible window (useful to solve by hand once). |
| `browser_timeout` | `45.0` | Seconds to wait for the challenge to clear. |
| `browser_state_dir` | `~/.cloudscraper/clearance` | Where clearance profiles are cached. |
| `browser_clearance_ttl` | `1800` | Cache lifetime in seconds. |
| `browser_max_escalations` | `1` | Max browser launches per request chain. |

## Headless

Headless Chromium is reliably detected by managed challenges; the same browser
with a real window usually passes. Defaults therefore favour passing:

- `camoufox`: `headless="virtual"` (offscreen rendering, no X server needed).
- `patchright` / `playwright`: headed.

On a server without a display, run headed browsers under Xvfb:

```bash
xvfb-run -a python scraper.py
```

or prefer `camoufox`, which needs no display at all.

## Verified against (Nov 2026)

Measured on a residential Windows host with real Chrome, replaying the clearance
over `requests`:

| Target | Mode | Browser | Result |
|---|---|---|---|
| `g2.com` | managed (no `cf-mitigated`) | playwright + Chrome | **200, 477 KB**, 12.8 s |
| `g2.com` | managed | camoufox | **200, 477 KB**, 44.7 s |
| `patreon.com` | managed (`cf-mitigated: challenge`) | playwright + Chrome | **200, 1.47 MB**, 24.9 s first run / 5.1 s cached |
| `nopecha.com/demo/cloudflare` | managed (deliberately hard demo) | any | no clearance |
| `indeed.com` | managed + Indeed's own detection | any | no clearance (widget stuck on "Vérification...") |
| `discord.com`, `nowsecure.nl`, `sneakersnstuff.com` | 200, no challenge | — | served on the fast path, no browser launch |
| `zillow.com`, `chewy.com`, `leboncoin.fr`, `ticketmaster.com` | NOT Cloudflare | — | not detected, not escalated (by design) |

Two lessons from that table:

- **Do not hammer a domain.** Patreon passed cleanly, then stopped issuing
  clearances for this IP after repeated forced attempts within an hour. Each
  retry spends domain-IP reputation; the clearance cache exists precisely so you
  only pay once.
- **`camoufox` is not automatically faster.** Here it took 44.7 s against 12.8 s
  for Chrome. Pick the engine per target, not from dogma.

## What escalation will not fix

- **Hard blocks** (`error 1020`, ASN/country bans, `cf-mitigated: block`). A
  different browser changes nothing; the request never reaches a challenge.
- **Enterprise bot management with its own detection** (Indeed-class). The
  Cloudflare widget stays on "Verifying..." because the verdict is made above
  Cloudflare's own challenge. A residential proxy is a prerequisite, not the
  browser.
- **Rate limiting and reputation.** Solving a challenge does not buy requests,
  and repeated forcing of one domain on one IP gets that pair flagged.
- **Non-Cloudflare WAFs.** `detect_challenge()` recognises Cloudflare
  interstitials only; DataDome/Akamai/PerimeterX pages are left alone.
- **A clearance issued to a different fingerprint on strict sites.** If a site
  pins JA3/JA4, the replay needs a matching transport (`curl_cffi`-class client),
  not `requests`.

## Debugging a failed escalation

The error message carries what the browser actually saw, so you can tell "engine
detected" from "needs more time":

```
camoufox could not obtain cf_clearance for www.indeed.com within 50s.
Page title: 'Just a moment...'. Cookies: __cf_bm.
CF frames: ['https://challenges.cloudflare.com/.../turnstile/...']
```

- Title still an interstitial + no `cf_clearance` → the engine is being detected;
  switch engine, go headed, or use a residential proxy.
- Title is the real page but no clearance → usually already-solved content served
  without a cookie; nothing to escalate.
- `cf_clearance` present but replay returns 403 → the UA/proxy pairing changed;
  re-apply the full profile with `profile.apply_to(scraper)`.

## Low-level API

```python
from cloudscraper.browser_solver import (
    BrowserSolver, ClearanceStore, detect_challenge, escalation_needed,
)
from cloudscraper.browser_engines import available_engines, resolve_engine

available_engines()        # {'camoufox': False, 'patchright': True, 'playwright': True}
resolve_engine("auto")     # 'patchright'

detect_challenge(response) # 'managed' | 'turnstile' | 'jsd' | 'blocked' | None
escalation_needed(response)  # bool

solver = BrowserSolver(engine="camoufox", timeout=60)
profile = solver.solve("https://example.com/protected")
solver.cached("https://example.com/protected")     # reuse without a browser
solver.invalidate("https://example.com/protected") # after the site rejects it
```

## Related documentation

- [Getting Started](getting-started.md)
- [Advanced Usage](advanced-usage.md)
- [API Reference](api.md)