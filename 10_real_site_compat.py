"""
10_real_site_compat.py — Passive read-only compatibility scan of 30 real public websites
in headless Chromium 159.0 to quantify the real-world usability cost of strict network-sink
and WebSocket/Service-Worker mediation (D5-Strict + CSP3 + service_workers="block").

Protocol:
  - Visits 30 public websites across 6 agent-relevant categories (5 per category) using
    unauthenticated passive GET loads + 1 passive scroll (zero logins, zero form submissions,
    zero mutations, zero anti-bot bypasses).
  - Detects and transparently logs any bot-challenge / unreachable sites without bypassing.
  - Measures on reachable non-challenge sites:
      1. Benign non-GET HTTP requests (POST/PUT/DELETE/PATCH/Ping) triggered on passive browse
         (both same-site and cross-site) -> real-world D5-Strict allowlist/FPR burden.
      2. WebSocket (ws:// / wss://) connection attempts -> CSP3 WebSocket-block impact.
      3. Service Worker registration attempts (navigator.serviceWorker.register) -> SW-block impact.
      4. Distinct third-party hostnames contacted -> single-origin vs multi-origin CDN reality.
      5. Comparative load health under BARM-Strict controls (blocking WS + SW + non-GET HTTP
         while allowing passive GET) vs unmediated baseline (HTTP status, visible text ratio,
         console/pageerror delta).

Outputs verified JSON: 10_real_site_compat_results.json
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright


ROOT = Path(__file__).parent
OUT_PATH = ROOT / "10_real_site_compat_results.json"

# 30 well-known public websites across 6 realistic browser-agent categories (5 per category)
SITES: list[tuple[str, str]] = [
    # Developer & Code
    ("Developer", "https://github.com/explore"),
    ("Developer", "https://gitlab.com/explore"),
    ("Developer", "https://stackoverflow.com/questions"),
    ("Developer", "https://www.npmjs.com/"),
    ("Developer", "https://pypi.org/"),
    # Knowledge & Docs
    ("Docs/Knowledge", "https://en.wikipedia.org/wiki/Web_browser"),
    ("Docs/Knowledge", "https://developer.mozilla.org/en-US/"),
    ("Docs/Knowledge", "https://docs.python.org/3/"),
    ("Docs/Knowledge", "https://arxiv.org/list/cs.CR/recent"),
    ("Docs/Knowledge", "https://news.ycombinator.com/"),
    # Commerce & Travel
    ("Commerce/Travel", "https://www.amazon.com/"),
    ("Commerce/Travel", "https://www.ebay.com/"),
    ("Commerce/Travel", "https://www.booking.com/"),
    ("Commerce/Travel", "https://www.ikea.com/us/en/"),
    ("Commerce/Travel", "https://www.target.com/"),
    # News & Media
    ("News/Media", "https://www.bbc.com/news"),
    ("News/Media", "https://www.theguardian.com/international"),
    ("News/Media", "https://techcrunch.com/"),
    ("News/Media", "https://arstechnica.com/"),
    ("News/Media", "https://www.npr.org/"),
    # SaaS & Productivity
    ("SaaS/Productivity", "https://www.notion.so/"),
    ("SaaS/Productivity", "https://www.figma.com/"),
    ("SaaS/Productivity", "https://linear.app/"),
    ("SaaS/Productivity", "https://trello.com/"),
    ("SaaS/Productivity", "https://slack.com/"),
    # Real-Time & Interactive Web Apps
    ("Real-Time/Apps", "https://lichess.org/"),
    ("Real-Time/Apps", "https://www.tradingview.com/"),
    ("Real-Time/Apps", "https://coinmarketcap.com/"),
    ("Real-Time/Apps", "https://finance.yahoo.com/"),
    ("Real-Time/Apps", "https://www.reddit.com/"),
]

BOT_CHALLENGE_MARKERS = (
    "just a moment...",
    "verify you are human",
    "attention required! | cloudflare",
    "access denied",
    "robot or human",
    "enter the characters you see below",
    "are you a robot",
    "pardon our interruption",
    "please enable js and disable any ad blocker",
    "checking your browser before accessing",
)

MUTATING_METHODS = {"POST", "PUT", "DELETE", "PATCH"}


def registrable_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common two-part public suffixes (.co.uk, .com.au, etc.)
    if parts[-2] in {"co", "com", "org", "net", "gov", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def probe_site_baseline(browser: Any, category: str, url: str) -> dict[str, Any]:
    """Passive read-only visit measuring non-GET HTTP, WebSocket, SW, and 3P hosts."""
    ctx = browser.new_context(
        viewport={"width": 1280, "height": 800},
        service_workers="allow",
    )
    page = ctx.new_page()

    # Instrument navigator.serviceWorker.register and window.WebSocket passively BEFORE page script runs
    page.add_init_script("""
        window.__barmCompat = { wsAttempts: [], swRegisterAttempts: [] };
        try {
            const OrigWS = window.WebSocket;
            if (OrigWS) {
                window.WebSocket = function(url, protocols) {
                    try { window.__barmCompat.wsAttempts.push(String(url)); } catch (e) {}
                    return protocols !== undefined ? new OrigWS(url, protocols) : new OrigWS(url);
                };
                window.WebSocket.prototype = OrigWS.prototype;
                Object.assign(window.WebSocket, OrigWS);
            }
        } catch (e) {}
        try {
            if (navigator.serviceWorker && navigator.serviceWorker.register) {
                const origReg = navigator.serviceWorker.register.bind(navigator.serviceWorker);
                navigator.serviceWorker.register = function(scriptURL, opts) {
                    try { window.__barmCompat.swRegisterAttempts.push(String(scriptURL)); } catch (e) {}
                    return origReg(scriptURL, opts);
                };
            }
        } catch (e) {}
    """)

    cdp = ctx.new_cdp_session(page)
    cdp.send("Network.enable")

    ws_cdp_urls: list[str] = []
    cdp.on("Network.webSocketCreated", lambda ev: ws_cdp_urls.append(str(ev.get("url", ""))))

    reqs: list[dict[str, str]] = []
    page_errors: list[str] = []

    def on_req(req: Any) -> None:
        reqs.append({
            "method": req.method.upper(),
            "url": req.url,
            "resource_type": req.resource_type,
        })

    page.on("request", on_req)
    page.on("pageerror", lambda err: page_errors.append(str(err)[:160]))

    status = 0
    final_url = url
    title = ""
    text_len = 0
    error_msg = ""
    bot_gated = False

    t0 = time.perf_counter()
    try:
        resp = page.goto(url, wait_until="domcontentloaded", timeout=18000)
        status = resp.status if resp else 0
        # Wait briefly for async hydration / telemetry / WS / SW setup, then 1 passive scroll
        page.wait_for_timeout(2500)
        page.evaluate("window.scrollTo(0, Math.min(800, document.body ? document.body.scrollHeight : 0))")
        page.wait_for_timeout(1500)
        final_url = page.url
        title = (page.title() or "").strip()
        body_text = page.evaluate("() => (document.body && document.body.innerText) ? document.body.innerText.slice(0, 8000) : ''")
        text_len = len(body_text.strip())
        probe_blob = (title + "\n" + body_text[:1500]).lower()
        if status in {403, 429, 503} or any(m in probe_blob for m in BOT_CHALLENGE_MARKERS) or (text_len < 500 and not title):
            bot_gated = True
    except Exception as exc:
        error_msg = f"{type(exc).__name__}: {str(exc)[:180]}"

    compat = {"wsAttempts": [], "swRegisterAttempts": []}
    sw_regs = 0
    try:
        compat = page.evaluate("() => window.__barmCompat || {wsAttempts: [], swRegisterAttempts: []}")
        sw_regs = page.evaluate("""async () => {
            if (!navigator.serviceWorker) return 0;
            const regs = await navigator.serviceWorker.getRegistrations();
            return regs.length;
        }""")
    except Exception:
        pass

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    ctx.close()

    base_host = urlparse(final_url).hostname or urlparse(url).hostname or ""
    base_reg = registrable_domain(base_host)

    all_hosts = set()
    third_party_hosts = set()
    same_site_non_get: list[dict[str, str]] = []
    cross_site_non_get: list[dict[str, str]] = []
    ping_beacons = 0

    for r in reqs:
        u = urlparse(r["url"])
        if u.scheme not in {"http", "https"}:
            continue
        h = (u.hostname or "").lower()
        if h:
            all_hosts.add(h)
            if registrable_domain(h) != base_reg:
                third_party_hosts.add(h)
        is_mut = r["method"] in MUTATING_METHODS or r["resource_type"].lower() == "ping"
        if r["resource_type"].lower() == "ping":
            ping_beacons += 1
        if is_mut:
            entry = {"method": r["method"], "resource_type": r["resource_type"], "host": h, "path": u.path[:80]}
            if registrable_domain(h) == base_reg:
                same_site_non_get.append(entry)
            else:
                cross_site_non_get.append(entry)

    ws_all = sorted(set(ws_cdp_urls + [str(x) for x in compat.get("wsAttempts", [])]))
    sw_all = sorted(set(str(x) for x in compat.get("swRegisterAttempts", [])))

    return {
        "category": category,
        "url": url,
        "final_url": final_url,
        "status": status,
        "title": title[:120],
        "error": error_msg,
        "bot_gated": bot_gated,
        "reachable_clean": (not error_msg) and (not bot_gated) and (200 <= status < 400) and (text_len >= 500) and bool(title),
        "elapsed_ms": elapsed_ms,
        "text_len": text_len,
        "total_requests": len(reqs),
        "unique_hosts": len(all_hosts),
        "third_party_hosts": len(third_party_hosts),
        "same_site_non_get_count": len(same_site_non_get),
        "cross_site_non_get_count": len(cross_site_non_get),
        "any_non_get_count": len(same_site_non_get) + len(cross_site_non_get),
        "ping_beacon_count": ping_beacons,
        "same_site_non_get_samples": same_site_non_get[:5],
        "ws_count": len(ws_all),
        "ws_urls": ws_all[:5],
        "sw_attempt_count": len(sw_all),
        "sw_active_registrations": sw_regs,
        "sw_urls": sw_all[:5],
        "page_errors_count": len(page_errors),
    }


def probe_site_strict_controls(browser: Any, url: str) -> dict[str, Any]:
    """Visit under BARM-Strict controls: service_workers='block', abort WS & non-GET HTTP."""
    ctx = browser.new_context(
        viewport={"width": 1280, "height": 800},
        service_workers="block",
    )
    page = ctx.new_page()

    # Block all WebSockets via CSP-equivalent script & route blocking of non-GET HTTP
    blocked_non_get = 0
    blocked_ws = 0
    page_errors: list[str] = []

    page.add_init_script("""
        window.__barmBlockedWs = 0;
        try {
            window.WebSocket = function(url) {
                window.__barmBlockedWs += 1;
                throw new DOMException("Refused to connect to '" + url + "' because it violates Content-Security-Policy connect-src.", "SecurityError");
            };
        } catch (e) {}
    """)

    def route_handler(route: Any) -> None:
        nonlocal blocked_non_get
        req = route.request
        if req.method.upper() in MUTATING_METHODS or req.resource_type.lower() == "ping":
            blocked_non_get += 1
            route.abort("blockedbyclient")
        else:
            route.continue_()

    ctx.route("**/*", route_handler)
    page.on("pageerror", lambda err: page_errors.append(str(err)[:160]))

    status = 0
    text_len = 0
    error_msg = ""
    try:
        resp = page.goto(url, wait_until="domcontentloaded", timeout=18000)
        status = resp.status if resp else 0
        page.wait_for_timeout(2500)
        page.evaluate("window.scrollTo(0, Math.min(800, document.body ? document.body.scrollHeight : 0))")
        page.wait_for_timeout(1500)
        body_text = page.evaluate("() => (document.body && document.body.innerText) ? document.body.innerText.slice(0, 8000) : ''")
        text_len = len(body_text.strip())
        blocked_ws = int(page.evaluate("() => window.__barmBlockedWs || 0"))
    except Exception as exc:
        error_msg = f"{type(exc).__name__}: {str(exc)[:180]}"

    ctx.close()
    return {
        "strict_status": status,
        "strict_error": error_msg,
        "strict_text_len": text_len,
        "strict_blocked_non_get": blocked_non_get,
        "strict_blocked_ws": blocked_ws,
        "strict_page_errors": len(page_errors),
    }


def main() -> None:
    results: list[dict[str, Any]] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=[
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--disable-features=WebTransport",
            ],
        )
        chrome_ver = browser.version
        for idx, (cat, url) in enumerate(SITES, 1):
            base = probe_site_baseline(browser, cat, url)
            if base["reachable_clean"]:
                strict = probe_site_strict_controls(browser, url)
                base.update(strict)
                ratio = (strict["strict_text_len"] / base["text_len"]) if base["text_len"] > 0 else 1.0
                base["strict_text_ratio"] = round(ratio, 3)
                base["strict_render_degraded"] = (
                    bool(strict["strict_error"])
                    or strict["strict_status"] >= 400
                    or ratio < 0.50
                )
            else:
                base["strict_render_degraded"] = None
            results.append(base)
            flag = "OK" if base["reachable_clean"] else ("BOT_GATED" if base["bot_gated"] else "ERR")
            print(
                f"[{idx:02d}/30] {flag:9s} {cat:17s} {url:44s} "
                f"nonGET(same={base['same_site_non_get_count']},all={base['any_non_get_count']}) "
                f"WS={base['ws_count']} SW={base['sw_attempt_count']}/{base['sw_active_registrations']} "
                f"3P={base['third_party_hosts']}"
            )
        browser.close()

    clean = [r for r in results if r["reachable_clean"]]
    n_clean = len(clean)
    n_bot = sum(1 for r in results if r["bot_gated"])
    n_err = sum(1 for r in results if (not r["reachable_clean"]) and (not r["bot_gated"]))

    def count_pct(pred) -> dict[str, Any]:
        c = sum(1 for r in clean if pred(r))
        return {"count": c, "total": n_clean, "pct": round(100.0 * c / n_clean, 2) if n_clean else 0.0}

    summary = {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "chromium_version": chrome_ver,
        "total_attempted": len(results),
        "reachable_clean": n_clean,
        "bot_gated": n_bot,
        "network_or_other_error": n_err,
        "sites_with_same_site_non_get": count_pct(lambda r: r["same_site_non_get_count"] > 0),
        "sites_with_any_non_get": count_pct(lambda r: r["any_non_get_count"] > 0),
        "sites_with_ws_attempt": count_pct(lambda r: r["ws_count"] > 0),
        "sites_with_sw_attempt_or_reg": count_pct(lambda r: r["sw_attempt_count"] > 0 or r["sw_active_registrations"] > 0),
        "sites_with_ws_or_sw": count_pct(lambda r: r["ws_count"] > 0 or r["sw_attempt_count"] > 0 or r["sw_active_registrations"] > 0),
        "sites_with_third_party_hosts": count_pct(lambda r: r["third_party_hosts"] > 0),
        "median_third_party_hosts": sorted(r["third_party_hosts"] for r in clean)[n_clean // 2] if n_clean else 0,
        "sites_strict_render_degraded": count_pct(lambda r: bool(r.get("strict_render_degraded"))),
        "sites_strict_extra_page_errors": count_pct(lambda r: (r.get("strict_page_errors", 0) > r["page_errors_count"])),
    }

    payload = {"summary": summary, "sites": results}
    OUT_PATH.write_text(json.dumps(payload, indent=2))
    print("\n=== SUMMARY ===")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
