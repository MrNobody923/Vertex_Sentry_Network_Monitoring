"""Dedicated Facebook Activity Detector (App & Website) with Messenger exclusion.

Centralizes all Facebook App and Facebook Website detection rules, Messenger
(Web, Desktop, Android, and iOS) exclusion, Instagram cross-app SSO suppression,
Windows browser-tab inspection, and activity summary aggregation.

Messenger App and Messenger Website traffic are excluded and never flagged as
Facebook activity, while genuine Facebook App and Facebook Website launches
detect in real time (< 1 second).
"""

from __future__ import annotations

import os
import re
import sys
import threading
import time
from typing import Any

if os.name == "nt":
    import ctypes
    from ctypes import wintypes

FACEBOOK_APP_ID = "facebook_app"
FACEBOOK_WEB_ID = "facebook_web"
FACEBOOK_IDS = frozenset({FACEBOOK_APP_ID, FACEBOOK_WEB_ID})

# Hostnames strictly belonging to Messenger (Web, Desktop, Mobile Orca) or Instagram.
# Note: `chat-e2ee-mini.facebook.com` and `edge-mqtt.facebook.com` are intentionally NOT
# here because the Facebook Mobile App itself queries them on launch for inbox badges.
MESSENGER_SIGNAL_DOMAINS: tuple[str, ...] = (
    "messenger.com",
    "messenger.facebook.com",
    "orcart.facebook.com",
    "orca.facebook.com",
    "msgr.facebook.com",
    "web-chat-e2ee.facebook.com",
    "edge-chat.facebook.com",
    "chat.facebook.com",
    "z-m-gateway.facebook.com",
    "instagram.com",
    "cdninstagram.com",
)

# Shared Meta SSO/Graph domains briefly touched by Messenger/Instagram during login/sync.
SHARED_META_SSO_DOMAINS: frozenset[str] = frozenset(
    {
        "facebook.com",
        "www.facebook.com",
        "web.facebook.com",
        "m.facebook.com",
        "graph.facebook.com",
        "graph-fallback.facebook.com",
        "b-graph.facebook.com",
        "b-graph-fallback.facebook.com",
        "api.facebook.com",
        "api-read.facebook.com",
    }
)

# First-party Facebook Mobile App domains that trigger `facebook_app` immediately on 1st hit
# (unless Messenger Orca / Instagram was seen within the short 15s SSO window).
DIRECT_FACEBOOK_APP_DOMAINS: frozenset[str] = frozenset(
    {
        "lookaside.facebook.com",
        "b-api.facebook.com",
        "b-graph.facebook.com",
        "b-graph-fallback.facebook.com",
        "graph-video.facebook.com",
        "fblite.c10r.facebook.com",
        "facebook.c10r.facebook.com",
        "z-m-graph.facebook.com",
        "z-p3-graph.facebook.com",
        "z-p4-graph.facebook.com",
        "edge-z-m-graph.facebook.com",
        "edge-z-p3-graph.facebook.com",
    }
)

# Shared 3rd-party SDK / iOS Graph domains (`graph.facebook.com`, `api.facebook.com`).
# Require 1 corroborating Facebook media/C10R domain within 15s so Shopee/Viber SDKs don't false-positive,
# while iOS Facebook App (`graph.facebook.com` + `scontent.*.fbcdn.net` / `star.fallback.c10r.facebook.com`) detects in <0.5s.
SDK_CORROBORATED_APP_DOMAINS: frozenset[str] = frozenset(
    {
        "graph.facebook.com",
        "graph-fallback.facebook.com",
        "api.facebook.com",
        "api-read.facebook.com",
    }
)

# Explicit Facebook Website domains that trigger `facebook_web` immediately on 1st hit
# (unless Messenger Web / Instagram was seen within the short 25s SSO window).
DIRECT_FACEBOOK_WEB_DOMAINS: frozenset[str] = frozenset(
    {
        "web.facebook.com",
        "m.facebook.com",
        "touch.facebook.com",
        "mtouch.facebook.com",
        "mbasic.facebook.com",
        "free.facebook.com",
        "0.facebook.com",
        "d.facebook.com",
        "x.facebook.com",
        "z-m-www.facebook.com",
        "z-p3-www.facebook.com",
        "z-p4-www.facebook.com",
        "b-m.facebook.com",
        "watch.facebook.com",
        "gaming.facebook.com",
        "reels.facebook.com",
        "video.facebook.com",
        "live.facebook.com",
        "stories.facebook.com",
        "adsmanager.facebook.com",
        "creators.facebook.com",
        "fb.watch",
        "www.fb.watch",
        "fb.gg",
        "www.fb.gg",
    }
)

# Root domains shared with 3rd-party website pixels (`www.facebook.com/tr`) and Messenger SSO.
# Trigger `facebook_web` as soon as 1 regional `scontent`/`video` media shard loads (excluding `static.xx.fbcdn.net` & `rupload`).
PIXEL_CORROBORATED_WEB_DOMAINS: frozenset[str] = frozenset(
    {
        "facebook.com",
        "www.facebook.com",
        "fb.com",
        "www.fb.com",
        "business.facebook.com",
    }
)

FACEBOOK_FEED_MEDIA_RE = re.compile(
    r"^(?:scontent|video|external)[a-z0-9.-]*\.fbcdn\.net$",
    re.I,
)

IOS_APP_CORROBORATOR_DOMAINS: frozenset[str] = frozenset(
    {
        "star.fallback.c10r.facebook.com",
        "star.c10r.facebook.com",
    }
)

FACEBOOK_SIGNATURES: list[dict[str, Any]] = [
    {
        "id": FACEBOOK_APP_ID,
        "name": "Facebook App",
        "category": "Social Media · App",
        "icon": "📘",
        "isMobile": True,
        "domains": (
            "lookaside.facebook.com",
            "b-api.facebook.com",
            "b-graph.facebook.com",
            "b-graph-fallback.facebook.com",
            "graph.facebook.com",
            "graph-fallback.facebook.com",
            "graph-video.facebook.com",
            "fblite.c10r.facebook.com",
            "facebook.c10r.facebook.com",
            "api-read.facebook.com",
            "api.facebook.com",
            "z-m-graph.facebook.com",
            "z-p3-graph.facebook.com",
            "z-p4-graph.facebook.com",
            "edge-z-m-graph.facebook.com",
            "edge-z-p3-graph.facebook.com",
        ),
        "exactDomainsOnly": True,
        "domainKeywords": (),
        "ports": (),
        "processes": ("Facebook.exe",),
    },
    {
        "id": FACEBOOK_WEB_ID,
        "name": "Facebook Website",
        "category": "Social Media · Website",
        "icon": "🌐",
        "isMobile": True,
        "domains": (
            "facebook.com",
            "www.facebook.com",
            "web.facebook.com",
            "m.facebook.com",
            "touch.facebook.com",
            "mtouch.facebook.com",
            "mbasic.facebook.com",
            "free.facebook.com",
            "0.facebook.com",
            "d.facebook.com",
            "x.facebook.com",
            "z-m-www.facebook.com",
            "z-p3-www.facebook.com",
            "z-p4-www.facebook.com",
            "b-m.facebook.com",
            "gateway.facebook.com",
            "watch.facebook.com",
            "gaming.facebook.com",
            "reels.facebook.com",
            "video.facebook.com",
            "live.facebook.com",
            "stories.facebook.com",
            "business.facebook.com",
            "adsmanager.facebook.com",
            "creators.facebook.com",
            "upload.facebook.com",
            "fb.com",
            "www.fb.com",
            "fb.watch",
            "www.fb.watch",
            "fb.gg",
            "www.fb.gg",
        ),
        "exactDomainsOnly": True,
        "domainKeywords": (),
        "ports": (),
        "processes": (),
    },
]

FACEBOOK_ANDROID_PACKAGES: dict[str, str] = {
    "com.facebook.katana": FACEBOOK_APP_ID,
    "com.facebook.lite": FACEBOOK_APP_ID,
}

_EXACT_FACEBOOK_DOMAIN_MAP: dict[str, dict[str, Any]] = {
    domain.lower(): sig for sig in FACEBOOK_SIGNATURES for domain in sig["domains"]
}

_BROWSER_SUFFIX_RE = re.compile(
    r"\s*[-—]\s*(?:Google Chrome|Microsoft\u200b?\s*Edge|Brave|Mozilla Firefox|Opera|Vivaldi)(?:\s*[-—].*)?$",
    re.I,
)
_FB_PAGE_PREFIX_RE = re.compile(r"^(?:\(\d+\+?\)\s*)?", re.I)
_FB_TITLE_EXCLUDE_TOKENS: tuple[str, ...] = (
    "vertex sentry",
    "messenger",
    "google search",
    "bing",
    "duckduckgo",
    "youtube",
    "github",
    "stackoverflow",
    "localhost",
    "127.0.0.1",
)


class FacebookActivityDetector:
    """Real-time detector and Messenger-isolation guard for Facebook App & Website traffic."""

    _messenger_client_seen: dict[str, float] = {}
    _feed_media_seen: dict[str, float] = {}
    _pending_app_domain: dict[str, tuple[float, str]] = {}
    _pending_web_domain: dict[str, tuple[float, str]] = {}
    _confirmed_app_seen: dict[str, float] = {}
    _confirmed_web_seen: dict[str, float] = {}
    _recent_emitted_sso: dict[str, tuple[float, str]] = {}
    _retract_web_for_app: set[str] = set()
    _messenger_lock = threading.Lock()

    # Short 25s Messenger SSO suppression window (paired with 20s Messenger DNS TTL)
    # so Messenger SSO pings are suppressed without blinding the device if the user opens Facebook!
    LIVE_MESSENGER_WINDOW_SEC = 25.0

    @staticmethod
    def for_capture_file() -> type[FacebookActivityDetector]:
        """Give each replay independent evidence, including when uploads run concurrently."""

        class ReplayDetector(FacebookActivityDetector):
            _messenger_client_seen = {}
            _feed_media_seen = {}
            _pending_app_domain = {}
            _pending_web_domain = {}
            _confirmed_app_seen = {}
            _confirmed_web_seen = {}
            _recent_emitted_sso = {}
            _retract_web_for_app = set()
            _messenger_lock = threading.Lock()

        return ReplayDetector

    @staticmethod
    def is_facebook_id(game_id: object) -> bool:
        """Return True if *game_id* belongs to Facebook App or Facebook Website."""
        return str(game_id or "").strip().lower() in FACEBOOK_IDS

    @staticmethod
    def is_messenger_domain(domain: object) -> bool:
        """Return True for Messenger Web/Desktop/Orca or Instagram hostnames (never flagged as Facebook)."""
        dom = str(domain or "").strip().lower().rstrip(".")
        if not dom:
            return False
        return any(dom == sig or dom.endswith(f".{sig}") for sig in MESSENGER_SIGNAL_DOMAINS)

    @staticmethod
    def is_feed_asset_domain(domain: object) -> bool:
        """Return True for regional Facebook `scontent`/`video` media CDNs (excludes `static.xx` & `rupload`)."""
        dom = str(domain or "").strip().lower().rstrip(".")
        if (
            not dom
            or "instagram" in dom
            or "netseer-ipaddr-assoc" in dom
            or dom in {"scontent.xx.fbcdn.net", "scontent-fallback.xx.fbcdn.net"}
        ):
            return False
        return dom in IOS_APP_CORROBORATOR_DOMAINS or bool(FACEBOOK_FEED_MEDIA_RE.match(dom))

    @classmethod
    def match_domain(cls, domain: object) -> dict[str, Any] | None:
        """Return the matching Facebook App/Website signature for *domain*, or None."""
        dom = str(domain or "").strip().lower().rstrip(".")
        if not dom or cls.is_messenger_domain(dom):
            return None
        return _EXACT_FACEBOOK_DOMAIN_MAP.get(dom)

    @classmethod
    def reset_messenger_suppression(cls) -> None:
        """Clear tracked Messenger-active client IPs and corroboration state."""
        with cls._messenger_lock:
            cls._messenger_client_seen.clear()
            cls._feed_media_seen.clear()
            cls._pending_app_domain.clear()
            cls._pending_web_domain.clear()
            cls._confirmed_app_seen.clear()
            cls._confirmed_web_seen.clear()
            cls._recent_emitted_sso.clear()
            cls._retract_web_for_app.clear()

    @classmethod
    def should_suppress_for_messenger(
        cls,
        client_ip: object,
        domain: object,
        matched_sig: dict[str, Any] | None,
        ttl_sec: float = 12.0,
    ) -> bool:
        """Track active Messenger/Instagram sessions per IP and suppress shared Meta SSO/Graph overlap."""
        dom = str(domain or "").strip().lower().rstrip(".")
        ip_s = str(client_ip or "").strip()
        now = time.monotonic()
        if not dom:
            return False
        if cls.is_messenger_domain(dom):
            if ip_s:
                with cls._messenger_lock:
                    cls._messenger_client_seen[ip_s] = now
                    cls._pending_app_domain.pop(ip_s, None)
                    cls._pending_web_domain.pop(ip_s, None)
                    if len(cls._messenger_client_seen) > 512:
                        cutoff = now - max(ttl_sec * 2.0, 120.0)
                        stale = [k for k, ts in cls._messenger_client_seen.items() if ts < cutoff]
                        for k in stale:
                            cls._messenger_client_seen.pop(k, None)
            return True
        if matched_sig and matched_sig.get("id") in FACEBOOK_IDS and dom in SHARED_META_SSO_DOMAINS and ip_s:
            with cls._messenger_lock:
                seen_at = cls._messenger_client_seen.get(ip_s)
            if seen_at is not None and (now - seen_at) <= ttl_sec:
                return True
        return False

    @classmethod
    def record_messenger_and_check_retract(
        cls, client_ip: object, domain: object, retract_window_sec: float = 20.0
    ) -> str | None:
        """Record a Messenger/Instagram domain and return a recently emitted `gameId` to retract if SSO raced ahead."""
        dom = str(domain or "").strip().lower().rstrip(".")
        ip_s = str(client_ip or "").strip()
        if not dom or not ip_s or not cls.is_messenger_domain(dom):
            return None
        now = time.monotonic()
        with cls._messenger_lock:
            cls._messenger_client_seen[ip_s] = now
            cls._pending_app_domain.pop(ip_s, None)
            cls._pending_web_domain.pop(ip_s, None)
            cls._confirmed_app_seen.pop(ip_s, None)
            cls._confirmed_web_seen.pop(ip_s, None)
            cls._retract_web_for_app.discard(ip_s)
            prev = cls._recent_emitted_sso.pop(ip_s, None)
            if prev is not None and (now - prev[0]) <= retract_window_sec:
                return prev[1]
        return None

    @classmethod
    def pop_retracted_web_for_app(cls, client_ip: object) -> bool:
        """Return True once if a native Facebook App signal superseded a racing WebView `facebook_web` hit."""
        ip_s = str(client_ip or "").strip()
        if not ip_s:
            return False
        with cls._messenger_lock:
            if ip_s in cls._retract_web_for_app:
                cls._retract_web_for_app.discard(ip_s)
                return True
        return False

    @classmethod
    def confirm_live_network_signal(
        cls,
        client_ip: object,
        domain: object,
        matched_sig: dict[str, Any] | None,
        corroborate_window_sec: float = 20.0,
        app_dedup_window_sec: float = 300.0,
        web_dedup_window_sec: float = 300.0,
        *,
        observed_at: float | None = None,
    ) -> tuple[dict[str, Any] | None, str]:
        """Confirm live DNS/DPI signals in real time (<1s) while excluding Messenger & App/Web duplicates."""
        dom = str(domain or "").strip().lower().rstrip(".")
        ip_s = str(client_ip or "").strip()
        if not dom or not ip_s:
            return matched_sig, dom
        now = time.monotonic() if observed_at is None else observed_at

        # 1. Messenger Web / Desktop / Orca or Instagram signal -> set short 25s SSO shield
        if cls.is_messenger_domain(dom):
            with cls._messenger_lock:
                cls._messenger_client_seen[ip_s] = now
                cls._pending_app_domain.pop(ip_s, None)
                cls._pending_web_domain.pop(ip_s, None)
            return None, dom

        # 2. Regional Facebook media shard (`scontent.<pop>.fna.fbcdn.net` / `video` / iOS `star.c10r`)
        #    Promotes pending `www.facebook.com` or `graph.facebook.com` immediately (< 0.2s) when Messenger is NOT active!
        if cls.is_feed_asset_domain(dom):
            promoted_sig: dict[str, Any] | None = None
            promoted_dom = dom
            is_ios_c10r = dom in IOS_APP_CORROBORATOR_DOMAINS
            with cls._messenger_lock:
                msg_at = cls._messenger_client_seen.get(ip_s)
                if msg_at is not None and (now - msg_at) <= cls.LIVE_MESSENGER_WINDOW_SEC:
                    return None, dom
                cls._feed_media_seen[ip_s] = now
                pend_app = cls._pending_app_domain.pop(ip_s, None)
                pend_web = cls._pending_web_domain.pop(ip_s, None) if not is_ios_c10r else None
                web_at = cls._confirmed_web_seen.get(ip_s)
                # If a browser `Facebook Website` session is already active on this IP, generic `graph.facebook.com`
                # + `scontent` is browser Graph API traffic — renew `_confirmed_web_seen` instead of duplicating as App!
                if (
                    pend_app is not None
                    and not is_ios_c10r
                    and web_at is not None
                    and (now - web_at) <= web_dedup_window_sec
                ):
                    cls._confirmed_web_seen[ip_s] = now
                    pend_app = None
                if pend_app is not None and (now - pend_app[0]) <= corroborate_window_sec:
                    promoted_dom = pend_app[1]
                    promoted_sig = _EXACT_FACEBOOK_DOMAIN_MAP.get(promoted_dom)
                    cls._confirmed_app_seen[ip_s] = now
                    if is_ios_c10r:
                        prev_sso = cls._recent_emitted_sso.get(ip_s)
                        if prev_sso is not None and prev_sso[1] == FACEBOOK_WEB_ID and (now - prev_sso[0]) <= 45.0:
                            cls._retract_web_for_app.add(ip_s)
                        cls._confirmed_web_seen.pop(ip_s, None)
                    cls._recent_emitted_sso[ip_s] = (now, FACEBOOK_APP_ID)
                elif pend_web is not None and (now - pend_web[0]) <= corroborate_window_sec:
                    promoted_dom = pend_web[1]
                    promoted_sig = _EXACT_FACEBOOK_DOMAIN_MAP.get(promoted_dom)
                    cls._confirmed_web_seen[ip_s] = now
                    cls._recent_emitted_sso[ip_s] = (now, FACEBOOK_WEB_ID)
            return promoted_sig, promoted_dom

        if matched_sig is None or matched_sig.get("id") not in FACEBOOK_IDS:
            return matched_sig, dom

        # 3. `gateway.facebook.com` and `upload.facebook.com` are shared across Messenger Web/Mobile & Instagram —
        #    never trigger standalone without an active Facebook session!
        if dom in {"gateway.facebook.com", "upload.facebook.com"}:
            with cls._messenger_lock:
                web_at = cls._confirmed_web_seen.get(ip_s)
                if dom == "upload.facebook.com" and web_at is not None and (now - web_at) <= web_dedup_window_sec:
                    cls._confirmed_web_seen[ip_s] = now
                    return matched_sig, dom
            return None, dom

        # 4. Direct first-party Facebook Mobile App domains (`b-graph`, `b-api`, `lookaside`, `graph-video`, `fblite.c10r`)
        #    Trigger immediately on 1st query unless Orca/Instagram was seen in the last 15s!
        #    If mobile Facebook App's in-app WebView queried `web.facebook.com` milliseconds earlier, coalesce to App!
        if dom in DIRECT_FACEBOOK_APP_DOMAINS:
            with cls._messenger_lock:
                if dom in SHARED_META_SSO_DOMAINS:
                    msg_at = cls._messenger_client_seen.get(ip_s)
                    if msg_at is not None and (now - msg_at) <= 15.0:
                        return None, dom
                prev_sso = cls._recent_emitted_sso.get(ip_s)
                web_at = cls._confirmed_web_seen.get(ip_s)
                if (prev_sso is not None and prev_sso[1] == FACEBOOK_WEB_ID and (now - prev_sso[0]) <= 60.0) or (
                    web_at is not None and (now - web_at) <= 60.0
                ):
                    cls._retract_web_for_app.add(ip_s)
                cls._confirmed_app_seen[ip_s] = now
                cls._confirmed_web_seen.pop(ip_s, None)
                cls._pending_app_domain.pop(ip_s, None)
                cls._pending_web_domain.pop(ip_s, None)
                cls._recent_emitted_sso[ip_s] = (now, FACEBOOK_APP_ID)
            return matched_sig, dom

        # 5. Active Messenger / Instagram 25s SSO suppression shield for shared web/SDK domains
        with cls._messenger_lock:
            msg_at = cls._messenger_client_seen.get(ip_s)
            if msg_at is not None and (now - msg_at) <= cls.LIVE_MESSENGER_WINDOW_SEC:
                return None, dom

        # 6. Direct Facebook Website domains (`web.facebook.com`, `m.facebook.com`, `watch.facebook.com`, `reels.facebook.com`, `fb.watch`)
        #    Trigger immediately on 1st query (unless mobile Facebook App is actively running on this IP)!
        if dom in DIRECT_FACEBOOK_WEB_DOMAINS:
            with cls._messenger_lock:
                app_at = cls._confirmed_app_seen.get(ip_s)
                if (
                    dom
                    in {
                        "web.facebook.com",
                        "m.facebook.com",
                        "touch.facebook.com",
                        "mtouch.facebook.com",
                        "z-m-www.facebook.com",
                        "z-p3-www.facebook.com",
                        "z-p4-www.facebook.com",
                        "b-m.facebook.com",
                    }
                    and app_at is not None
                    and (now - app_at) <= app_dedup_window_sec
                ):
                    cls._confirmed_app_seen[ip_s] = now
                    return None, dom
                cls._confirmed_web_seen[ip_s] = now
                cls._pending_app_domain.pop(ip_s, None)
                cls._recent_emitted_sso[ip_s] = (now, FACEBOOK_WEB_ID)
            return matched_sig, dom

        sig_id = matched_sig["id"]

        # 7. iOS / shared Graph domains (`graph.facebook.com`, `api.facebook.com`) -> confirm as soon as 1 media/C10R domain is seen,
        #    unless `Facebook Website` is already active on this IP (browser Graph API call).
        if sig_id == FACEBOOK_APP_ID and dom in SDK_CORROBORATED_APP_DOMAINS:
            with cls._messenger_lock:
                web_at = cls._confirmed_web_seen.get(ip_s)
                if web_at is not None and (now - web_at) <= web_dedup_window_sec:
                    cls._confirmed_web_seen[ip_s] = now
                    return None, dom
                media_at = cls._feed_media_seen.get(ip_s)
                app_at = cls._confirmed_app_seen.get(ip_s)
                if (media_at is not None and (now - media_at) <= corroborate_window_sec) or (
                    app_at is not None and (now - app_at) <= app_dedup_window_sec
                ):
                    cls._confirmed_app_seen[ip_s] = now
                    cls._recent_emitted_sso[ip_s] = (now, FACEBOOK_APP_ID)
                    return matched_sig, dom
                cls._pending_app_domain[ip_s] = (now, dom)
            return None, dom

        # 8. Root Facebook Website domains (`www.facebook.com`, `facebook.com`, `fb.com`)
        #    Confirm immediately as soon as 1 `scontent`/`video` media shard is seen (blocks 1-shot tracking pixels!)
        if sig_id == FACEBOOK_WEB_ID and dom in PIXEL_CORROBORATED_WEB_DOMAINS:
            with cls._messenger_lock:
                app_at = cls._confirmed_app_seen.get(ip_s)
                if app_at is not None and (now - app_at) <= app_dedup_window_sec:
                    cls._confirmed_app_seen[ip_s] = now
                    return None, dom
                media_at = cls._feed_media_seen.get(ip_s)
                if media_at is not None and (now - media_at) <= corroborate_window_sec:
                    cls._confirmed_web_seen[ip_s] = now
                    cls._recent_emitted_sso[ip_s] = (now, FACEBOOK_WEB_ID)
                    return matched_sig, dom
                cls._pending_web_domain[ip_s] = (now, dom)
            return None, dom

        return matched_sig, dom

    @staticmethod
    def match_browser_title(window_title: str) -> str:
        """Return clean Facebook page title if *window_title* is an active Facebook browser tab (never Messenger/Sentry)."""
        raw = str(window_title or "").strip()
        if not raw or len(raw) > 300:
            return ""
        m = _BROWSER_SUFFIX_RE.search(raw)
        if not m:
            return ""
        page = _FB_PAGE_PREFIX_RE.sub("", raw[: m.start()].strip()).strip()
        if not page:
            return ""
        low = page.lower()
        if any(ex in low for ex in _FB_TITLE_EXCLUDE_TOKENS):
            return ""
        if (
            low
            in {
                "facebook",
                "log into facebook",
                "facebook - log in or sign up",
                "facebook – log in or sign up",
            }
            or low.endswith(" | facebook")
            or low.startswith("facebook | ")
            or low in {"facebook watch", "facebook reels", "facebook marketplace", "facebook gaming"}
        ):
            return page[:80]
        return ""

    @classmethod
    def list_browser_windows(cls) -> list[str]:
        """Inspect visible Windows browser window titles in the current interactive session for open Facebook tabs."""
        if sys.platform != "win32":
            return []
        try:
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            enum_proc_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
            found: list[str] = []

            def _cb(hwnd, _lparam):
                if user32.IsWindowVisible(hwnd):
                    length = user32.GetWindowTextLengthW(hwnd)
                    if 0 < length < 300:
                        buf = ctypes.create_unicode_buffer(length + 1)
                        user32.GetWindowTextW(hwnd, buf, length + 1)
                        matched = cls.match_browser_title(buf.value)
                        if matched and matched not in found:
                            found.append(matched)
                return True

            user32.EnumWindows(enum_proc_type(_cb), 0)
            return found
        except Exception:
            return []

    @staticmethod
    def filter_logs(logs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Return only Facebook App / Facebook Website activity rows."""
        return [item for item in logs if item.get("gameId") in FACEBOOK_IDS]

    @staticmethod
    def exclude_logs(logs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Return non-Facebook (game/launcher) activity rows."""
        return [item for item in logs if item.get("gameId") not in FACEBOOK_IDS]

    @classmethod
    def is_facebook_block_rule(cls, rule: dict[str, Any], fb_ips: set[str] | None = None) -> bool:
        """Return True if *rule* restricts Facebook specifically or restricts a device with Facebook activity."""
        gid = str(rule.get("gameId") or "").strip().lower()
        if gid in FACEBOOK_IDS:
            return True
        gname = str(rule.get("gameName") or "").lower()
        if "facebook" in gname:
            return True
        if gid == "*" and fb_ips and str(rule.get("ip") or "").strip() in fb_ips:
            return True
        return False

    @classmethod
    def build_summary(
        cls,
        logs: list[dict[str, Any]],
        blocks: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Compute the Facebook Activity Detector KPI summary dictionary."""
        fb_logs = cls.filter_logs(logs)
        fb_ips = {str(item.get("ip") or "") for item in fb_logs if item.get("ip")}
        fb_blocks = [b for b in blocks if cls.is_facebook_block_rule(b, fb_ips)]
        blocked_targets = {
            (b["ip"], b.get("gameId"))
            for b in fb_blocks
            if b.get("ip") and b.get("controlStatus") in (None, "", "active")
        }
        active_fb = [
            item
            for item in fb_logs
            if item.get("isActive")
            and not item.get("hintType")
            and not item.get("isBlocked")
            and not any(
                (ip, gid) in blocked_targets
                for ip in (item.get("ip"), "*")
                for gid in (item.get("gameId"), "*")
            )
        ]

        zone_counts: dict[str, int] = {}
        for item in fb_logs:
            if item.get("hintType"):
                continue
            zone = item.get("connectedTo")
            if zone:
                zone_counts[zone] = zone_counts.get(zone, 0) + 1

        top_zone = (
            max(zone_counts, key=zone_counts.__getitem__)
            if zone_counts
            else ("Unknown AP" if fb_logs else "No traffic yet")
        )
        return {
            "activeCount": len(active_fb),
            "appActiveCount": sum(1 for item in active_fb if item.get("gameId") == FACEBOOK_APP_ID),
            "webActiveCount": sum(1 for item in active_fb if item.get("gameId") == FACEBOOK_WEB_ID),
            "blockedCount": len(fb_blocks),
            "totalCount": sum(not item.get("hintType") for item in fb_logs),
            "topZone": top_zone,
        }


# Convenience module-level functions for direct imports.
is_facebook_id = FacebookActivityDetector.is_facebook_id
is_messenger_domain = FacebookActivityDetector.is_messenger_domain
match_facebook_domain = FacebookActivityDetector.match_domain
reset_messenger_suppression = FacebookActivityDetector.reset_messenger_suppression
should_suppress_for_messenger = FacebookActivityDetector.should_suppress_for_messenger
confirm_live_facebook_signal = FacebookActivityDetector.confirm_live_network_signal
match_facebook_browser_title = FacebookActivityDetector.match_browser_title
list_facebook_browser_windows = FacebookActivityDetector.list_browser_windows
build_facebook_summary = FacebookActivityDetector.build_summary

__all__ = [
    "DIRECT_FACEBOOK_APP_DOMAINS",
    "DIRECT_FACEBOOK_WEB_DOMAINS",
    "FACEBOOK_ANDROID_PACKAGES",
    "FACEBOOK_APP_ID",
    "FACEBOOK_FEED_MEDIA_RE",
    "FACEBOOK_IDS",
    "FACEBOOK_SIGNATURES",
    "FACEBOOK_WEB_ID",
    "FacebookActivityDetector",
    "MESSENGER_SIGNAL_DOMAINS",
    "PIXEL_CORROBORATED_WEB_DOMAINS",
    "SDK_CORROBORATED_APP_DOMAINS",
    "SHARED_META_SSO_DOMAINS",
    "build_facebook_summary",
    "confirm_live_facebook_signal",
    "is_facebook_id",
    "is_messenger_domain",
    "list_facebook_browser_windows",
    "match_facebook_browser_title",
    "match_facebook_domain",
    "reset_messenger_suppression",
    "should_suppress_for_messenger",
]
