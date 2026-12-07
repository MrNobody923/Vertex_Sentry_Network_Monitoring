"""Django ASGI 3.0 entrypoint combining standard HTTP views with a native WebSocket telemetry hub.

Routes:
  - ``ws://<host>/ws/events`` : Authenticated full-duplex real-time telemetry & command stream.
  - All other paths           : Delegated to Django's ASGI HTTP handler (including ``/api/events`` SSE fallback).
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import os
import sys
import time
import urllib.parse
from http.cookies import SimpleCookie
from importlib import import_module
from typing import TYPE_CHECKING, Any, cast

from asgiref.sync import sync_to_async
from django.conf import settings
from django.core.asgi import get_asgi_application

from .sensor_auth import sensor_token

if TYPE_CHECKING:
    from .engine import Monitor

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "pulse_monitor.django_settings")

WS_MAX_SUBSCRIBERS = 32
WS_QUEUE_MAXSIZE = 256
WS_CLOSE_UNAUTHORIZED = 4401
WS_CLOSE_FORBIDDEN = 4403
WS_CLOSE_CAPACITY = 4429


def _active_monitor() -> Monitor:
    """Return the active monitor instance (supports unittest.mock.patch on ``server.monitor``)."""
    srv_mod = sys.modules.get("server")
    if srv_mod is not None and hasattr(srv_mod, "monitor"):
        return cast("Monitor", srv_mod.monitor)
    from . import monitor as default_monitor

    return default_monitor


def _decode_headers(scope: dict[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_k, raw_v in scope.get("headers") or ():
        key = raw_k.decode("latin-1").lower()
        val = raw_v.decode("latin-1")
        if key in headers and key == "cookie":
            headers[key] = f"{headers[key]}; {val}"
        else:
            headers[key] = val
    return headers


def _same_origin_allowed(headers: dict[str, str]) -> bool:
    origin = headers.get("origin", "").strip()
    if not origin:
        return True
    host = headers.get("host", "").strip().lower()
    if not host:
        return False
    parsed = urllib.parse.urlsplit(origin)
    return parsed.scheme in {"http", "https"} and parsed.netloc.lower() == host


def _is_loopback_peer(scope: dict[str, Any]) -> bool:
    client = scope.get("client")
    if not client or not client[0]:
        return False
    try:
        return ipaddress.ip_address(str(client[0])).is_loopback
    except ValueError:
        return False


def _authenticate_session_sync(cookie_header: str) -> bool:
    """Verify Django staff session cookie synchronously (executed off the event loop)."""
    if not cookie_header:
        return False
    cookies = SimpleCookie()
    try:
        cookies.load(cookie_header)
    except Exception:
        return False
    session_cookie = cookies.get(settings.SESSION_COOKIE_NAME)
    if session_cookie is None or not session_cookie.value:
        return False
    engine = import_module(settings.SESSION_ENGINE)
    session = engine.SessionStore(session_key=session_cookie.value)
    user_id = session.get("_auth_user_id")
    if not user_id:
        return False
    from django.contrib.auth import get_user_model

    user_model = get_user_model()
    try:
        user = user_model.objects.get(pk=user_id)
    except Exception:
        return False
    return bool(user.is_active and user.is_staff)


async def _authorize_websocket(scope: dict[str, Any], headers: dict[str, str]) -> int | None:
    """Return None if authorized, or a WebSocket close code (4401/4403) if rejected."""
    if not _same_origin_allowed(headers):
        return WS_CLOSE_FORBIDDEN

    auth_hdr = headers.get("authorization", "")
    token = sensor_token()
    if token and _is_loopback_peer(scope) and hmac.compare_digest(
        auth_hdr.encode("utf-8"), f"Bearer {token}".encode("utf-8")
    ):
        return None

    cookie_hdr = headers.get("cookie", "")
    if await sync_to_async(_authenticate_session_sync, thread_sensitive=False)(cookie_hdr):
        return None
    return WS_CLOSE_UNAUTHORIZED


async def _handle_client_command(mon: Monitor, raw_text: str, send) -> None:
    try:
        msg = json.loads(raw_text)
    except (TypeError, ValueError):
        return
    if not isinstance(msg, dict):
        return
    action = str(msg.get("action") or "").strip().lower()
    if action == "ping":
        await send({
            "type": "websocket.send",
            "text": json.dumps({"event": "pong", "data": {"ts": int(time.time() * 1000)}}, separators=(",", ":")),
        })
    elif action == "refresh_snapshot":
        snap = await sync_to_async(mon.snapshot, thread_sensitive=False)()
        await send({
            "type": "websocket.send",
            "text": json.dumps({"event": "snapshot", "data": snap}, separators=(",", ":")),
        })
    elif action == "refresh_activity":
        act = await sync_to_async(mon.get_game_activity, thread_sensitive=False)(100)
        await send({
            "type": "websocket.send",
            "text": json.dumps({"event": "game_activity", "data": act}, separators=(",", ":")),
        })
    elif action == "dismiss_session":
        sid = str(msg.get("id") or "").strip()
        if sid:
            try:
                await sync_to_async(mon.dismiss_game_session, thread_sensitive=False)(sid)
            except Exception:
                pass


async def _websocket_events_endpoint(scope: dict[str, Any], receive, send) -> None:
    headers = _decode_headers(scope)
    close_code = await _authorize_websocket(scope, headers)
    if close_code is not None:
        await send({"type": "websocket.close", "code": close_code})
        return

    mon = _active_monitor()
    loop = asyncio.get_running_loop()
    ws_queue: asyncio.Queue[dict | None] = asyncio.Queue(maxsize=WS_QUEUE_MAXSIZE)
    subscriber = (loop, ws_queue)

    with mon.lock:
        ws_set = getattr(mon, "ws_subscribers", None)
        if ws_set is None:
            ws_set = set()
            mon.ws_subscribers = ws_set
        if len(ws_set) >= WS_MAX_SUBSCRIBERS:
            await send({"type": "websocket.close", "code": WS_CLOSE_CAPACITY})
            return
        ws_set.add(subscriber)

    await send({"type": "websocket.accept"})
    stop_event = asyncio.Event()

    try:
        initial = await sync_to_async(mon.snapshot, thread_sensitive=False)()
        await send({
            "type": "websocket.send",
            "text": json.dumps({"event": "snapshot", "data": initial}, separators=(",", ":")),
        })
    except Exception:
        with mon.lock:
            ws_set = getattr(mon, "ws_subscribers", None)
            if ws_set is not None:
                ws_set.discard(subscriber)
        return

    async def _send_loop() -> None:
        try:
            while not stop_event.is_set():
                try:
                    item = await asyncio.wait_for(ws_queue.get(), timeout=25.0)
                except asyncio.TimeoutError:
                    await send({
                        "type": "websocket.send",
                        "text": json.dumps({"event": "keepalive", "data": {"ts": int(time.time() * 1000)}}, separators=(",", ":")),
                    })
                    continue
                if item is None:
                    break
                await send({
                    "type": "websocket.send",
                    "text": json.dumps(item, separators=(",", ":")),
                })
        except Exception:
            pass
        finally:
            stop_event.set()

    async def _recv_loop() -> None:
        try:
            while not stop_event.is_set():
                event = await receive()
                ev_type = event.get("type")
                if ev_type == "websocket.disconnect":
                    break
                if ev_type == "websocket.receive" and event.get("text"):
                    await _handle_client_command(mon, str(event["text"]), send)
        except Exception:
            pass
        finally:
            stop_event.set()
            try:
                ws_queue.put_nowait(None)
            except asyncio.QueueFull:
                pass

    sender = asyncio.create_task(_send_loop())
    receiver = asyncio.create_task(_recv_loop())
    try:
        done, pending = await asyncio.wait({sender, receiver}, return_when=asyncio.FIRST_COMPLETED)
        stop_event.set()
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, *done, return_exceptions=True)
    finally:
        with mon.lock:
            ws_set = getattr(mon, "ws_subscribers", None)
            if ws_set is not None:
                ws_set.discard(subscriber)


def build_asgi_application():
    """Construct the composite ASGI 3.0 application for HTTP + WebSocket traffic."""
    django_http_app = get_asgi_application()

    async def application(scope: dict[str, Any], receive, send) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            while True:
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif msg["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        elif scope_type == "websocket":
            path = str(scope.get("path") or "").rstrip("/")
            if path == "/ws/events":
                await _websocket_events_endpoint(scope, receive, send)
            else:
                await send({"type": "websocket.close", "code": 4404})
        else:
            await django_http_app(scope, receive, send)

    return application


application = build_asgi_application()

__all__ = [
    "WS_CLOSE_CAPACITY",
    "WS_CLOSE_FORBIDDEN",
    "WS_CLOSE_UNAUTHORIZED",
    "application",
    "build_asgi_application",
]
