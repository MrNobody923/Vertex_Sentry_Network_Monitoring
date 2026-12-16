import csv
import io
import json
import os
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import Mock, patch

import django
from django.core.management import call_command
from django.http import StreamingHttpResponse
from django.test import Client


class DjangoDashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        os.environ.setdefault("DJANGO_SETTINGS_MODULE", "pulse_monitor.django_settings")
        django.setup()
        from django.contrib.auth.models import User
        from django.db import connections

        auth_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(auth_dir.cleanup)
        database = connections["default"]
        database.close()
        database_path = patch.dict(database.settings_dict, {"NAME": Path(auth_dir.name) / "accounts.sqlite3"})
        database_path.start()
        cls.addClassCleanup(database_path.stop)
        cls.addClassCleanup(database.close)
        call_command("migrate", interactive=False, verbosity=0)
        cls.admin_user = User.objects.create_superuser("admin_test", "admin@example.com", "StrongPass!234")

    def setUp(self):
        self.client = Client(HTTP_HOST="localhost:3000")
        self.client.force_login(self.admin_user)
        self.monitor = Mock()
        self.monitor.lock = threading.Lock()
        self.monitor.event_subscribers = set()
        self.monitor.snapshot.return_value = {"online": True}
        active = patch("pulse_monitor.http_handler._active_monitor", return_value=self.monitor)
        active.start()
        self.addCleanup(active.stop)

    def test_static_assets_revalidate_but_api_is_never_cached(self):
        first = self.client.get("/js/state.js")
        self.assertEqual(first.status_code, 200)
        etag = first.headers["ETag"]
        self.assertIn("no-cache", first.headers["Cache-Control"])
        self.assertNotIn("no-store", first.headers["Cache-Control"])

        repeat = self.client.get("/js/state.js", HTTP_IF_NONE_MATCH=etag)
        self.assertEqual(repeat.status_code, 304)
        self.assertEqual(repeat.content, b"")

        stale = self.client.get("/js/state.js", HTTP_IF_NONE_MATCH='"old-etag"')
        self.assertEqual(stale.status_code, 200)
        self.assertTrue(stale.content)

        self.assertIn("no-store", self.client.get("/api/status").headers["Cache-Control"])

    def test_dashboard_api_and_write_guards(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/api/status").json(), {"online": True})
        self.assertEqual(self.client.get("/api/unknown").status_code, 404)
        self.assertEqual(self.client.patch("/api/status").status_code, 405)
        self.assertEqual(
            self.client.post(
                "/api/gaming/android",
                "{}",
                content_type="application/json",
                HTTP_ORIGIN="https://other.example",
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/gaming/android", "{}", content_type="application/json", REMOTE_ADDR="192.168.0.7"
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/api/gaming/android", "{", content_type="application/json").status_code, 400
        )

    def test_csv_exports_preserve_columns_and_escape_spreadsheet_formulas(self):
        self.monitor.get_inventory.return_value = [
            {"observedMac": "", "mac": "inferred", "name": " =office", "vendor": "A,B"}
        ]
        self.monitor.get_history_logs.return_value = {
            "items": [{"title": "@event", "message": "line 1\nline 2"}]
        }
        for resource, fields, expected in (
            (
                "inventory",
                ["mac", "ip", "vendor", "name", "firstSeen", "lastSeen", "authorized"],
                {"mac": "", "name": "' =office", "vendor": "A,B"},
            ),
            (
                "history",
                [
                    "timestamp",
                    "severity",
                    "category",
                    "eventType",
                    "deviceName",
                    "ip",
                    "mac",
                    "title",
                    "message",
                ],
                {"title": "'@event", "message": "line 1\nline 2"},
            ),
        ):
            with self.subTest(resource=resource):
                response = self.client.get(f"/api/network/{resource}/export")
                self.assertEqual(response.status_code, 200)
                reader = csv.DictReader(io.StringIO(response.content.decode("utf-8-sig")))
                self.assertEqual(reader.fieldnames, fields)
                (row,) = reader
                self.assertEqual({key: row[key] for key in expected}, expected)

    def test_stream_releases_subscriber_on_disconnect(self):
        for read_snapshot in (False, True):
            response = self.client.get("/api/events")
            self.assertIsInstance(response, StreamingHttpResponse)
            self.assertEqual(len(self.monitor.event_subscribers), 1)
            if read_snapshot:
                stream = iter(response)
                self.assertEqual(next(stream), b'event: snapshot\ndata: {"online":true}\n\n')
                self.assertEqual(next(stream), b"retry: 500\n\n")
                (subscriber,) = self.monitor.event_subscribers
                subscriber.put_nowait({"event": "game_detected", "data": {"id": "remote-device-event"}})
                self.assertEqual(
                    next(stream), b'event: game_detected\ndata: {"id":"remote-device-event"}\n\n'
                )
            response.close()
            self.assertFalse(self.monitor.event_subscribers)

    def test_facebook_report_timing_reaches_event_stream(self):
        import monitor as monitor_module

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.multiple(
                monitor_module,
                DATA_DIR=root,
                CONFIG_FILE=root / "config.json",
                DATABASE_FILE=root / "network.db",
            ):
                monitor = monitor_module.Monitor()
                monitor._skip_live_probe_in_test = True
                with (
                    patch("pulse_monitor.http_handler._active_monitor", return_value=monitor),
                    patch.object(monitor, "snapshot", return_value={}),
                ):
                    response = self.client.get("/api/events")
                    self.addCleanup(response.close)
                    stream = iter(response)
                    next(stream)  # Initial snapshot
                    next(stream)  # Reconnect interval
                    observed = 1700000000123
                    report = self.client.post(
                        "/api/gaming/detect",
                        {
                            "ip": "192.168.0.91",
                            "domain": "web.facebook.com",
                            "includeActivity": False,
                            "observedAtMs": observed,
                            "receivedAtMs": 1,
                        },
                        content_type="application/json",
                    )
                    self.assertEqual(report.status_code, 201)
                    frame = next(stream).decode()
                    self.assertTrue(frame.startswith("event: game_detected\n"))
                    detection = json.loads(frame.split("data: ", 1)[1])["detection"]
                    self.assertEqual(detection["id"], report.json()["detection"]["id"])
                    timing = detection["timing"]
                    self.assertEqual(timing["observedAtMs"], observed)
                    self.assertGreater(timing["receivedAtMs"], observed)
                    self.assertGreaterEqual(timing["publishedAtMs"], timing["receivedAtMs"])

    def test_gaming_daily_report_json_csv_and_bad_day(self):
        session = {
            "startedAt": "2026-12-08T01:00:00.000Z",
            "lastSeen": "2026-12-08T01:30:00.000Z",
            "seconds": 1800,
            "durationKnown": True,
            "deviceName": "=Phone A",
            "ip": "192.168.1.50",
            "gameName": "Mobile Legends",
        }
        self.monitor.get_activity_day_report.return_value = {
            "kind": "games",
            "day": "2026-12-08",
            "sessions": [session],
        }
        response = self.client.get("/api/gaming/daily?kind=games&day=2026-12-08")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["day"], "2026-12-08")
        self.monitor.get_activity_day_report.assert_called_with("2026-12-08", "games")

        self.client.get("/api/gaming/daily")
        self.monitor.get_activity_day_report.assert_called_with(None, "games")

        export = self.client.get("/api/gaming/daily/export?kind=games&day=2026-12-08")
        self.assertEqual(export.status_code, 200)
        self.assertIn('filename="games-activity-2026-12-08.csv"', export.headers["Content-Disposition"])
        rows = list(csv.DictReader(io.StringIO(export.content.decode("utf-8-sig"))))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["seconds"], "1800")
        self.assertFalse(rows[0]["deviceName"].startswith("="), "CSV cells must be formula-safe")

        self.monitor.get_activity_day_report.side_effect = ValueError("day must be YYYY-MM-DD")
        bad = self.client.get("/api/gaming/daily?day=yesterday")
        self.assertEqual(bad.status_code, 400)
        self.assertIn("YYYY-MM-DD", bad.content.decode())

    def test_named_routes_take_precedence_over_device_ids(self):
        for path, allow in (
            ("/api/devices/history", "GET"),
            ("/api/devices/connection/", "GET, POST"),
            ("/api/devices/probe-all", "POST"),
        ):
            with self.subTest(path=path):
                response = self.client.delete(path)
                self.assertEqual(response.status_code, 405)
                self.assertEqual(response.headers["Allow"], allow)
        self.monitor.delete_device.assert_not_called()
        self.assertEqual(
            self.client.post("/api/typo", "invalid", content_type="application/json").status_code, 404
        )

    def test_device_resource_keys_and_trailing_slashes(self):
        self.monitor.update_device.return_value = {"ok": True}
        for segment, expected in (("node%2Fprobe", "node/probe"), ("name%252Fid", "name%2Fid")):
            path = "/api/devices/" + segment + "/"
            response = self.client.put(path, "{}", content_type="application/json", RAW_URI=path)
            self.assertEqual(response.status_code, 200)
            self.monitor.update_device.assert_called_with(expected, {})
        self.assertEqual(self.client.put("/api/devices/unexpected/path").status_code, 404)
        self.assertEqual(self.client.get("/api/v1/health/").status_code, 200)

    def test_workspace_bookmarks_and_form_return_location(self):
        for workspace in ("gaming", "internet", "router", "topology"):
            response = self.client.get(f"/{workspace}/")
            expected = "internet" if workspace == "router" else workspace
            self.assertEqual(response.headers["Location"], f"/#{expected}")
        for destination, expected in (
            ("/devices?filter=down", "/devices?filter=down&"),
            ("/api/status", "/?"),
        ):
            response = self.client.post(
                "/actions/favorite/",
                "asset_key=item&return_to=" + urllib.parse.quote(destination, safe=""),
                content_type="application/x-www-form-urlencoded",
            )
            self.assertEqual(response.status_code, 303)
            self.assertTrue(response.headers["Location"].startswith(expected))

    def test_login_locks_after_repeated_failures_and_recovers_on_success(self):
        import re

        from pulse_monitor import staff

        staff._login_failures.clear()
        anon = Client(HTTP_HOST="localhost:3000", REMOTE_ADDR="10.9.9.9")

        def attempt(password):
            page = anon.get("/login/")
            token = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', page.content.decode()).group(1)
            return anon.post(
                "/login/",
                {"username": "admin_test", "password": password, "csrfmiddlewaretoken": token},
            )

        for _ in range(staff.LOGIN_MAX_FAILURES):
            self.assertEqual(attempt("wrong-password").status_code, 200)
        # Locked: even the correct password is refused until the window passes.
        locked = attempt("StrongPass!234")
        self.assertEqual(locked.status_code, 429)
        self.assertIn("Too many failed", locked.content.decode())
        staff._login_failures.clear()
        self.assertEqual(attempt("StrongPass!234").status_code, 302)
        staff._login_failures.clear()

    def test_login_page_branding_csrf_and_safe_redirect(self):
        import re

        anon = Client(HTTP_HOST="localhost:3000", enforce_csrf_checks=True)
        # Public logo and favicon must load on /login/ without redirecting
        self.assertEqual(anon.get("/vertex-sentry-192.png").status_code, 200)
        login_get = anon.get("/login/")
        self.assertEqual(login_get.status_code, 200)
        token = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', login_get.content.decode()).group(1)

        # Failed login preserves typed username
        bad = anon.post(
            "/login/",
            {"username": "admin_test", "password": "wrong", "csrfmiddlewaretoken": token},
            HTTP_ORIGIN="http://localhost:3000",
        )
        self.assertEqual(bad.status_code, 200)
        self.assertIn('value="admin_test"', bad.content.decode())

        # Successful login sanitizes unsafe asset/logout next URLs to /
        token2 = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', bad.content.decode()).group(1)
        ok = anon.post(
            "/login/",
            {
                "username": "admin_test",
                "password": "StrongPass!234",
                "csrfmiddlewaretoken": token2,
                "next": "/vertex-sentry-192.png",
            },
            HTTP_ORIGIN="http://localhost:3000",
        )
        self.assertEqual(ok.status_code, 302)
        self.assertEqual(ok.headers["Location"], "/")

        # Visiting /login/ while authenticated redirects straight to /
        already = anon.get("/login/")
        self.assertEqual(already.status_code, 302)
        self.assertEqual(already.headers["Location"], "/")

    def test_asgi_websocket_auth_snapshot_broadcast_and_ping(self):
        import asyncio

        from pulse_monitor.asgi import (
            WS_CLOSE_FORBIDDEN,
            WS_CLOSE_UNAUTHORIZED,
            build_asgi_application,
        )

        asgi_app = build_asgi_application()
        session_id = self.client.cookies["sessionid"].value

        async def run_ws_session(headers: list[tuple[bytes, bytes]], incoming: list[dict], trigger_broadcast=None):
            sent: list[dict] = []
            in_q: asyncio.Queue[dict] = asyncio.Queue()
            for msg in incoming:
                in_q.put_nowait(msg)

            async def receive():
                return await in_q.get()

            async def send(message):
                sent.append(message)
                if message.get("type") == "websocket.send" and len(sent) == 2 and trigger_broadcast:
                    trigger_broadcast()
                elif message.get("type") == "websocket.send" and len(sent) >= 4:
                    in_q.put_nowait({"type": "websocket.disconnect", "code": 1000})

            scope = {
                "type": "websocket",
                "path": "/ws/events",
                "headers": headers,
                "client": ("127.0.0.1", 51234),
            }
            await asgi_app(scope, receive, send)
            return sent

        self.monitor.ws_subscribers = set()
        with patch("pulse_monitor.asgi._active_monitor", return_value=self.monitor):
            # 1. Unauthenticated WebSocket rejected with 4401
            unauth = asyncio.run(
                run_ws_session([(b"host", b"localhost:3000")], [])
            )
            self.assertEqual(unauth, [{"type": "websocket.close", "code": WS_CLOSE_UNAUTHORIZED}])

            # 2. Cross-origin WebSocket rejected with 4403
            xorig = asyncio.run(
                run_ws_session(
                    [
                        (b"host", b"localhost:3000"),
                        (b"origin", b"http://evil.example"),
                        (b"cookie", f"sessionid={session_id}".encode()),
                    ],
                    [],
                )
            )
            self.assertEqual(xorig, [{"type": "websocket.close", "code": WS_CLOSE_FORBIDDEN}])

            # 3. Authenticated staff session receives snapshot + live broadcast + pong & cleans up
            def fire_event():
                for loop, ws_q in list(self.monitor.ws_subscribers):
                    loop.call_soon_threadsafe(
                        ws_q.put_nowait,
                        {"event": "game_detected", "data": {"detection": {"gameId": "facebook_web"}}},
                    )

            authed = asyncio.run(
                run_ws_session(
                    [
                        (b"host", b"localhost:3000"),
                        (b"origin", b"http://localhost:3000"),
                        (b"cookie", f"sessionid={session_id}".encode()),
                    ],
                    [{"type": "websocket.receive", "text": '{"action":"ping"}'}],
                    trigger_broadcast=fire_event,
                )
            )
            self.assertEqual(authed[0], {"type": "websocket.accept"})
            frames = [json.loads(m["text"]) for m in authed if m.get("type") == "websocket.send"]
            events = [f["event"] for f in frames]
            self.assertEqual(events[0], "snapshot")
            self.assertIn("pong", events)
            self.assertIn("game_detected", events)
            self.assertEqual(self.monitor.ws_subscribers, set())


if __name__ == "__main__":
    # Discovery adds the repository root to the import path, including on a direct file run.
    tests_dir = Path(__file__).resolve().parent
    suite = unittest.defaultTestLoader.discover(
        str(tests_dir), pattern="test_django_http.py", top_level_dir=str(tests_dir.parent)
    )
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
