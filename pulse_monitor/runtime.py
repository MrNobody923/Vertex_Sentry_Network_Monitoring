"""Start and stop the Django listener and the monitor workers as one service."""

from __future__ import annotations

import errno
import os
import socket
import sys
import threading
import webbrowser
from contextlib import ExitStack
from typing import TYPE_CHECKING, cast

from django.core.management import call_command
from django.core.servers.basehttp import ThreadedWSGIServer, WSGIRequestHandler
from django.core.wsgi import get_wsgi_application

from .sensor_auth import sensor_token

if TYPE_CHECKING:
    from .engine import Monitor


PORT = int(os.environ.get("PORT", "3000"))


def _active_monitor() -> Monitor:
    """Return the active monitor instance (supports unittest.mock.patch on `server.monitor`)."""
    srv_mod = sys.modules.get("server")
    if srv_mod is not None and hasattr(srv_mod, "monitor"):
        return cast("Monitor", srv_mod.monitor)
    from . import monitor as default_monitor

    return default_monitor


class DashboardServer(ThreadedWSGIServer):
    daemon_threads = True
    allow_reuse_address = sys.platform != "win32"

    def server_bind(self) -> None:
        if sys.platform == "win32":
            self.allow_reuse_address = False
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                try:
                    self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                except OSError:
                    pass
        super().server_bind()

    def __init__(self, *args, **kwargs) -> None:
        self._request_slots = threading.BoundedSemaphore(64)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address) -> None:
        if not self._request_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._request_slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_slots.release()

    def handle_error(
        self, request: socket.socket | tuple[bytes, socket.socket], client_address: tuple
    ) -> None:
        _, exc, _ = sys.exc_info()
        if isinstance(
            exc, (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, TimeoutError, socket.timeout)
        ):
            return
        super().handle_error(request, client_address)


class DashboardTransport(WSGIRequestHandler):
    timeout = 15

    def get_environ(self):
        environ = super().get_environ()
        # Some inventory and alert keys contain escaped path separators.
        environ["RAW_URI"] = self.path
        return environ


def _open_dashboard(port: int) -> None:
    if os.environ.get("PULSE_NO_BROWSER") == "1" or os.path.exists("/.dockerenv"):
        return
    try:
        webbrowser.open(f"http://localhost:{port}")
    except (OSError, webbrowser.Error):
        pass


def _bind_exclusive_socket(bind_host: str, port: int) -> socket.socket:
    """Bind a TCP listener socket with Windows SO_EXCLUSIVEADDRUSE protection."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if sys.platform == "win32":
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                except OSError:
                    pass
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((bind_host, port))
        sock.listen(128)
        return sock
    except Exception:
        sock.close()
        raise


def _bind_ipv6_loopback(port: int) -> socket.socket | None:
    """Also listen on ::1 so browsers that resolve ``localhost`` to IPv6 first connect at once.

    On Windows a refused ::1 connection costs about two seconds before the IPv4 fallback, which
    made every dashboard file load slowly. Returns None when IPv6 loopback is unavailable.
    """
    if not socket.has_ipv6:
        return None
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError:
                pass
        sock.bind(("::1", port))
        sock.listen(128)
        return sock
    except OSError:
        sock.close()
        return None


def _print_startup_banner(bind_host: str, port: int, device_poll_sec: int, *, asgi_ws: bool = False) -> None:
    print("=======================================================", flush=True)
    print("  VERTEX SENTRY", flush=True)
    print(f"  Local Web Dashboard: http://localhost:{port}", flush=True)
    if asgi_ws:
        print(f"  Real-Time WebSocket: ws://localhost:{port}/ws/events", flush=True)
    print(f"  HTTP listener: {bind_host}:{port} ({'ASGI + WebSockets' if asgi_ws else 'WSGI'})", flush=True)
    scan_status = "enabled" if os.environ.get("PULSE_ENABLE_BACKGROUND_SCANS") == "1" else "off"
    print(f"  Background LAN sweeps: {scan_status}", flush=True)
    print(
        f"  Monitored device probes: core every {device_poll_sec}s, AP/server every 30s, clients every 60s",
        flush=True,
    )
    print("=======================================================", flush=True)


def _tls_settings() -> tuple[str, str, int] | None:
    """(cert, key, port) when an HTTPS certificate is configured and present, else None."""
    cert = os.environ.get("PULSE_TLS_CERT", "").strip()
    key = os.environ.get("PULSE_TLS_KEY", "").strip()
    if not cert or not key:
        return None
    if not (os.path.isfile(cert) and os.path.isfile(key)):
        print(f"[Vertex Sentry] HTTPS disabled: certificate or key not found ({cert}).", flush=True)
        return None
    return cert, key, int(os.environ.get("PULSE_TLS_PORT", "3443"))


def run_server(port: int = PORT) -> None:
    import django

    mon = _active_monitor()
    bind_host = os.environ.get("PULSE_BIND_HOST", "127.0.0.1")
    tls = _tls_settings()
    tls_host = bind_host
    if tls:
        # With HTTPS on, plain HTTP is for this PC only (local sensors and device controls).
        bind_host = "127.0.0.1"
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "pulse_monitor.django_settings")
    django.setup()
    call_command("migrate", interactive=False, verbosity=0)
    sensor_token(initialize=True)

    use_asgi = os.environ.get("PULSE_FORCE_WSGI") != "1"
    uvicorn_mod = None
    if use_asgi:
        try:
            import uvicorn as _uvicorn

            uvicorn_mod = _uvicorn
        except ImportError:
            use_asgi = False

    if use_asgi and uvicorn_mod is not None:
        from .asgi import build_asgi_application

        try:
            bound_sock = _bind_exclusive_socket(bind_host, port)
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE and getattr(exc, "winerror", None) != 10048:
                raise
            print(f"[Vertex Sentry] Port {port} is already in use.", flush=True)
            _open_dashboard(port)
            return
        actual_port = int(bound_sock.getsockname()[1])
        listen_socks = [bound_sock]
        # Listening on all IPv4 addresses still leaves ::1 closed, so add it in both cases.
        if bind_host in {"127.0.0.1", "0.0.0.0"}:
            v6_sock = _bind_ipv6_loopback(actual_port)
            if v6_sock is not None:
                listen_socks.append(v6_sock)
        asgi_app = build_asgi_application()
        uv_config = uvicorn_mod.Config(
            app=asgi_app,
            host=bind_host,
            port=actual_port,
            ws="websockets-sansio",
            log_level="warning",
            access_log=False,
        )
        uv_server = uvicorn_mod.Server(uv_config)
        tls_server = None
        tls_sock = None
        if tls:
            tls_cert, tls_key, tls_port = tls
            tls_sock = _bind_exclusive_socket(tls_host, tls_port)
            tls_server = uvicorn_mod.Server(
                uvicorn_mod.Config(
                    app=asgi_app,
                    host=tls_host,
                    port=tls_port,
                    ws="websockets-sansio",
                    log_level="warning",
                    access_log=False,
                    lifespan="off",
                    ssl_certfile=tls_cert,
                    ssl_keyfile=tls_key,
                )
            )

        with ExitStack() as cleanup:
            for listen_sock in listen_socks:
                cleanup.callback(listen_sock.close)
            if tls_server is not None and tls_sock is not None:
                cleanup.callback(tls_sock.close)
                tls_thread = threading.Thread(
                    target=tls_server.run, kwargs={"sockets": [tls_sock]}, daemon=True, name="https-listener"
                )
                tls_thread.start()
                cleanup.callback(tls_thread.join, timeout=3.0)
                cleanup.callback(setattr, tls_server, "should_exit", True)
                print(f"  HTTPS listener: {tls_host}:{tls[2]} (office access)", flush=True)
            _print_startup_banner(
                bind_host, actual_port, mon.device_probe_interval({"type": "gateway"}), asgi_ws=True
            )
            try:
                cleanup.callback(mon.stop)
                mon.start()
                if sys.platform == "win32" and os.environ.get("PULSE_HOST_GAME_SENSOR") != "0":
                    os.environ.setdefault("PULSE_ENABLE_DNS_FORWARDING", "1")
                    from host_game_sensor import HostGameSensor

                    api_host = "127.0.0.1" if bind_host in {"", "0.0.0.0"} else bind_host
                    sensor = HostGameSensor(
                        upstream_dns=mon.config.get("router", {}).get("ip") or "192.168.0.1",
                        api_url=f"http://{api_host}:{actual_port}/api/gaming/detect",
                        detect_processes=False,
                        direct_monitor=mon,
                    )
                    sensor_thread = threading.Thread(
                        target=sensor.serve_forever, daemon=True, name="host-game-sensor"
                    )
                    sensor_thread.start()
                    cleanup.callback(sensor_thread.join, timeout=3.0)
                    cleanup.callback(sensor.stop)
                opener = threading.Timer(1.0, _open_dashboard, args=(actual_port,))
                opener.daemon = True
                opener.start()
                cleanup.callback(opener.cancel)
                uv_server.run(sockets=listen_socks)
            except KeyboardInterrupt:
                print("\nStopping Vertex Sentry...", flush=True)
        return

    application = get_wsgi_application()
    try:
        server = DashboardServer((bind_host, port), DashboardTransport)
    except OSError as exc:
        if exc.errno != errno.EADDRINUSE and getattr(exc, "winerror", None) != 10048:
            raise
        print(f"[Vertex Sentry] Port {port} is already in use.", flush=True)
        _open_dashboard(port)
        return

    with ExitStack() as cleanup:
        cleanup.callback(server.server_close)
        server.set_app(application)
        port = server.server_port
        _print_startup_banner(bind_host, port, mon.device_probe_interval({"type": "gateway"}))
        try:
            cleanup.callback(mon.stop)
            mon.start()
            if sys.platform == "win32" and os.environ.get("PULSE_HOST_GAME_SENSOR") != "0":
                os.environ.setdefault("PULSE_ENABLE_DNS_FORWARDING", "1")
                from host_game_sensor import HostGameSensor

                api_host = "127.0.0.1" if bind_host in {"", "0.0.0.0"} else bind_host
                sensor = HostGameSensor(
                    upstream_dns=mon.config.get("router", {}).get("ip") or "192.168.0.1",
                    api_url=f"http://{api_host}:{port}/api/gaming/detect",
                    detect_processes=False,
                    direct_monitor=mon,
                )
                sensor_thread = threading.Thread(
                    target=sensor.serve_forever, daemon=True, name="host-game-sensor"
                )
                sensor_thread.start()
                cleanup.callback(sensor_thread.join, timeout=3.0)
                cleanup.callback(sensor.stop)
            opener = threading.Timer(1.0, _open_dashboard, args=(port,))
            opener.daemon = True
            opener.start()
            cleanup.callback(opener.cancel)
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopping Vertex Sentry...", flush=True)
