"""Windows process and browser-tab inspection helpers using Win32 Toolhelp32 and User32 APIs."""

from __future__ import annotations

import os
import re
import sys

from .signatures import DNS_CACHE_HINT_METHODS, PORT_HINT_METHODS

if os.name == "nt":
    import ctypes
    import winreg
    from ctypes import wintypes

    class _ProcessEntry(ctypes.Structure):
        # PROCESSENTRY32W from tlhelp32.h.
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
    _kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    for _process_iterator in (_kernel32.Process32FirstW, _kernel32.Process32NextW):
        _process_iterator.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ProcessEntry))
        _process_iterator.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.ProcessIdToSessionId.argtypes = (wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))
    _kernel32.ProcessIdToSessionId.restype = wintypes.BOOL


HOST_PROCESS_DETECTION = "Windows game process"
MANAGED_PROCESS_DETECTION = "Managed Windows game process"
ANDROID_APP_DETECTION = "Android foreground app"


def _game_hint_type(method: str) -> str | None:
    if method in {"Real-Time LAN Broadcast Listener", "Wireshark LAN Broadcast"}:
        return "lan_discovery"
    if method in PORT_HINT_METHODS:
        return "port"
    if method in DNS_CACHE_HINT_METHODS:
        return "dns_cache"
    if method.startswith(("Wireshark File (", "Wireshark Capture (")):
        return "capture_file"
    return None


def list_windows_processes(*, current_session_only: bool = False) -> list[str] | None:
    """Return a successful process snapshot, or None if Windows could not enumerate it."""
    if sys.platform != "win32":
        return None
    session_id = wintypes.DWORD()
    process_session = wintypes.DWORD()
    if current_session_only and not _kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session_id)):
        return None
    snapshot = _kernel32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
    if snapshot == ctypes.c_void_p(-1).value:
        return None
    entry = _ProcessEntry()
    entry.dwSize = ctypes.sizeof(entry)
    names = []
    try:
        found = _kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while found:
            if not current_session_only or (
                _kernel32.ProcessIdToSessionId(entry.th32ProcessID, ctypes.byref(process_session))
                and process_session.value == session_id.value
            ):
                names.append(entry.szExeFile)
            found = _kernel32.Process32NextW(snapshot, ctypes.byref(entry))
        return names if ctypes.get_last_error() == 18 else None  # ERROR_NO_MORE_FILES
    finally:
        _kernel32.CloseHandle(snapshot)


_BROWSER_SUFFIX_RE = re.compile(
    r"\s*[-—]\s*(?:Google Chrome|Microsoft\u200b?\s*Edge|Brave|Mozilla Firefox|Opera|Vivaldi)(?:\s*[-—].*)?$",
    re.I,
)
_FB_PAGE_PREFIX_RE = re.compile(r"^(?:\(\d+\+?\)\s*)?", re.I)
_FB_TITLE_EXCLUDE_TOKENS = (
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


def match_facebook_browser_title(window_title: str) -> str:
    """Return clean Facebook page title if window_title is an active Facebook browser tab (never Messenger/Sentry)."""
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
        low in {"facebook", "log into facebook", "facebook - log in or sign up", "facebook – log in or sign up"}
        or low.endswith(" | facebook")
        or low.startswith(("facebook | ", "facebook watch", "facebook reels", "facebook marketplace", "facebook gaming"))
    ):
        return page[:80]
    return ""


def list_facebook_browser_windows() -> list[str]:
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
                    matched = match_facebook_browser_title(buf.value)
                    if matched and matched not in found:
                        found.append(matched)
            return True

        user32.EnumWindows(enum_proc_type(_cb), 0)
        return found
    except Exception:
        return []


def host_game_processes(ip: str, processes: list[str]) -> dict[tuple[str, str], dict]:
    open_games = {}
    from .game_detector import GameDetectorMixin

    for name in processes:
        game = GameDetectorMixin._match_game_signature(process=name)
        if game is not None:
            open_games.setdefault((ip, game["id"]), {
                "ip": ip,
                "gameId": game["id"],
                "process": name,
                "matchedIndicator": f"Process {name}",
                "detectionMethod": HOST_PROCESS_DETECTION,
            })
    return open_games
