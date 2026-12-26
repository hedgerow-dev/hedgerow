"""Best-effort desktop notifications for blocked package and model events."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import threading
import time

_LOCK = threading.Lock()
_LAST_SENT: dict[tuple[str, str], float] = {}
_MAX_CACHE_KEYS = 256
_TIMEOUT_SECONDS = 5.0
_FALSEY_VALUES = frozenset({"", "0", "false", "no", "off"})

_MACOS_SCRIPT = (
    "on run argv\n  display notification (item 2 of argv) with title (item 1 of argv)\nend run"
)

_WINDOWS_SCRIPT = (
    "$ErrorActionPreference = 'Stop'; "
    "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, "
    "ContentType = WindowsRuntime] > $null; "
    "$t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
    "[Windows.UI.Notifications.ToastTemplateType]::ToastText02); "
    "$nodes = $t.GetElementsByTagName('text'); "
    "$null = $nodes.Item(0).AppendChild($t.CreateTextNode($env:HEDGEROW_NOTIFY_TITLE)); "
    "$null = $nodes.Item(1).AppendChild($t.CreateTextNode($env:HEDGEROW_NOTIFY_BODY)); "
    "$toast = [Windows.UI.Notifications.ToastNotification]::new($t); "
    "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("
    "'Hedgerow').Show($toast)"
)


def _is_truthy(raw: str | None) -> bool:
    if raw is None:
        return False
    return raw.strip().lower() not in _FALSEY_VALUES


def _suppressed() -> bool:
    return _is_truthy(os.environ.get("HEDGEROW_NO_NOTIFY")) or _is_truthy(os.environ.get("CI"))


def reset_rate_limit() -> None:
    """Clear rate-limit history (intended for tests)."""
    with _LOCK:
        _LAST_SENT.clear()


def _check_and_mark(key: tuple[str, str], cooldown_seconds: float) -> bool:
    if cooldown_seconds <= 0:
        return True
    now = time.monotonic()
    with _LOCK:
        if len(_LAST_SENT) >= _MAX_CACHE_KEYS:
            cutoff = now - cooldown_seconds
            stale = [k for k, ts in _LAST_SENT.items() if ts <= cutoff]
            for k in stale:
                _LAST_SENT.pop(k, None)
            if len(_LAST_SENT) >= _MAX_CACHE_KEYS:
                oldest_key = min(_LAST_SENT, key=_LAST_SENT.get)  # type: ignore[arg-type]
                _LAST_SENT.pop(oldest_key, None)
        last = _LAST_SENT.get(key)
        if last is not None and (now - last) < cooldown_seconds:
            return False
        _LAST_SENT[key] = now
        return True


def _sanitize_text(text: str) -> str:
    return text.replace("\x00", "")


def notify_block(title: str, body: str, *, cooldown_seconds: float = 10.0) -> bool:
    """Send a best-effort desktop notification when Hedgerow blocks an artifact.

    Returns True if the notification command succeeded, False otherwise. Never raises.
    """
    try:
        if _suppressed():
            return False

        clean_title = _sanitize_text(str(title))
        clean_body = _sanitize_text(str(body))
        system = platform.system()

        cmd: list[str]
        env: dict[str, str] | None = None

        if system == "Darwin":
            exe = shutil.which("osascript")
            if not exe:
                return False
            cmd = [exe, "-e", _MACOS_SCRIPT, "--", clean_title, clean_body]
        elif system == "Linux":
            exe = shutil.which("notify-send")
            if not exe:
                return False
            cmd = [exe, "--", clean_title, clean_body]
        elif system == "Windows":
            exe = shutil.which("powershell") or shutil.which("pwsh")
            if not exe:
                return False
            env = os.environ.copy()
            env["HEDGEROW_NOTIFY_TITLE"] = clean_title
            env["HEDGEROW_NOTIFY_BODY"] = clean_body
            cmd = [exe, "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_SCRIPT]
        else:
            return False

        if not _check_and_mark((clean_title, clean_body), cooldown_seconds):
            return False

        result = subprocess.run(  # noqa: S603
            cmd,
            shell=False,
            env=env,
            capture_output=True,
            text=True,
            timeout=_TIMEOUT_SECONDS,
            check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError, ValueError, RuntimeError):
        return False
