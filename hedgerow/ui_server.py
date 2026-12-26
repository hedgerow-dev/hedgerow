"""Loopback-only localhost web dashboard server for hedgerow ui."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import http.cookies
import importlib.resources
import ipaddress
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from buckthorn import hook as bkt_hook
from buckthorn import osv as bkt_osv
from buckthorn import scan as bkt_scan
from buckthorn.findings import COVERAGE_RULE_IDS
from hayward.findings import is_coverage_gap
from hayward.scanner import ModelFileScanner

from hedgerow.agent_scan import (
    AgentScanError,
    agent_hook_status,
    install_agent_hook,
    uninstall_agent_hook,
)
from hedgerow.allow import (
    DEFAULT_ALLOWLIST_NAME,
    add_ack_entry,
    add_allow_entry,
    list_entries,
    parse_expires,
    remove_entries,
)
from hedgerow.audit import AuditError, audit_repo, render_sarif
from hedgerow.config import (
    ConfigError,
    HedgerowConfig,
    config_dir,
    load_config,
    read_audit_events,
    read_regular_file_bytes,
    state_dir,
    update_user_config,
)
from hedgerow.daemon import (
    _bypass_vars,
    _state_nonce,
    cache_clear,
    cache_status,
    collect_shell_status,
    collect_status,
    daemon_down,
    daemon_pause,
    daemon_resume,
    daemon_state_path,
    daemon_up,
    query_health,
    read_daemon_state,
    run_doctor,
    shell_install,
)
from hedgerow.host_audit import audit_host
from hedgerow.service import service_restart_if_active

MAX_JSON_BODY_BYTES = 64 * 1024
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_DAEMON_RESPONSE_BYTES = 64 * 1024
MAX_SESSIONS = 16
REQUEST_TIMEOUT_SECONDS = 15.0
UPLOAD_READ_TIMEOUT_S = 30.0
DEFAULT_BOOTSTRAP_TTL_SECONDS: float | None = None
CONCURRENCY_LIMIT = 8
UPLOAD_CONCURRENCY_LIMIT = 2
SESSION_COOKIE_NAME = "hedgerow_ui_session"
_CAPTURE_HOOK_LOCK = threading.Lock()

_ALLOWED_FETCH_SITES = frozenset({"", "same-origin", "none"})
_STATIC_ASSETS: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
_HTML_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)
_PACKAGE_SUFFIXES = (
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".whl",
    ".tgz",
    ".tar",
    ".zip",
    ".nupkg",
    ".vsix",
)
_MODEL_SUFFIXES = (
    ".safetensors",
    ".pickle",
    ".joblib",
    ".keras",
    ".tflite",
    ".skops",
    ".ckpt",
    ".gguf",
    ".hdf5",
    ".onnx",
    ".pmml",
    ".pkl",
    ".ptl",
    ".pth",
    ".bin",
    ".npy",
    ".npz",
    ".mar",
    ".nemo",
    ".pt",
    ".h5",
    ".pb",
    ".th",
    ".7z",
)
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_VALID_SHELLS = frozenset({"zsh", "bash", "fish", "powershell", "claude-code", "antigravity"})
_WINDOWS_RESERVED_STEMS = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def _match_artifact_suffix(filename: str) -> tuple[str | None, bool]:
    lower = filename.lower()
    for sfx in _PACKAGE_SUFFIXES:
        if lower.endswith(sfx):
            return sfx, True
    for sfx in _MODEL_SUFFIXES:
        if lower.endswith(sfx):
            return sfx, False
    return None, False


def validate_loopback_host(host: str) -> str:
    """Allow only literal 127.0.0.1 or ::1 loopback addresses."""
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(
            f"hedgerow ui binds loopback only (127.0.0.1 or ::1), got {host!r}"
        ) from exc
    if addr.compressed not in ("127.0.0.1", "::1"):
        raise ValueError(f"hedgerow ui binds loopback only (127.0.0.1 or ::1), got {host!r}")
    return addr.compressed


def _format_url_host(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _sanitize_filename(raw: str | None) -> str:
    if not raw:
        return "upload.bin"
    normalized = raw.replace("\\", "/").replace(":", "_")
    name = Path(normalized).name
    name = _CONTROL_CHARS_RE.sub("", name).rstrip(" .").strip()
    if not name or name in (".", ".."):
        return "upload.bin"
    matched_sfx, _is_pkg = _match_artifact_suffix(name)
    if matched_sfx:
        suffix_part = name[-len(matched_sfx) :]
        stem_part = name[: -len(matched_sfx)]
    else:
        p = Path(name)
        suffix_part = p.suffix
        stem_part = p.stem if suffix_part else name
    first_label = stem_part.split(".", 1)[0].rstrip(" ")
    if first_label.upper() in _WINDOWS_RESERVED_STEMS:
        stem_part = f"_{stem_part}"
    if len(stem_part) + len(suffix_part) > 200:
        max_stem = max(1, 200 - len(suffix_part))
        stem_part = stem_part[:max_stem].rstrip(" .") or "upload"
    result = f"{stem_part}{suffix_part}"
    if not result or result in (".", ".."):
        return "upload.bin"
    return result


def _severity_str(raw: Any) -> str:
    val = getattr(raw, "value", raw)
    text = str(val).lower()
    return text if text in _SEVERITY_ORDER else "info"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def _loopback_no_redirect_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


def _read_daemon_state_secure(path: Path | None = None) -> dict[str, Any] | None:
    target = path or daemon_state_path()
    try:
        raw = read_regular_file_bytes(target, "daemon state", MAX_DAEMON_RESPONSE_BYTES)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except (ConfigError, OSError, ValueError):
        return None


def _strip_secret_value(obj: Any, secret: str) -> Any:
    if not secret:
        return obj
    if isinstance(obj, str):
        return "[redacted]" if secret in obj else obj
    if isinstance(obj, list):
        return [_strip_secret_value(item, secret) for item in obj]
    if isinstance(obj, dict):
        return {
            str(k): _strip_secret_value(v, secret)
            for k, v in obj.items()
            if str(k).lower() != "nonce"
        }
    return obj


def _fetch_daemon_events(since: int) -> tuple[int, list[dict[str, Any]], str]:
    st = _read_daemon_state_secure()
    if not st:
        return 0, [], ""
    nonce = _state_nonce(st) or ""
    raw_url = str(st.get("url", ""))
    parsed = urllib.parse.urlparse(raw_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "http" or host not in ("127.0.0.1", "localhost", "::1"):
        return 0, [], nonce
    try:
        port = parsed.port
    except ValueError:
        return 0, [], nonce
    if port is None or port < 1 or port > 65535:
        return 0, [], nonce
    target_host = "[::1]" if host == "::1" else "127.0.0.1"
    seq = max(0, since)
    events_url = f"http://{target_host}:{port}/events?since={seq}"
    headers = {"X-Hedgerow-Nonce": nonce} if nonce else {}
    req = urllib.request.Request(events_url, headers=headers, method="GET")  # noqa: S310
    try:
        with _loopback_no_redirect_opener().open(req, timeout=1.5) as resp:
            if resp.status != 200:
                return 0, [], nonce
            if resp.headers.get("X-Hedgerow-Proxy") != "active":
                return 0, [], nonce
            if nonce:
                resp_nonce = resp.headers.get("X-Hedgerow-Nonce") or ""
                if not hmac.compare_digest(resp_nonce.encode("utf-8"), nonce.encode("utf-8")):
                    return 0, [], nonce
            raw = resp.read(MAX_DAEMON_RESPONSE_BYTES + 1)
            if len(raw) > MAX_DAEMON_RESPONSE_BYTES:
                return 0, [], nonce
            payload = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, urllib.error.URLError):
        return 0, [], nonce
    if not isinstance(payload, dict):
        return 0, [], nonce
    latest = payload.get("latest_seq")
    latest_seq = int(latest) if isinstance(latest, int) and not isinstance(latest, bool) else 0
    raw_events = payload.get("events")
    events = [e for e in raw_events if isinstance(e, dict)] if isinstance(raw_events, list) else []
    sanitized = _strip_secret_value(events, nonce)
    return latest_seq, sanitized, nonce


def _serialize_hayward_finding(finding: Any) -> dict[str, Any]:
    return {
        "rule_id": str(finding.rule_id),
        "severity": _severity_str(finding.severity),
        "message": str(finding.message),
        "member": getattr(finding, "file_path", None) or "",
        "coverage_gap": bool(is_coverage_gap(finding)),
    }


def _serialize_buckthorn_finding(finding: Any) -> dict[str, Any]:
    rule_id = str(finding.rule_id)
    return {
        "rule_id": rule_id,
        "severity": _severity_str(finding.severity),
        "message": str(finding.message),
        "member": getattr(finding, "file_path", None) or "",
        "coverage_gap": rule_id in COVERAGE_RULE_IDS,
    }


def _scrub_temp_path(text: str, tmp_dir: str, display_name: str) -> str:
    if not tmp_dir or tmp_dir not in text:
        return text
    prefix = tmp_dir.rstrip(os.sep) + os.sep
    return text.replace(prefix, "").replace(tmp_dir, display_name)


def _scan_uploaded_file(
    target: Path,
    filename: str,
    sha256_hex: str,
    size_bytes: int,
    *,
    is_package: bool,
    tmp_dir: str,
) -> tuple[int, dict[str, Any]]:
    try:
        if is_package:
            scanner_name = "buckthorn"
            findings = bkt_scan.scan_artifact(target, data=None)
            rules = [_serialize_buckthorn_finding(f) for f in findings]
        else:
            scanner_name = "hayward"
            scanner = ModelFileScanner()
            scanner.report_unparsed_pickles = True
            findings = scanner.scan_file(target)
            rules = [_serialize_hayward_finding(f) for f in findings]
    except Exception:  # noqa: BLE001
        return 500, {"error": "scan failed"}

    for r in rules:
        r["message"] = _scrub_temp_path(r["message"], tmp_dir, filename)
        r["member"] = _scrub_temp_path(r["member"], tmp_dir, filename)

    rules.sort(key=lambda r: (_SEVERITY_ORDER.get(r["severity"], 9), r["rule_id"], r["member"]))
    has_flag = any(not r["coverage_gap"] for r in rules)
    has_gap = any(r["coverage_gap"] for r in rules)
    if has_flag:
        verdict = "flagged"
    elif has_gap:
        verdict = "not_verified"
    else:
        verdict = "clean"

    return 200, {
        "filename": filename,
        "sha256": sha256_hex,
        "size_bytes": size_bytes,
        "scanner": scanner_name,
        "verdict": verdict,
        "rules": rules,
    }


def _scan_uploaded_bytes(filename: str, data: bytes) -> tuple[int, dict[str, Any]]:
    matched_sfx, is_package = _match_artifact_suffix(filename)
    if matched_sfx is None:
        return 400, {"error": f"unsupported file extension for {filename}"}

    sha256_hex = hashlib.sha256(data).hexdigest()
    tmp_dir = tempfile.mkdtemp(prefix="hedgerow-ui-scan-")
    try:
        os.chmod(tmp_dir, 0o700)
        target = Path(tmp_dir) / f"artifact{matched_sfx}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fd = -1
                fh.write(data)
        finally:
            if fd >= 0:
                os.close(fd)
        return _scan_uploaded_file(
            target,
            filename,
            sha256_hex,
            len(data),
            is_package=is_package,
            tmp_dir=tmp_dir,
        )
    except Exception:  # noqa: BLE001
        return 500, {"error": "scan failed"}
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _collect_ui_shells() -> dict[str, Any]:
    data = collect_shell_status()
    targets = list(data.get("targets") or [])
    seen_ids = {str(t.get("id") or "") for t in targets}
    if "antigravity" not in seen_ids:
        hooks = agent_hook_status()
        info = hooks.get("antigravity") or {}
        installed = bool(info.get("installed"))
        err = info.get("error")
        if err:
            status = "unavailable"
            detail = str(err)
        elif installed:
            status = "connected"
            detail = "hedgerow agent hook installed"
        else:
            status = "not_connected"
            detail = "hook not installed"
        targets.append(
            {
                "id": "antigravity",
                "name": "Antigravity",
                "kind": "agent",
                "status": status,
                "path": str(info.get("path") or ""),
                "detail": detail,
            }
        )
    return {"targets": targets, "bypass_env": _bypass_vars(os.environ)}


def _claude_settings_path() -> Path:
    return Path.home() / ".claude" / "settings.json"


def _run_capture_hook(action: str, *, dry_run: bool) -> tuple[int, str]:
    import io

    path = _claude_settings_path()
    buf_out = io.StringIO()
    buf_err = io.StringIO()
    with (
        _CAPTURE_HOOK_LOCK,
        contextlib.redirect_stdout(buf_out),
        contextlib.redirect_stderr(buf_err),
    ):
        try:
            if action == "uninstall":
                rc = bkt_hook.uninstall(path, dry_run=dry_run)
            else:
                rc = bkt_hook.install(path, mode=None, force=False, dry_run=dry_run)
        except Exception as exc:  # noqa: BLE001
            return 2, str(exc)
    text = (buf_out.getvalue() + buf_err.getvalue()).strip()
    return rc, text


def _load_static_bytes(asset_name: str) -> bytes:
    pkg = importlib.resources.files("hedgerow.ui")
    return pkg.joinpath(asset_name).read_bytes()


def _parse_int_query(query: dict[str, list[str]], name: str, default: int, *, low: int = 0) -> int:
    raw = (query.get(name) or [str(default)])[0]
    try:
        val = int(raw)
    except ValueError:
        return default
    return max(low, val)


def _validate_nonempty_str(body: dict[str, Any], key: str) -> str:
    val = body.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{key} must be a non-empty string")
    return val.strip()


def _validate_optional_str(body: dict[str, Any], key: str) -> str | None:
    val = body.get(key)
    if val is None or val == "":
        return None
    if not isinstance(val, str):
        raise ValueError(f"{key} must be a string")
    cleaned = val.strip()
    return cleaned or None


def _restart_daemon_if_running(
    ui_state: UIServerState, cfg: HedgerowConfig
) -> tuple[bool, str | None]:
    with ui_state.daemon_lock:
        st = read_daemon_state()
        if st is None:
            return False, None
        url = str(st.get("url") or "")
        if not url or query_health(url, nonce=_state_nonce(st)) is None:
            return False, None
        handled, svc_rc, svc_msg = service_restart_if_active()
        if handled:
            return svc_rc == 0, None if svc_rc == 0 else svc_msg
        parsed = urllib.parse.urlparse(url)
        bind_host = parsed.hostname
        try:
            bind_port = parsed.port
        except ValueError:
            bind_port = None
        stop_rc, stop_msg = daemon_down()
        if stop_rc != 0:
            return False, f"failed to stop daemon: {stop_msg}"
        explicit = cfg.source if cfg.source is not None else None
        rc, msg = daemon_up(cfg, host=bind_host, port=bind_port, explicit_config=explicit)
        if rc != 0:
            return False, msg
        return True, None


class UIServerState:
    """In-memory auth, configuration, and concurrency state for hedgerow ui."""

    def __init__(
        self,
        config: HedgerowConfig,
        *,
        host: str,
        explicit_config: Path | None = None,
        no_config: bool = False,
        bootstrap_ttl: float | None = DEFAULT_BOOTSTRAP_TTL_SECONDS,
        max_upload_bytes: int = MAX_UPLOAD_BYTES,
        concurrency_limit: int = CONCURRENCY_LIMIT,
    ) -> None:
        self.host = validate_loopback_host(host)
        self.url_host = _format_url_host(self.host)
        self.explicit_config = explicit_config
        self.no_config = no_config
        self._config = config
        self.max_upload_bytes = max_upload_bytes
        self.work_sem = threading.BoundedSemaphore(concurrency_limit)
        self.upload_sem = threading.BoundedSemaphore(UPLOAD_CONCURRENCY_LIMIT)
        self.host_audit_sem = threading.BoundedSemaphore(1)
        self.daemon_lock = threading.Lock()
        self._lock = threading.Lock()
        self._bootstrap_token = secrets.token_urlsafe(32)
        self._bootstrap_deadline = (
            time.monotonic() + bootstrap_ttl if bootstrap_ttl is not None else None
        )
        self._sessions: dict[str, str] = {}

    @property
    def bootstrap_token(self) -> str:
        return self._bootstrap_token

    def current_config(self) -> HedgerowConfig:
        try:
            return load_config(self.explicit_config, no_config=self.no_config)
        except ConfigError:
            return self._config

    def allowlist_path(self, cfg: HedgerowConfig) -> Path:
        return cfg.proxy.allowlist or (config_dir() / DEFAULT_ALLOWLIST_NAME)

    def exchange_bootstrap_token(self, presented: Any) -> tuple[str, str] | None:
        if not isinstance(presented, str) or not presented:
            return None
        with self._lock:
            if self._bootstrap_deadline is not None and time.monotonic() > self._bootstrap_deadline:
                return None
            ok = hmac.compare_digest(
                presented.encode("utf-8"),
                self._bootstrap_token.encode("utf-8"),
            )
            if not ok:
                return None
            session_id = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(24)
            if len(self._sessions) >= MAX_SESSIONS:
                oldest = next(iter(self._sessions))
                self._sessions.pop(oldest, None)
            self._sessions[session_id] = csrf_token
            return session_id, csrf_token

    def lookup_session(self, session_id: str | None) -> str | None:
        if not session_id:
            return None
        presented_bytes = session_id.encode("utf-8")
        matched_csrf: str | None = None
        with self._lock:
            for sid, csrf in self._sessions.items():
                if hmac.compare_digest(presented_bytes, sid.encode("utf-8")):
                    matched_csrf = csrf
        return matched_csrf

    def verify_csrf(self, session_csrf: str, presented: str | None) -> bool:
        if not presented:
            return False
        return hmac.compare_digest(
            presented.encode("utf-8"),
            session_csrf.encode("utf-8"),
        )


class QuietUIServer(ThreadingHTTPServer):
    """Threading loopback server with daemon threads and clean client disconnect handling."""

    daemon_threads = True
    allow_reuse_address = False

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        ui_state: UIServerState,
    ) -> None:
        self.ui_state = ui_state
        host = server_address[0]
        if ":" in host:
            import socket

            self.address_family = socket.AF_INET6
        super().__init__(server_address, handler_class)
        self.bound_port = int(self.server_address[1])
        self.bound_host_header = f"{ui_state.url_host}:{self.bound_port}".lower()
        self.bound_origin = f"http://{ui_state.url_host}:{self.bound_port}"

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, TimeoutError)):
            return
        super().handle_error(request, client_address)


class _UIRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = REQUEST_TIMEOUT_SECONDS
    server: QuietUIServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_common_headers(self, *, is_html: bool = False, is_api: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        if is_html:
            self.send_header("Content-Security-Policy", _HTML_CSP)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        is_html: bool = False,
        is_api: bool = False,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        try:
            self.send_response(status)
            self._send_common_headers(is_html=is_html, is_api=is_api)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if self.close_connection:
                self.send_header("Connection", "close")
            if extra_headers:
                for key, val in extra_headers:
                    self.send_header(key, val)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        secret_to_scrub: str = "",
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        cleaned = _strip_secret_value(payload, secret_to_scrub)
        body = json.dumps(cleaned).encode("utf-8")
        self._send_bytes(
            status,
            body,
            "application/json; charset=utf-8",
            is_api=True,
            extra_headers=extra_headers,
        )

    def _validate_host_header(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            return False
        raw = hosts[0].strip()
        if not raw:
            return False
        if any(ch in raw for ch in ("@", "/", "?", "#", " ", "\t")):
            return False
        return raw.lower() == self.server.bound_host_header

    def _validate_fetch_site(self) -> bool:
        sites = self.headers.get_all("Sec-Fetch-Site") or []
        if len(sites) > 1:
            return False
        if not sites:
            return True
        return sites[0].strip().lower() in _ALLOWED_FETCH_SITES

    def _validate_origin_if_present(self) -> bool:
        origins = self.headers.get_all("Origin") or []
        if len(origins) > 1:
            return False
        if not origins:
            return True
        return origins[0].strip() == self.server.bound_origin

    def _extract_session_cookie(self) -> str | None:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return None
        jar: http.cookies.SimpleCookie = http.cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except http.cookies.CookieError:
            return None
        morsel = jar.get(SESSION_COOKIE_NAME)
        return morsel.value if morsel is not None else None

    def _parse_content_length(self, max_bytes: int) -> tuple[int | None, int | None]:
        if self.headers.get_all("Transfer-Encoding"):
            self.close_connection = True
            return None, 400
        lengths = self.headers.get_all("Content-Length") or []
        if not lengths:
            return 0, None
        if len(lengths) > 1:
            self.close_connection = True
            return None, 400
        raw_len = lengths[0].strip()
        if not (raw_len.isascii() and raw_len.isdigit()):
            self.close_connection = True
            return None, 400
        length = int(raw_len)
        if length > max_bytes:
            self.close_connection = True
            return None, 413
        return length, None

    def _read_exact_bounded(self, max_bytes: int) -> tuple[bytes | None, int | None]:
        length, err_status = self._parse_content_length(max_bytes)
        if err_status is not None or length is None:
            return None, err_status or 400
        if length == 0:
            return b"", None
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            try:
                chunk = self.rfile.read(min(remaining, 65536))
            except (OSError, TimeoutError):
                self.close_connection = True
                return None, 400
            if not chunk:
                self.close_connection = True
                return None, 400
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks), None

    def _stream_upload_to_file(
        self, max_bytes: int, target: Path
    ) -> tuple[int, str | None, int | None]:
        length, err_status = self._parse_content_length(max_bytes)
        if err_status is not None or length is None:
            return 0, None, err_status or 400
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags, 0o600)
        hasher = hashlib.sha256()
        total = 0
        remaining = length
        deadline = time.monotonic() + UPLOAD_READ_TIMEOUT_S
        try:
            with os.fdopen(fd, "wb") as fh:
                fd = -1
                while remaining > 0:
                    if time.monotonic() > deadline:
                        self.close_connection = True
                        return 0, None, 408
                    try:
                        chunk = self.rfile.read(min(remaining, 65536))
                    except TimeoutError:
                        self.close_connection = True
                        return 0, None, 408
                    except OSError:
                        self.close_connection = True
                        return 0, None, 400
                    if not chunk:
                        self.close_connection = True
                        return 0, None, 400
                    total += len(chunk)
                    if total > max_bytes:
                        self.close_connection = True
                        return 0, None, 413
                    hasher.update(chunk)
                    fh.write(chunk)
                    remaining -= len(chunk)
        finally:
            if fd >= 0:
                os.close(fd)
        return total, hasher.hexdigest(), None

    def _read_json_body(self) -> tuple[dict[str, Any] | None, int | None, str | None]:
        raw, err_status = self._read_exact_bounded(MAX_JSON_BODY_BYTES)
        if err_status is not None or raw is None:
            msg = "request body too large" if err_status == 413 else "invalid request body"
            return None, err_status or 400, msg
        if not raw:
            return {}, None, None
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None, 400, "body must be valid JSON"
        if not isinstance(data, dict):
            return None, 400, "JSON body must be an object"
        return data, None, None

    def _require_auth_get(self) -> bool:
        session_id = self._extract_session_cookie()
        session_csrf = self.server.ui_state.lookup_session(session_id)
        if session_csrf is None:
            self._send_json(401, {"error": "authentication required"})
            return False
        if not self._validate_fetch_site():
            self._send_json(403, {"error": "cross-site request blocked"})
            return False
        presented_csrf = self.headers.get("X-CSRF-Token")
        if not self.server.ui_state.verify_csrf(session_csrf, presented_csrf):
            self._send_json(403, {"error": "invalid CSRF token"})
            return False
        return True

    def _require_auth_post(self) -> bool:
        session_id = self._extract_session_cookie()
        session_csrf = self.server.ui_state.lookup_session(session_id)
        if session_csrf is None:
            self._send_json(401, {"error": "authentication required"})
            return False
        if not self._validate_fetch_site():
            self._send_json(403, {"error": "cross-site request blocked"})
            return False
        if not self._validate_origin_if_present():
            self._send_json(403, {"error": "origin mismatch"})
            return False
        presented_csrf = self.headers.get("X-CSRF-Token")
        if not self.server.ui_state.verify_csrf(session_csrf, presented_csrf):
            self._send_json(403, {"error": "invalid CSRF token"})
            return False
        return True

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        if not self._validate_host_header():
            self._send_json(403, {"error": "invalid Host header"})
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path in _STATIC_ASSETS:
            asset_name, content_type = _STATIC_ASSETS[path]
            try:
                body = _load_static_bytes(asset_name)
            except OSError:
                self._send_json(500, {"error": "static asset missing"})
                return
            self._send_bytes(200, body, content_type, is_html=path in ("/", "/index.html"))
            return

        if not path.startswith("/api/"):
            self._send_json(404, {"error": "not found"})
            return

        if not self._require_auth_get():
            return

        ui_state = self.server.ui_state
        if path == "/api/status":
            cfg = ui_state.current_config()
            since = _parse_int_query(query, "since", 0, low=0)
            status_data = collect_status(cfg)
            latest_seq, events, nonce = _fetch_daemon_events(since)
            status_data["latest_seq"] = latest_seq
            status_data["events"] = events
            status_data["allowlist_path"] = str(ui_state.allowlist_path(cfg))
            self._send_json(200, status_data, secret_to_scrub=nonce)
            return

        if not ui_state.work_sem.acquire(blocking=False):
            self._send_json(503, {"error": "server busy, retry shortly"})
            return
        try:
            self._handle_gated_get(path, query)
        finally:
            ui_state.work_sem.release()

    def _handle_gated_get(self, path: str, query: dict[str, list[str]]) -> None:
        ui_state = self.server.ui_state
        cfg = ui_state.current_config()

        if path == "/api/log":
            limit = min(_parse_int_query(query, "limit", 100, low=1), 500)
            audit_path = cfg.effective_audit_log() or (state_dir() / "audit.jsonl")
            try:
                events = read_audit_events(audit_path, limit=limit)
            except ConfigError as exc:
                self._send_json(500, {"error": str(exc)})
                return
            self._send_json(200, {"path": str(audit_path), "events": events})
            return

        if path == "/api/allow":
            target = ui_state.allowlist_path(cfg)
            try:
                doc = list_entries(target)
            except ConfigError as exc:
                self._send_json(500, {"error": str(exc)})
                return
            self._send_json(200, {"path": str(target), **doc})
            return

        if path == "/api/config":
            self._send_json(200, cfg.to_dict())
            return

        if path == "/api/shells":
            self._send_json(200, _collect_ui_shells())
            return

        if path == "/api/cache":
            try:
                data = cache_status(cfg)
            except ConfigError as exc:
                self._send_json(500, {"error": str(exc)})
                return
            self._send_json(200, data)
            return

        if path == "/api/doctor":
            rc, checks = run_doctor(cfg)
            self._send_json(200, {"ok": rc == 0, "checks": checks})
            return

        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._validate_host_header():
            self._send_json(403, {"error": "invalid Host header"})
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/auth/session":
            if not self._validate_fetch_site():
                self._send_json(403, {"error": "cross-site request blocked"})
                return
            if not self._validate_origin_if_present():
                self._send_json(403, {"error": "origin mismatch"})
                return
            body, err_status, err_msg = self._read_json_body()
            if err_status is not None or body is None:
                self._send_json(err_status or 400, {"error": err_msg or "invalid body"})
                return
            creds = self.server.ui_state.exchange_bootstrap_token(body.get("token"))
            if creds is None:
                self._send_json(401, {"error": "invalid or expired bootstrap token"})
                return
            session_id, csrf_token = creds
            cookie = f"{SESSION_COOKIE_NAME}={session_id}; HttpOnly; SameSite=Strict; Path=/"
            self._send_json(
                200,
                {"ok": True, "csrf_token": csrf_token},
                extra_headers=[("Set-Cookie", cookie)],
            )
            return

        if not path.startswith("/api/"):
            self._send_json(404, {"error": "not found"})
            return

        if not self._require_auth_post():
            return

        ui_state = self.server.ui_state
        if path == "/api/scan-upload":
            if not ui_state.upload_sem.acquire(blocking=False):
                self._send_json(503, {"error": "upload queue busy, retry shortly"})
                return
            try:
                self._handle_scan_upload()
            finally:
                ui_state.upload_sem.release()
            return

        if path == "/api/audit-host":
            if not ui_state.host_audit_sem.acquire(blocking=False):
                self._send_json(503, {"error": "host audit already running, retry shortly"})
                return
            try:
                self._handle_audit_host()
            finally:
                ui_state.host_audit_sem.release()
            return

        if not ui_state.work_sem.acquire(blocking=False):
            self._send_json(503, {"error": "server busy, retry shortly"})
            return
        try:
            self._handle_gated_post(path)
        finally:
            ui_state.work_sem.release()

    def _handle_scan_upload(self) -> None:
        ui_state = self.server.ui_state
        length, err_status = self._parse_content_length(ui_state.max_upload_bytes)
        if err_status is not None or length is None:
            msg = (
                f"upload exceeds {ui_state.max_upload_bytes} bytes"
                if err_status == 413
                else "invalid upload body"
            )
            self._send_json(err_status or 400, {"error": msg})
            return
        filename = _sanitize_filename(self.headers.get("X-Hedgerow-Filename"))
        matched_sfx, is_package = _match_artifact_suffix(filename)
        if matched_sfx is None:
            self.close_connection = True
            self._send_json(400, {"error": f"unsupported file extension for {filename}"})
            return
        tmp_dir = tempfile.mkdtemp(prefix="hedgerow-ui-scan-")
        status = 500
        payload: dict[str, Any] = {"error": "scan failed"}
        try:
            os.chmod(tmp_dir, 0o700)
            target = Path(tmp_dir) / f"artifact{matched_sfx}"
            size_bytes, sha256_hex, stream_err = self._stream_upload_to_file(
                ui_state.max_upload_bytes, target
            )
            if stream_err is not None or sha256_hex is None:
                if stream_err == 413:
                    msg = f"upload exceeds {ui_state.max_upload_bytes} bytes"
                elif stream_err == 408:
                    msg = "upload timed out"
                else:
                    msg = "invalid upload body"
                status = stream_err or 400
                payload = {"error": msg}
            else:
                status, payload = _scan_uploaded_file(
                    target,
                    filename,
                    sha256_hex,
                    size_bytes,
                    is_package=is_package,
                    tmp_dir=tmp_dir,
                )
        except OSError:
            self.close_connection = True
            status = 500
            payload = {"error": "scan failed"}
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
        self._send_json(status, payload)

    def _handle_audit_host(self) -> None:
        ui_state = self.server.ui_state
        cfg = ui_state.current_config()
        body, err_status, err_msg = self._read_json_body()
        if err_status is not None or body is None:
            self._send_json(err_status or 400, {"error": err_msg or "invalid body"})
            return
        raw_offline = body.get("offline", True)
        if not isinstance(raw_offline, bool):
            self._send_json(400, {"error": "offline must be a boolean"})
            return
        allowlist_path = cfg.proxy.effective_allowlist(use_default=not cfg.no_config)
        try:
            report = audit_host(offline=raw_offline, allowlist_path=allowlist_path)
        except (AuditError, ConfigError, ValueError):
            self._send_json(400, {"error": "host audit failed due to invalid configuration"})
            return
        except OSError:
            self._send_json(500, {"error": "host audit failed"})
            return
        self._send_json(200, report)

    def _handle_gated_post(self, path: str) -> None:
        ui_state = self.server.ui_state
        cfg = ui_state.current_config()

        body, err_status, err_msg = self._read_json_body()
        if err_status is not None or body is None:
            self._send_json(err_status or 400, {"error": err_msg or "invalid body"})
            return

        if path == "/api/daemon/start":
            rc, msg = daemon_up(cfg, explicit_config=cfg.source)
            self._send_json(200 if rc == 0 else 500, {"ok": rc == 0, "message": msg})
            return

        if path == "/api/daemon/stop":
            rc, msg = daemon_down()
            self._send_json(200 if rc == 0 else 500, {"ok": rc == 0, "message": msg})
            return

        if path == "/api/daemon/pause":
            try:
                duration = _validate_nonempty_str(body, "duration")
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            rc, msg = daemon_pause(duration)
            status = 200 if rc == 0 else (400 if rc == 2 else 409)
            self._send_json(status, {"ok": rc == 0, "message": msg})
            return

        if path == "/api/daemon/resume":
            rc, msg = daemon_resume()
            self._send_json(200 if rc == 0 else 500, {"ok": rc == 0, "message": msg})
            return

        if path == "/api/osv/refresh":
            osv_dir = bkt_osv.default_dir()
            try:
                summary = bkt_osv.refresh(osv_dir, list(bkt_osv.ECOSYSTEMS.keys()), {})
            except (bkt_osv.SnapshotError, OSError, ValueError) as exc:
                rc, lines = bkt_osv.status_lines(osv_dir)
                self._send_json(
                    502,
                    {"ok": False, "error": str(exc), "status": "error", "lines": lines},
                )
                return
            rc, lines = bkt_osv.status_lines(osv_dir)
            status_val = "unknown"
            for line in lines:
                if line.startswith("status: "):
                    status_val = line.split("status: ", 1)[1].strip()
                    break
            self._send_json(
                200,
                {"ok": rc == 0, "status": status_val, "lines": lines, "summary": summary},
            )
            return

        if path == "/api/allow/add":
            target = ui_state.allowlist_path(cfg)
            try:
                rule = _validate_nonempty_str(body, "rule")
                package = _validate_nonempty_str(body, "package")
                reason = _validate_nonempty_str(body, "reason")
                version = _validate_optional_str(body, "version")
                ecosystem = _validate_optional_str(body, "ecosystem")
                file_val = _validate_optional_str(body, "file")
                expires_raw = _validate_optional_str(body, "expires_at") or _validate_optional_str(
                    body, "expires"
                )
                expires_at = parse_expires(expires_raw)
                if rule in COVERAGE_RULE_IDS:
                    raise ConfigError(
                        f"{rule} is a coverage gap and must use hash-pinned acknowledge_unverified"
                    )
                entry = add_allow_entry(
                    target,
                    rule=rule,
                    package=package,
                    reason=reason,
                    version=version,
                    ecosystem=ecosystem,
                    file=file_val,
                    expires_at=expires_at,
                )
            except (ValueError, OverflowError, ConfigError, OSError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            restarted, restart_error = _restart_daemon_if_running(ui_state, cfg)
            resp_payload: dict[str, Any] = {
                "ok": True,
                "entry": entry,
                "daemon_restarted": restarted,
            }
            if restart_error is not None:
                resp_payload["restart_error"] = restart_error
            self._send_json(200, resp_payload)
            return

        if path == "/api/allow/ack":
            target = ui_state.allowlist_path(cfg)
            try:
                rule = _validate_nonempty_str(body, "rule")
                package = _validate_nonempty_str(body, "package")
                version = _validate_nonempty_str(body, "version")
                sha256_val = _validate_nonempty_str(body, "sha256")
                reason = _validate_nonempty_str(body, "reason")
                expires_raw = _validate_optional_str(body, "expires_at") or _validate_optional_str(
                    body, "expires"
                )
                expires_at = parse_expires(expires_raw)
                entry = add_ack_entry(
                    target,
                    rule=rule,
                    package=package,
                    version=version,
                    sha256=sha256_val,
                    reason=reason,
                    expires_at=expires_at,
                )
            except (ValueError, OverflowError, ConfigError, OSError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            restarted, restart_error = _restart_daemon_if_running(ui_state, cfg)
            resp_payload = {"ok": True, "entry": entry, "daemon_restarted": restarted}
            if restart_error is not None:
                resp_payload["restart_error"] = restart_error
            self._send_json(200, resp_payload)
            return

        if path == "/api/allow/remove":
            target = ui_state.allowlist_path(cfg)
            try:
                rule = _validate_nonempty_str(body, "rule")
                package = _validate_nonempty_str(body, "package")
                version = _validate_optional_str(body, "version")
                sha256_val = _validate_optional_str(body, "sha256")
                removed = remove_entries(
                    target,
                    rule=rule,
                    package=package,
                    version=version,
                    sha256=sha256_val,
                )
            except (ValueError, ConfigError, OSError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            if removed:
                restarted, restart_error = _restart_daemon_if_running(ui_state, cfg)
            else:
                restarted, restart_error = False, None
            resp_payload = {"ok": True, "removed": removed, "daemon_restarted": restarted}
            if restart_error is not None:
                resp_payload["restart_error"] = restart_error
            self._send_json(200, resp_payload)
            return

        if path == "/api/config":
            if ui_state.no_config and ui_state.explicit_config is None:
                self._send_json(400, {"error": "cannot save config while running with --no-config"})
                return
            try:
                key = _validate_nonempty_str(body, "key")
                raw_val = body.get("value")
                if isinstance(raw_val, bool):
                    val_str = "true" if raw_val else "false"
                elif isinstance(raw_val, list):
                    items: list[str] = []
                    for item in raw_val:
                        if not isinstance(item, str):
                            raise ValueError("list values must contain only strings")
                        if "," in item:
                            raise ValueError("list values must not contain commas")
                        items.append(item)
                    val_str = ",".join(items)
                elif raw_val is None:
                    val_str = ""
                else:
                    val_str = str(raw_val)
                target, updated_cfg = update_user_config(
                    key, val_str, path=ui_state.explicit_config
                )
            except (ValueError, ConfigError, OSError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            restarted, restart_error = _restart_daemon_if_running(ui_state, updated_cfg)
            resp_payload = {
                "ok": True,
                "path": str(target),
                "config": updated_cfg.to_dict(),
                "daemon_restarted": restarted,
            }
            if restart_error is not None:
                resp_payload["restart_error"] = restart_error
            self._send_json(200, resp_payload)
            return

        if path == "/api/shells/preview":
            try:
                shell = _validate_nonempty_str(body, "shell")
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            if shell not in _VALID_SHELLS:
                self._send_json(400, {"error": f"unsupported shell: {shell}"})
                return
            raw_uninstall = body.get("uninstall", False)
            if not isinstance(raw_uninstall, bool):
                self._send_json(400, {"error": "uninstall must be a boolean"})
                return
            uninstall = raw_uninstall
            if shell == "claude-code":
                action = "uninstall" if uninstall else "install"
                rc, msg = _run_capture_hook(action, dry_run=True)
                self._send_json(
                    200 if rc in (0, 1) else 400,
                    {"ok": rc in (0, 1), "shell": shell, "diff": msg},
                )
                return
            if shell == "antigravity":
                try:
                    if uninstall:
                        res = uninstall_agent_hook(shell, dry_run=True)
                    else:
                        res = install_agent_hook(shell, dry_run=True)
                    diff = str(res.get("diff") or "") or json.dumps(res, indent=2)
                except (AgentScanError, ConfigError, OSError, ValueError) as exc:
                    self._send_json(400, {"ok": False, "shell": shell, "error": str(exc)})
                    return
                self._send_json(200, {"ok": True, "shell": shell, "diff": diff})
                return
            rc, diff = shell_install(shell, uninstall=uninstall, dry_run=True)
            self._send_json(200 if rc == 0 else 400, {"ok": rc == 0, "shell": shell, "diff": diff})
            return

        if path == "/api/shells/apply":
            try:
                shell = _validate_nonempty_str(body, "shell")
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            if shell not in _VALID_SHELLS:
                self._send_json(400, {"error": f"unsupported shell: {shell}"})
                return
            raw_uninstall = body.get("uninstall", False)
            if not isinstance(raw_uninstall, bool):
                self._send_json(400, {"error": "uninstall must be a boolean"})
                return
            uninstall = raw_uninstall
            if shell == "claude-code":
                action = "uninstall" if uninstall else "install"
                rc, msg = _run_capture_hook(action, dry_run=False)
                self._send_json(
                    200 if rc == 0 else 400,
                    {"ok": rc == 0, "shell": shell, "message": msg},
                )
                return
            if shell == "antigravity":
                try:
                    if uninstall:
                        res = uninstall_agent_hook(shell)
                        msg = f"removed {shell} hook from {res.get('path', '')}"
                    else:
                        res = install_agent_hook(shell, dry_run=False)
                        msg = f"installed {shell} hook in {res.get('path', '')}"
                except (AgentScanError, ConfigError, OSError, ValueError) as exc:
                    self._send_json(400, {"ok": False, "shell": shell, "error": str(exc)})
                    return
                self._send_json(200, {"ok": True, "shell": shell, "message": msg})
                return
            rc, msg = shell_install(shell, uninstall=uninstall, dry_run=False)
            self._send_json(
                200 if rc == 0 else 400,
                {"ok": rc == 0, "shell": shell, "message": msg},
            )
            return

        if path == "/api/audit":
            try:
                raw_path = _validate_nonempty_str(body, "path")
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            if "\x00" in raw_path:
                self._send_json(400, {"error": "invalid path"})
                return
            fmt = str(body.get("format") or "json").strip().lower()
            if fmt not in ("json", "sarif"):
                self._send_json(400, {"error": "format must be 'json' or 'sarif'"})
                return
            try:
                candidate = Path(raw_path).expanduser()
                if candidate.is_symlink():
                    self._send_json(400, {"error": "refusing symlink audit target"})
                    return
                resolved = candidate.resolve(strict=True)
                st = os.lstat(candidate)
            except (OSError, ValueError, RuntimeError) as exc:
                self._send_json(400, {"error": f"cannot access folder: {exc}"})
                return
            if not stat.S_ISDIR(st.st_mode):
                self._send_json(400, {"error": "audit target must be a directory"})
                return
            if resolved == resolved.parent or resolved == Path("/"):
                self._send_json(400, {"error": "refusing to audit filesystem root"})
                return
            raw_offline = body.get("offline", True)
            if not isinstance(raw_offline, bool):
                self._send_json(400, {"error": "offline must be a boolean"})
                return
            try:
                _rc, report = audit_repo(
                    resolved, HedgerowConfig(no_config=True), offline=raw_offline
                )
            except AuditError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            if fmt == "sarif":
                self._send_json(200, render_sarif(report))
            else:
                self._send_json(200, report)
            return

        if path == "/api/cache/clear":
            try:
                result = cache_clear(cfg)
            except ConfigError as exc:
                self._send_json(500, {"error": str(exc)})
                return
            self._send_json(200, {"ok": True, **result})
            return

        self._send_json(404, {"error": "not found"})


def create_ui_server(
    config: HedgerowConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    explicit_config: Path | None = None,
    no_config: bool = False,
    bootstrap_ttl: float | None = DEFAULT_BOOTSTRAP_TTL_SECONDS,
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
) -> tuple[QuietUIServer, UIServerState]:
    """Create a loopback-only UI server without starting its event loop."""
    safe_host = validate_loopback_host(host)
    if port < 0 or port > 65535:
        raise ValueError(f"port must be between 0 and 65535, got {port}")
    ui_state = UIServerState(
        config,
        host=safe_host,
        explicit_config=explicit_config,
        no_config=no_config,
        bootstrap_ttl=bootstrap_ttl,
        max_upload_bytes=max_upload_bytes,
    )
    server = QuietUIServer((safe_host, port), _UIRequestHandler, ui_state)
    return server, ui_state


def _open_browser_url(url: str) -> None:
    """Open the bootstrap URL in the default browser without crashing the server."""
    with contextlib.suppress(Exception):
        if sys.platform == "darwin":
            subprocess.Popen(  # noqa: S603
                ["/usr/bin/open", url],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
            )
        else:
            webbrowser.open(url, new=2)


def run_ui_server(
    config: HedgerowConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    open_browser: bool = True,
    explicit_config: Path | None = None,
    no_config: bool = False,
) -> int:
    """Start hedgerow ui in the foreground until Ctrl-C."""
    server, ui_state = create_ui_server(
        config,
        host=host,
        port=port,
        explicit_config=explicit_config,
        no_config=no_config,
    )
    base_url = f"http://{ui_state.url_host}:{server.bound_port}/"
    bootstrap_url = f"{base_url}#token={ui_state.bootstrap_token}"
    print(
        f"hedgerow ui ready on {ui_state.url_host}:{server.bound_port} (loopback only)",
        flush=True,
    )
    print(f"open: {bootstrap_url}", flush=True)
    timer: threading.Timer | None = None
    if open_browser:
        timer = threading.Timer(0.05, _open_browser_url, args=(bootstrap_url,))
        timer.daemon = True
        timer.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print(f"\nhedgerow ui stopped ({datetime.now(UTC).strftime('%H:%M:%S')} UTC)", flush=True)
    finally:
        if timer is not None:
            timer.cancel()
        server.server_close()
    return 0
