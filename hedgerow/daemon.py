"""Background daemon lifecycle, status, doctor checks, and shell integration."""

from __future__ import annotations

import contextlib
import dataclasses
import difflib
import hmac
import importlib.metadata
import importlib.util
import json
import math
import os
import pickle
import queue
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from buckthorn import cli as bkt_cli
from buckthorn import lock as bkt_lock
from buckthorn import osv as bkt_osv
from buckthorn import proxy as bkt_proxy

from hedgerow import __version__
from hedgerow.allow import filter_expired_entries
from hedgerow.config import (
    ConfigError,
    HedgerowConfig,
    append_audit_event,
    ensure_private_dir,
    load_config,
    read_audit_events,
    read_regular_file_bytes,
    state_dir,
    write_private_json,
    write_private_text,
)
from hedgerow.notify import notify_block

BYPASS_ENV_VARS = (
    "PIP_EXTRA_INDEX_URL",
    "UV_EXTRA_INDEX_URL",
    "PIP_FIND_LINKS",
    "UV_FIND_LINKS",
    "UV_INDEX",
    "NPM_CONFIG_REGISTRY",
    "NPM_CONFIG_USERCONFIG",
    "NPM_CONFIG_GLOBALCONFIG",
    "PNPM_CONFIG_REGISTRY",
    "PNPM_CONFIG_USERCONFIG",
    "PNPM_CONFIG_GLOBALCONFIG",
    "YARN_REGISTRY",
    "PIP_CONFIG_FILE",
    "UV_CONFIG_FILE",
    "UV_INDEX_URL",
    "PDM_CONFIG_FILE",
)
_NPM_PNPM_BYPASS_RE = re.compile(
    r"^(?:npm|pnpm)_config_.*(?:registry|:registry|userconfig|globalconfig)$",
    re.IGNORECASE,
)


def is_npm_pnpm_bypass_key(name: str) -> bool:
    """Return True if env var name is a case-insensitive/scoped npm or pnpm config override."""
    return bool(_NPM_PNPM_BYPASS_RE.fullmatch(name))


_MAX_PAUSE_SECONDS = 3650 * 86400  # 10 years
_PROXY_ENV_KEYS = (
    "PIP_INDEX_URL",
    "UV_DEFAULT_INDEX",
    "npm_config_registry",
    "BUN_CONFIG_REGISTRY",
    "YARN_REGISTRY",
    "HF_ENDPOINT",
)
_HOOK_TOOLS = (
    "pip",
    "pip3",
    "uv",
    "uvx",
    "pipx",
    "npm",
    "pnpm",
    "yarn",
    "npx",
    "bun",
    "bunx",
    "pnpx",
    "pdm",
    "hf",
    "huggingface-cli",
)
_FASTPATH_SUBCOMMANDS: dict[str, tuple[str, ...]] = {
    "pip": (
        "list",
        "show",
        "freeze",
        "check",
        "--version",
        "-V",
        "--help",
        "-h",
        "help",
        "debug",
        "hash",
        "config",
    ),
    "pip3": (
        "list",
        "show",
        "freeze",
        "check",
        "--version",
        "-V",
        "--help",
        "-h",
        "help",
        "debug",
        "hash",
        "config",
    ),
    "uv": ("--version", "-V", "--help", "-h", "help", "cache", "python", "version", "self"),
    "uvx": ("--version", "-V", "--help", "-h"),
    "pipx": ("--version", "-V", "--help", "-h"),
    "npm": (
        "ls",
        "list",
        "view",
        "info",
        "show",
        "outdated",
        "whoami",
        "config",
        "root",
        "prefix",
        "bin",
        "--version",
        "-v",
        "--help",
        "-h",
        "help",
    ),
    "pnpm": (
        "ls",
        "list",
        "view",
        "info",
        "outdated",
        "whoami",
        "--version",
        "-v",
        "--help",
        "-h",
        "help",
    ),
    "yarn": ("--version", "-v", "--help", "-h", "help"),
    "npx": ("--version", "-v", "-V", "--help", "-h"),
    "bun": ("--version", "-v", "--help", "-h", "help"),
    "bunx": ("--version", "-v", "-V", "--help", "-h"),
    "pnpx": ("--version", "-v", "-V", "--help", "-h"),
    "pdm": (
        "--version",
        "-V",
        "--help",
        "-h",
        "help",
        "list",
        "show",
        "info",
        "config",
        "use",
    ),
    "hf": ("--help", "-h", "help", "--version", "-V", "whoami", "env"),
    "huggingface-cli": ("--help", "-h", "help", "--version", "-V", "whoami", "env"),
}
_NON_BLOCKING_VERDICTS = frozenset({"", "clean", "cached"})
_EVENT_POLL_INTERVAL_SECONDS = 0.5
_MAX_HEALTH_BYTES = 64 * 1024
_MAX_SHELL_PROFILE_BYTES = 1024 * 1024
_UNTIL_RE = re.compile(r"^until\s+(\d{1,2}):(\d{2})$", re.IGNORECASE)
_HOOK_START = "# >>> hedgerow >>>"
_HOOK_END = "# <<< hedgerow <<<"
_HOOK_PROBE_PY = (
    "import hmac, json, os, stat, sys, urllib.parse, urllib.request\n"
    "from datetime import datetime, timezone\n"
    "fd = -1\n"
    "try:\n"
    "    p = sys.argv[1]\n"
    "    fd = os.open(p, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))\n"
    "    st = os.fstat(fd)\n"
    "    if not stat.S_ISREG(st.st_mode) or st.st_size > 65536:\n"
    "        raise SystemExit(0)\n"
    "    with os.fdopen(fd, 'rb') as fh:\n"
    "        fd = -1\n"
    "        raw = fh.read(65536)\n"
    "    d = json.loads(raw.decode('utf-8'))\n"
    "    pid = d.get('pid')\n"
    "    u = str(d.get('url', '')).rstrip('/')\n"
    "    parsed = urllib.parse.urlparse(u)\n"
    "    host = (parsed.hostname or '').lower()\n"
    "    if (\n"
    "        isinstance(pid, int) and not isinstance(pid, bool) and pid > 0\n"
    "        and parsed.scheme in ('http', 'https')\n"
    "        and host in ('127.0.0.1', 'localhost', '::1')\n"
    "    ):\n"
    "        if os.name == 'nt':\n"
    "            import ctypes\n"
    "            k = ctypes.windll.kernel32\n"
    "            k.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]\n"
    "            k.OpenProcess.restype = ctypes.c_void_p\n"
    "            k.GetExitCodeProcess.argtypes = [\n"
    "                ctypes.c_void_p,\n"
    "                ctypes.POINTER(ctypes.c_uint32),\n"
    "            ]\n"
    "            k.GetExitCodeProcess.restype = ctypes.c_int\n"
    "            k.CloseHandle.argtypes = [ctypes.c_void_p]\n"
    "            h = k.OpenProcess(0x1000, False, pid)\n"
    "            if not h:\n"
    "                if k.GetLastError() != 5:\n"
    "                    raise SystemExit(0)\n"
    "            else:\n"
    "                try:\n"
    "                    ec = ctypes.c_uint32(0)\n"
    "                    if not k.GetExitCodeProcess(h, ctypes.byref(ec)) or ec.value != 259:\n"
    "                        raise SystemExit(0)\n"
    "                finally:\n"
    "                    k.CloseHandle(h)\n"
    "        else:\n"
    "            os.kill(pid, 0)\n"
    "        ps = d.get('paused_until')\n"
    "        if isinstance(ps, str) and ps:\n"
    "            try:\n"
    "                dt = datetime.fromisoformat(ps.replace('Z', '+00:00'))\n"
    "                if dt.tzinfo is not None and dt > datetime.now(timezone.utc):\n"
    "                    print('PAUSED')\n"
    "                    raise SystemExit(0)\n"
    "            except ValueError:\n"
    "                pass\n"
    "        n = d.get('nonce')\n"
    "        hdrs = {'X-Hedgerow-Nonce': n} if isinstance(n, str) and n else {}\n"
    "        req = urllib.request.Request(u + '/healthz', headers=hdrs)\n"
    "        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
    "        with op.open(req, timeout=0.4) as r:\n"
    "            rn = r.headers.get('X-Hedgerow-Nonce') or ''\n"
    "            ok_hdr = r.headers.get('X-Hedgerow-Proxy') == 'active'\n"
    "            ok_n = (not hdrs) or hmac.compare_digest(\n"
    "                rn.encode('utf-8'), n.encode('utf-8')\n"
    "            )\n"
    "            if r.status == 200 and ok_hdr and ok_n:\n"
    "                print(u)\n"
    "except Exception:\n"
    "    pass\n"
    "finally:\n"
    "    if fd >= 0:\n"
    "        try:\n"
    "            os.close(fd)\n"
    "        except OSError:\n"
    "            pass\n"
)


def daemon_state_path() -> Path:
    return state_dir() / "daemon.json"


def daemon_log_path() -> Path:
    return state_dir() / "daemon.log"


def daemon_lock_path() -> Path:
    return state_dir() / "daemon.lock"


def _valid_pid(pid: Any) -> bool:
    return isinstance(pid, int) and not isinstance(pid, bool) and pid > 0


def resolve_osv_snapshot(
    osv_state: bkt_osv.State, *, quiet: bool = False
) -> bkt_osv.Snapshot | None:
    """Fail closed when OSV was required but unavailable; warn and keep stale snapshots."""
    if getattr(osv_state, "not_consulted", False):
        msg = getattr(osv_state, "message", "") or f"OSV snapshot unavailable ({osv_state.status})"
        raise ConfigError(msg)
    if osv_state.status == "stale" and not quiet:
        print(
            "hedgerow: warning: offline OSV malware snapshot is stale (run `hedgerow osv refresh`)",
            file=sys.stderr,
        )
    return osv_state.snapshot


def _proxy_supports_nonce() -> bool:
    return "auth_nonce" in {f.name for f in dataclasses.fields(bkt_proxy.ProxyConfig)}


def _state_nonce(data: Mapping[str, Any] | None) -> str | None:
    if not data:
        return None
    val = data.get("nonce")
    return val if isinstance(val, str) and val else None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _loopback_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


def query_health(url: str, timeout: float = 1.5, nonce: str | None = None) -> dict[str, Any] | None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    if not bkt_proxy.is_loopback(parsed.hostname):
        return None
    target = url.rstrip("/") + "/healthz"
    use_nonce = nonce if isinstance(nonce, str) and nonce else None
    headers = {"X-Hedgerow-Nonce": use_nonce} if use_nonce else {}
    req = urllib.request.Request(target, headers=headers, method="GET")  # noqa: S310
    try:
        with _loopback_opener().open(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            if resp.headers.get("X-Hedgerow-Proxy") != "active":
                return None
            if use_nonce and not hmac.compare_digest(
                (resp.headers.get("X-Hedgerow-Nonce") or "").encode("utf-8"),
                use_nonce.encode("utf-8"),
            ):
                return None
            raw = resp.read(_MAX_HEALTH_BYTES + 1)
            if len(raw) > _MAX_HEALTH_BYTES:
                return None
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else None
    except (OSError, ValueError, urllib.error.URLError):
        return None


def _pid_alive(pid: int) -> bool:
    if not _valid_pid(pid):
        return False
    if os.name == "nt":
        import ctypes

        k32 = ctypes.windll.kernel32
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        k32.GetExitCodeProcess.restype = ctypes.c_int
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = k32.OpenProcess(0x1000, False, pid)
        if not handle:
            return k32.GetLastError() == 5
        try:
            exit_code = ctypes.c_uint32(0)
            if not k32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == 259
        finally:
            k32.CloseHandle(handle)
    if hasattr(os, "waitpid") and hasattr(os, "WNOHANG"):
        try:
            waited_pid, _status = os.waitpid(pid, os.WNOHANG)
            if waited_pid == pid:
                return False
        except ChildProcessError:
            pass
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _read_raw_state(path: Path) -> dict[str, Any] | None:
    try:
        raw = read_regular_file_bytes(path, "daemon state", _MAX_HEALTH_BYTES)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except (ConfigError, OSError, ValueError):
        return None


def read_daemon_state(path: Path | None = None) -> dict[str, Any] | None:
    target = path or daemon_state_path()
    data = _read_raw_state(target)
    if data is None:
        return None
    pid = data.get("pid")
    if not _valid_pid(pid) or not _pid_alive(pid):
        return None
    return data


def build_proxy_config(
    config: HedgerowConfig,
    osv_snapshot: bkt_osv.Snapshot | None,
    *,
    auth_nonce: str = "",
) -> bkt_proxy.ProxyConfig:
    ps = config.proxy
    max_bytes = bkt_proxy.parse_byte_size(ps.max_bytes)
    cache_max_bytes = bkt_proxy.parse_byte_size(ps.cache_max_bytes)
    min_age_s = int(bkt_lock.parse_min_age(ps.min_age)) if ps.min_age else 0
    allow: list[dict[str, str]] = []
    ack: list[dict[str, str]] = []
    allowlist_path = ps.effective_allowlist(use_default=not config.no_config)
    if allowlist_path is not None:
        allow, ack = bkt_cli._load_allowlist_file(allowlist_path)
        allow = filter_expired_entries(allow)
        ack = filter_expired_entries(ack)
    kwargs: dict[str, Any] = {
        "pypi_upstream": ps.pypi_upstream,
        "npm_upstream": ps.npm_upstream,
        "hf_upstream": ps.hf_upstream,
        "max_bytes": max_bytes,
        "cache_dir": ps.effective_cache_dir(),
        "cache_max_bytes": cache_max_bytes,
        "min_age_seconds": min_age_s,
        "enable_hayward": True,
        "osv_snapshot": osv_snapshot,
        "allow_entries": allow,
        "ack_entries": ack,
    }
    if auth_nonce and _proxy_supports_nonce():
        kwargs["auth_nonce"] = auth_nonce
    return bkt_proxy.ProxyConfig(**kwargs)


def _parse_entry_expiry(entry: Mapping[str, Any]) -> datetime | None:
    raw = entry.get("expires_at")
    if not isinstance(raw, str):
        return None
    stripped = raw.strip()
    if not stripped:
        return None
    normalized = stripped[:-1] + "+00:00" if stripped.endswith(("Z", "z")) else stripped
    try:
        dt = datetime.fromisoformat(normalized)
    except (ValueError, OverflowError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _earliest_expiry(
    allow: list[dict[str, str]],
    ack: list[dict[str, str]],
) -> datetime | None:
    earliest: datetime | None = None
    for entry in (*allow, *ack):
        if not isinstance(entry, Mapping):
            continue
        dt = _parse_entry_expiry(entry)
        if dt is not None and (earliest is None or dt < earliest):
            earliest = dt
    return earliest


def _invalidate_proxy_cache(proxy_state: Any) -> None:
    """Clear CleanCache memory tables and regular cached files after allowlist expiry."""
    cache = getattr(proxy_state, "cache", None)
    if cache is None:
        return
    cache_lock = getattr(cache, "_lock", None)
    c_ctx = (
        cache_lock
        if cache_lock is not None and hasattr(cache_lock, "__enter__")
        else contextlib.nullcontext()
    )
    with c_ctx:
        for attr in ("_clean_shas", "_url_to_sha", "_content_types"):
            obj = getattr(cache, attr, None)
            if obj is not None and hasattr(obj, "clear"):
                obj.clear()
        cache_dir = getattr(cache, "cache_dir", None)
        if cache_dir is not None:
            cdir = Path(cache_dir)
            if not cdir.is_symlink() and cdir.is_dir():
                for root, dirs, files in os.walk(cdir, topdown=False, followlinks=False):
                    for name in files:
                        p = Path(root, name)
                        if p.is_symlink():
                            continue
                        with contextlib.suppress(OSError):
                            st = os.lstat(p)
                            if stat.S_ISREG(st.st_mode):
                                p.unlink()
                    for d in dirs:
                        dp = Path(root, d)
                        if dp.is_symlink():
                            continue
                        with contextlib.suppress(OSError):
                            dp.rmdir()


def _refresh_expired_allowlist(
    proxy_state: Any,
    now: datetime | None = None,
) -> datetime | None:
    cfg = getattr(proxy_state, "config", None)
    if cfg is None or not hasattr(cfg, "allow_entries") or not hasattr(cfg, "ack_entries"):
        return None
    if now is None:
        ref_now = datetime.now(UTC)
    elif now.tzinfo is None:
        ref_now = now.replace(tzinfo=UTC)
    else:
        ref_now = now.astimezone(UTC)
    lock = getattr(proxy_state, "_lock", None)
    ctx = lock if lock is not None and hasattr(lock, "__enter__") else contextlib.nullcontext()
    dropped = False
    with ctx:
        before_allow = len(cfg.allow_entries)
        before_ack = len(cfg.ack_entries)
        cfg.allow_entries = filter_expired_entries(cfg.allow_entries, now=ref_now)
        cfg.ack_entries = filter_expired_entries(cfg.ack_entries, now=ref_now)
        dropped = len(cfg.allow_entries) < before_allow or len(cfg.ack_entries) < before_ack
        earliest = _earliest_expiry(cfg.allow_entries, cfg.ack_entries)
    if dropped:
        _invalidate_proxy_cache(proxy_state)
    return earliest


def _drain_blocked_events(
    proxy_state: Any,
    last_seq: int,
    audit_path: Path | None,
    *,
    notify: bool = True,
    notifier: Callable[[str, str], Any] | None = None,
) -> int:
    """Persist new blocked/held proxy events to audit.jsonl and notify once per event."""
    if proxy_state is None or not hasattr(proxy_state, "events_since"):
        return last_seq
    try:
        raw = proxy_state.events_since(last_seq)
    except (OSError, ValueError, TypeError, AttributeError, RuntimeError):
        return last_seq
    if not isinstance(raw, Mapping):
        return last_seq
    events = raw.get("events")
    if not isinstance(events, list):
        return last_seq

    new_seq = last_seq
    latest_seq = raw.get("latest_seq")
    if isinstance(latest_seq, int) and not isinstance(latest_seq, bool) and latest_seq > new_seq:
        new_seq = latest_seq

    for ev in events:
        if not isinstance(ev, Mapping):
            continue
        seq = ev.get("seq")
        if isinstance(seq, int) and not isinstance(seq, bool):
            if seq <= last_seq:
                continue
            if seq > new_seq:
                new_seq = seq
        verdict = str(ev.get("verdict") or "")
        if verdict in _NON_BLOCKING_VERDICTS:
            continue
        rules_raw = ev.get("rules")
        rules: list[dict[str, str]] = []
        rule_ids: list[str] = []
        if isinstance(rules_raw, list):
            for item in rules_raw:
                if not isinstance(item, Mapping):
                    continue
                rid = str(item.get("rule_id") or "")
                if rid:
                    rule_ids.append(rid)
                rules.append(
                    {
                        "rule_id": rid,
                        "severity": str(item.get("severity") or ""),
                        "member": str(item.get("member") or ""),
                        "message": str(item.get("message") or ""),
                    }
                )
        ecosystem = str(ev.get("ecosystem") or "")
        artifact = str(ev.get("artifact") or "")
        sha256 = str(ev.get("sha256") or "")
        record: dict[str, Any] = {
            "ts": str(ev.get("ts") or datetime.now(UTC).isoformat()),
            "event": "block",
            "source": "daemon",
            "seq": seq if isinstance(seq, int) and not isinstance(seq, bool) else 0,
            "ecosystem": ecosystem,
            "artifact": artifact,
            "sha256": sha256,
            "verdict": verdict,
            "rules": rules,
            "rule_ids": rule_ids,
            "counts": {
                "blocked_osv": 1 if verdict == "osv" else 0,
                "blocked_flagged": 1 if verdict == "flagged" else 0,
                "blocked_not_verified": 1 if verdict not in ("osv", "flagged") else 0,
            },
        }
        if audit_path is not None:
            with contextlib.suppress(OSError, ConfigError):
                append_audit_event(audit_path, record)
        if notify:
            title = f"Hedgerow blocked {artifact or 'package'}"
            parts = [f"verdict: {verdict}"]
            if ecosystem:
                parts.append(ecosystem)
            if rule_ids:
                parts.append(", ".join(rule_ids[:3]))
            body = " | ".join(parts)
            if notifier is not None:
                notifier(title, body)
            else:
                notify_block(title, body)
    return new_seq


_NOTIFY_QUEUE_MAX = 64


def serve_daemon(
    config: HedgerowConfig,
    host: str,
    port: int,
    state_path: Path | None = None,
) -> int:
    target_state = state_path or daemon_state_path()
    try:
        with bkt_osv.consult(config.proxy.osv) as osv_state:
            snap = resolve_osv_snapshot(osv_state)
            nonce = secrets.token_urlsafe(24) if _proxy_supports_nonce() else ""
            proxy_cfg = build_proxy_config(config, snap, auth_nonce=nonce)
            server, proxy_state, base_url = bkt_proxy.start_server(
                proxy_cfg,
                host=host,
                port=port,
                allow_non_loopback=config.proxy.allow_non_loopback,
            )

            stop_started = threading.Event()
            stop_polling = threading.Event()
            poll_lock = threading.Lock()
            audit_path = config.effective_audit_log()
            last_seq = 0
            next_expiry = _earliest_expiry(
                getattr(proxy_cfg, "allow_entries", []),
                getattr(proxy_cfg, "ack_entries", []),
            )
            notify_queue: queue.Queue[tuple[str, str] | None] = queue.Queue(
                maxsize=_NOTIFY_QUEUE_MAX
            )

            def _enqueue_notify(title: str, body: str) -> None:
                with contextlib.suppress(queue.Full):
                    notify_queue.put_nowait((title, body))

            def _notify_worker() -> None:
                while True:
                    item = notify_queue.get()
                    if item is None:
                        return
                    title, body = item
                    with contextlib.suppress(OSError, RuntimeError, subprocess.SubprocessError):
                        notify_block(title, body)

            notifier_thread = threading.Thread(target=_notify_worker, daemon=True)

            def _poll_events() -> None:
                nonlocal last_seq, next_expiry
                while not stop_polling.wait(_EVENT_POLL_INTERVAL_SECONDS):
                    now = datetime.now(UTC)
                    if next_expiry is not None and now >= next_expiry:
                        next_expiry = _refresh_expired_allowlist(proxy_state, now=now)
                    with poll_lock:
                        last_seq = _drain_blocked_events(
                            proxy_state,
                            last_seq,
                            audit_path,
                            notifier=_enqueue_notify,
                        )

            poller = threading.Thread(target=_poll_events, daemon=True)

            def _request_stop(_signum: int, _frame: Any) -> None:
                if not stop_started.is_set():
                    stop_started.set()
                    threading.Thread(target=server.shutdown, daemon=True).start()

            signal.signal(signal.SIGTERM, _request_stop)
            signal.signal(signal.SIGINT, _request_stop)

            bound_host, bound_port = server.server_address[:2]
            my_pid = os.getpid()
            state_payload: dict[str, Any] = {
                "pid": my_pid,
                "host": bound_host,
                "port": bound_port,
                "url": base_url,
                "started_at": datetime.now(UTC).isoformat(),
                "config_source": str(config.source) if config.source else None,
            }
            if nonce:
                state_payload["nonce"] = nonce
            write_private_json(target_state, state_payload)
            notifier_thread.start()
            poller.start()
            try:
                server.serve_forever()
            finally:
                stop_polling.set()
                poller.join(timeout=2.0)
                with poll_lock:
                    last_seq = _drain_blocked_events(
                        proxy_state,
                        last_seq,
                        audit_path,
                        notify=False,
                    )
                with contextlib.suppress(queue.Full):
                    notify_queue.put_nowait(None)
                server.server_close()
                current = _read_raw_state(target_state)
                if current and current.get("pid") == my_pid:
                    with contextlib.suppress(OSError):
                        target_state.unlink(missing_ok=True)
            return 0
    except (OSError, ValueError, bkt_cli.InputError, bkt_osv.SnapshotError, ConfigError) as exc:
        print(f"hedgerow _serve: {exc}", file=sys.stderr)
        return 2


@contextlib.contextmanager
def _daemon_lock():
    fcntl = None
    msvcrt = None
    try:
        import fcntl as _fcntl

        fcntl = _fcntl
    except ImportError:
        try:
            import msvcrt as _msvcrt

            msvcrt = _msvcrt
        except ImportError:
            yield
            return
    ensure_private_dir(state_dir())
    lock_file = daemon_lock_path()
    if lock_file.is_symlink():
        raise ConfigError(f"refusing symlink daemon lock: {lock_file}")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_file, flags, 0o600)
    locked = False
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True
            yield
        elif msvcrt is not None:
            deadline = time.monotonic() + 10.0
            while True:
                os.lseek(fd, 0, os.SEEK_SET)
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError as exc:
                    if time.monotonic() >= deadline:
                        raise OSError(
                            f"timed out acquiring daemon lock {lock_file}: {exc}"
                        ) from exc
                    time.sleep(0.05)
            yield
    finally:
        if locked:
            if fcntl is not None:
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
            elif msvcrt is not None:
                with contextlib.suppress(OSError):
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)


def daemon_up(
    config: HedgerowConfig,
    host: str | None = None,
    port: int | None = None,
    explicit_config: Path | None = None,
    allow_non_loopback: bool = False,
) -> tuple[int, str]:
    bind_host = host if host is not None else config.proxy.host
    bind_port = port if port is not None else config.proxy.port
    allow_remote = allow_non_loopback or config.proxy.allow_non_loopback
    if not allow_remote and not bkt_proxy.is_loopback(bind_host):
        return 2, (f"refusing to bind non-loopback host {bind_host!r} without --allow-non-loopback")

    try:
        lock_ctx = _daemon_lock()
    except (OSError, ConfigError) as exc:
        return 2, str(exc)

    with lock_ctx:
        return _daemon_up_unlocked(
            config,
            bind_host,
            bind_port,
            explicit_config=explicit_config,
            allow_remote=allow_remote,
        )


def _daemon_up_unlocked(
    config: HedgerowConfig,
    bind_host: str,
    bind_port: int,
    *,
    explicit_config: Path | None = None,
    allow_remote: bool = False,
) -> tuple[int, str]:
    target_state = daemon_state_path()
    existing = read_daemon_state(target_state)
    if existing is not None:
        url = str(existing.get("url", ""))
        if url and query_health(url, nonce=_state_nonce(existing)) is not None:
            return 0, f"hedgerow daemon already running at {url} (pid {existing['pid']})"

    ensure_private_dir(state_dir())
    with contextlib.suppress(OSError):
        target_state.unlink(missing_ok=True)

    cmd = [
        sys.executable,
        "-P",
        "-m",
        "hedgerow",
        "_serve",
        "--host",
        bind_host,
        "--port",
        str(bind_port),
    ]
    if explicit_config is not None:
        cmd.extend(["--config", str(explicit_config.expanduser().resolve())])
    elif config.source is not None:
        cmd.extend(["--config", str(config.source.resolve())])
    if allow_remote:
        cmd.append("--allow-non-loopback")

    log_path = daemon_log_path()
    if log_path.is_symlink():
        return 2, f"refusing symlink daemon log: {log_path}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    try:
        log_fd = os.open(log_path, flags, 0o600)
    except OSError as exc:
        return 2, f"cannot open daemon log {log_path}: {exc}"
    popen_kwargs: dict[str, Any] = {
        "cwd": str(state_dir()),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": log_fd,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        ) | getattr(subprocess, "DETACHED_PROCESS", 0)
    else:
        popen_kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)  # noqa: S603
    except OSError as exc:
        return 2, f"failed to spawn daemon: {exc}"
    finally:
        os.close(log_fd)

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            tail = ""
            with contextlib.suppress(OSError):
                lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                tail = "\n".join(lines[-5:])
            msg = f"hedgerow daemon failed to start (exit {rc})"
            return 1, f"{msg}\n{tail}" if tail else msg
        st = _read_raw_state(target_state)
        if st and st.get("pid") == proc.pid:
            url = str(st.get("url", ""))
            if url and query_health(url, timeout=0.5, nonce=_state_nonce(st)) is not None:
                return 0, f"hedgerow daemon listening at {url} (pid {proc.pid})"
        time.sleep(0.05)

    with contextlib.suppress(OSError):
        proc.terminate()
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            proc.kill()
            proc.wait(timeout=1.0)
    return 1, f"hedgerow daemon timed out waiting for /healthz (see {log_path})"


def _daemon_down_unlocked(state_path: Path | None = None) -> tuple[int, str]:
    target = state_path or daemon_state_path()
    raw = _read_raw_state(target)
    if raw is None:
        return 0, "hedgerow daemon is not running"
    pid = raw.get("pid")
    if not _valid_pid(pid) or not _pid_alive(pid):
        with contextlib.suppress(OSError):
            target.unlink(missing_ok=True)
        return 0, "hedgerow daemon is not running (cleaned stale state)"

    url = str(raw.get("url", ""))
    if not url or query_health(url, timeout=1.0, nonce=_state_nonce(raw)) is None:
        with contextlib.suppress(OSError):
            target.unlink(missing_ok=True)
        return (
            0,
            f"cleaned stale state for pid {pid} (did not answer as a hedgerow proxy; not killed)",
        )

    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        with contextlib.suppress(OSError):
            target.unlink(missing_ok=True)
        return 0, "hedgerow daemon is not running"
    except PermissionError:
        return 1, f"permission denied stopping hedgerow daemon (pid {pid})"
    except OSError as exc:
        if os.name == "nt":
            return 1, f"failed to stop hedgerow daemon (pid {pid}): {exc}"
        raise

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            with contextlib.suppress(OSError):
                target.unlink(missing_ok=True)
            return 0, f"hedgerow daemon stopped (pid {pid})"
        time.sleep(0.05)

    return 1, f"hedgerow daemon (pid {pid}) did not exit within 5s"


def daemon_down(state_path: Path | None = None) -> tuple[int, str]:
    try:
        lock_ctx = _daemon_lock()
    except (OSError, ConfigError) as exc:
        return 2, str(exc)
    with lock_ctx:
        return _daemon_down_unlocked(state_path=state_path)


def _parse_pause_duration(spec: str) -> datetime:
    """Parse a pause duration like 15m, 1h, 2d, or 'until HH:MM' into a future UTC datetime."""
    raw = spec.strip()
    if not raw:
        raise ConfigError("pause duration must not be empty")
    until_match = _UNTIL_RE.fullmatch(raw)
    if until_match:
        hour = int(until_match.group(1))
        minute = int(until_match.group(2))
        if hour > 23 or minute > 59:
            raise ConfigError(f"invalid time for pause: {raw!r} (expected HH:MM in 24-hour format)")
        local_now = datetime.now().astimezone()
        target = local_now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if target <= local_now:
            target += timedelta(days=1)
        return target.astimezone(UTC)
    if raw.lower().startswith("until "):
        raise ConfigError(f"invalid pause time: {raw!r} (expected 'until HH:MM')")
    try:
        seconds = bkt_lock.parse_min_age(raw)
    except ValueError as exc:
        raise ConfigError(f"invalid pause duration: {exc}") from exc
    if seconds <= 0:
        raise ConfigError("pause duration must be greater than 0")
    if seconds > _MAX_PAUSE_SECONDS:
        raise ConfigError("pause duration exceeds 10 years")
    try:
        return datetime.now(UTC) + timedelta(seconds=seconds)
    except OverflowError as exc:
        raise ConfigError(f"pause duration overflows datetime: {raw!r}") from exc


def _pause_info(state_data: dict[str, Any] | None) -> tuple[bool, str | None, int]:
    """Return (paused, paused_until_iso, remaining_seconds) for a daemon state dict."""
    if not state_data:
        return False, None, 0
    raw = state_data.get("paused_until")
    if not isinstance(raw, str) or not raw.strip():
        return False, None, 0
    try:
        dt = datetime.fromisoformat(raw.strip())
    except (ValueError, OverflowError):
        return False, None, 0
    if dt.tzinfo is None:
        return False, None, 0
    dt_utc = dt.astimezone(UTC)
    now = datetime.now(UTC)
    if dt_utc <= now:
        return False, None, 0
    remaining = int(math.ceil((dt_utc - now).total_seconds()))
    return True, dt_utc.isoformat(), remaining


def daemon_pause(duration: str, state_path: Path | None = None) -> tuple[int, str]:
    try:
        until = _parse_pause_duration(duration)
    except ConfigError as exc:
        return 2, str(exc)

    try:
        lock_ctx = _daemon_lock()
    except (OSError, ConfigError) as exc:
        return 2, str(exc)

    with lock_ctx:
        target = state_path or daemon_state_path()
        raw = read_daemon_state(target)
        if raw is None:
            return 1, "hedgerow daemon is not running"
        url = str(raw.get("url", ""))
        if not url or query_health(url, timeout=1.0, nonce=_state_nonce(raw)) is None:
            return 1, "hedgerow daemon is not running"
        updated = dict(raw)
        updated["paused_until"] = until.isoformat()
        try:
            write_private_json(target, updated)
        except (OSError, ConfigError) as exc:
            return 2, str(exc)
        return 0, f"hedgerow daemon paused until {until.isoformat()}"


def daemon_resume(state_path: Path | None = None) -> tuple[int, str]:
    try:
        lock_ctx = _daemon_lock()
    except (OSError, ConfigError) as exc:
        return 2, str(exc)

    with lock_ctx:
        target = state_path or daemon_state_path()
        raw = _read_raw_state(target)
        if raw is not None and "paused_until" in raw:
            updated = {k: v for k, v in raw.items() if k != "paused_until"}
            try:
                write_private_json(target, updated)
            except (OSError, ConfigError) as exc:
                return 2, str(exc)
        if read_daemon_state(target) is None:
            return 0, "hedgerow daemon is not running"
        return 0, "hedgerow daemon resumed"


def _osv_summary() -> dict[str, Any]:
    rc, lines = bkt_osv.status_lines(bkt_osv.default_dir())
    status = "unknown"
    for line in lines:
        if line.startswith("status: "):
            status = line.split("status: ", 1)[1].strip()
            break
    return {"ok": rc == 0 and status == "ok", "status": status, "lines": lines}


def _is_active_proxy_npm_url(value: str, active_proxy_url: str | None) -> bool:
    if not active_proxy_url:
        return False
    try:
        val_parsed = urllib.parse.urlparse(value.strip())
        act_parsed = urllib.parse.urlparse(active_proxy_url.strip())
        val_port = val_parsed.port
        act_port = act_parsed.port
    except ValueError:
        return False
    if val_parsed.scheme not in ("http", "https") or act_parsed.scheme not in ("http", "https"):
        return False
    val_host = (val_parsed.hostname or "").lower()
    act_host = (act_parsed.hostname or "").lower()
    if val_host not in ("127.0.0.1", "localhost", "::1"):
        return False
    if val_parsed.username is not None or val_parsed.password is not None:
        return False
    if val_parsed.query or val_parsed.fragment:
        return False
    return (
        val_parsed.scheme == act_parsed.scheme
        and val_host == act_host
        and val_port == act_port
        and val_parsed.path.rstrip("/") == "/npm"
    )


def _bypass_vars(env: Mapping[str, str], active_proxy_url: str | None = None) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for name in BYPASS_ENV_VARS:
        val = env.get(name, "").strip()
        if not val:
            continue
        if name in ("YARN_REGISTRY", "NPM_CONFIG_REGISTRY") and _is_active_proxy_npm_url(
            val, active_proxy_url
        ):
            continue
        result.append(name)
        seen.add(name)
    for name, raw_val in env.items():
        if name in seen or not is_npm_pnpm_bypass_key(name):
            continue
        val = raw_val.strip()
        if not val:
            continue
        if name.lower().endswith("registry") and _is_active_proxy_npm_url(val, active_proxy_url):
            continue
        result.append(name)
        seen.add(name)
    return result


def collect_status(config: HedgerowConfig, env: Mapping[str, str] | None = None) -> dict[str, Any]:
    cur_env = os.environ if env is None else env
    st = read_daemon_state()
    health = query_health(str(st["url"]), nonce=_state_nonce(st)) if st and st.get("url") else None
    running = st is not None and health is not None
    active_url = str(st["url"]) if running and st and st.get("url") else None
    paused, paused_until, pause_remaining = _pause_info(st) if running else (False, None, 0)
    audit_path = config.effective_audit_log()
    recent_blocks = 0
    if audit_path is not None:
        with contextlib.suppress(ConfigError):
            for ev in read_audit_events(audit_path, limit=50):
                counts = ev.get("counts") or {}
                for key in ("blocked_flagged", "blocked_not_verified", "blocked_osv"):
                    recent_blocks += int(counts.get(key, 0))
    return {
        "version": __version__,
        "buckthorn": importlib.metadata.version("buckthorn"),
        "hayward": importlib.metadata.version("hayward"),
        "hayward_available": importlib.util.find_spec("hayward") is not None,
        "config_source": str(config.source) if config.source else None,
        "daemon": {
            "running": running,
            "pid": st.get("pid") if running and st else None,
            "url": active_url,
            "started_at": st.get("started_at") if running and st else None,
            "paused": paused,
            "paused_until": paused_until,
            "pause_remaining_seconds": pause_remaining,
            "health": health,
        },
        "osv": _osv_summary(),
        "bypass_env": _bypass_vars(cur_env, active_proxy_url=active_url),
        "proxy_env_active": any(cur_env.get(k) for k in _PROXY_ENV_KEYS),
        "recent_blocks": recent_blocks,
    }


def _malicious_selftest_pickle() -> bytes:
    class _Probe:
        def __reduce__(self) -> tuple[Any, tuple[str]]:
            return (os.system, ("echo hedgerow-selftest",))

    return pickle.dumps(_Probe())


def run_doctor(
    config: HedgerowConfig | None,
    config_error: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[int, list[dict[str, str]]]:
    cur_env = os.environ if env is None else env
    checks: list[dict[str, str]] = []

    bkt_ver = importlib.metadata.version("buckthorn")
    hw_ver = importlib.metadata.version("hayward")
    checks.append(
        {
            "name": "versions",
            "status": "ok",
            "detail": f"hedgerow {__version__}, buckthorn {bkt_ver}, hayward {hw_ver}",
        }
    )

    if config_error is not None or config is None:
        checks.append({"name": "config", "status": "fail", "detail": config_error or "invalid"})
    else:
        src = str(config.source) if config.source else "built-in defaults"
        checks.append({"name": "config", "status": "ok", "detail": src})

    osv_info = _osv_summary()
    if osv_info["ok"]:
        checks.append({"name": "osv", "status": "ok", "detail": "offline snapshot ok"})
    else:
        checks.append(
            {
                "name": "osv",
                "status": "warn",
                "detail": f"{osv_info['status']} (run `hedgerow osv refresh`)",
            }
        )

    st = read_daemon_state()
    daemon_running = bool(
        st and st.get("url") and query_health(str(st["url"]), nonce=_state_nonce(st)) is not None
    )
    active_url = str(st["url"]) if daemon_running and st and st.get("url") else None

    bypasses = _bypass_vars(cur_env, active_proxy_url=active_url)
    if bypasses:
        checks.append(
            {
                "name": "bypass_env",
                "status": "warn",
                "detail": f"extra index env var(s) set: {', '.join(bypasses)}",
            }
        )
    else:
        checks.append({"name": "bypass_env", "status": "ok", "detail": "no extra index overrides"})

    try:
        server, _state, url = bkt_proxy.start_server(
            bkt_proxy.ProxyConfig(enable_hayward=True), host="127.0.0.1", port=0
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            req = urllib.request.Request(f"{url}/healthz", method="GET")  # noqa: S310
            with _loopback_opener().open(req, timeout=2.0) as resp:
                hdr = resp.headers.get("X-Hedgerow-Proxy")
                if resp.status == 200 and hdr == "active":
                    checks.append(
                        {
                            "name": "proxy_self_test",
                            "status": "ok",
                            "detail": (
                                "loopback /healthz returned 200 with X-Hedgerow-Proxy: active"
                            ),
                        }
                    )
                else:
                    checks.append(
                        {
                            "name": "proxy_self_test",
                            "status": "fail",
                            "detail": f"unexpected response: status={resp.status} header={hdr!r}",
                        }
                    )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)
    except Exception as exc:  # noqa: BLE001
        checks.append({"name": "proxy_self_test", "status": "fail", "detail": str(exc)})

    try:
        from hayward.scanner import ModelFileScanner

        scanner = ModelFileScanner()
        findings = scanner.scan_bytes("selftest.pkl", _malicious_selftest_pickle())
        if findings:
            rule_ids = ", ".join(sorted({f.rule_id for f in findings}))
            checks.append(
                {
                    "name": "guard_self_test",
                    "status": "ok",
                    "detail": f"Hayward flagged malicious pickle ({rule_ids})",
                }
            )
        else:
            checks.append(
                {
                    "name": "guard_self_test",
                    "status": "fail",
                    "detail": "Hayward did not flag selftest pickle",
                }
            )
    except Exception as exc:  # noqa: BLE001
        checks.append({"name": "guard_self_test", "status": "fail", "detail": str(exc)})

    if daemon_running and st is not None:
        checks.append(
            {
                "name": "daemon",
                "status": "ok",
                "detail": f"running at {st['url']} (pid {st['pid']})",
            }
        )
    else:
        checks.append(
            {"name": "daemon", "status": "ok", "detail": "stopped (use `hedgerow up` to start)"}
        )

    exit_code = 1 if any(c["status"] == "fail" for c in checks) else 0
    return exit_code, checks


def _fastpath_groups() -> list[tuple[tuple[str, ...], tuple[str, ...]]]:
    by_cmds: dict[tuple[str, ...], list[str]] = {}
    for tool, cmds in _FASTPATH_SUBCOMMANDS.items():
        by_cmds.setdefault(cmds, []).append(tool)
    return [(tuple(tools), cmds) for cmds, tools in by_cmds.items()]


def render_shell_hook(shell: str) -> str:
    tools = _HOOK_TOOLS
    unset_args = " ".join(f"-u {k}" for k in BYPASS_ENV_VARS)
    groups = _fastpath_groups()
    if shell in ("zsh", "bash"):
        fp_lines: list[str] = [
            "  if [ $# -gt 0 ]; then",
            '    case "$tool" in',
        ]
        for g_tools, g_cmds in groups:
            tool_pat = "|".join(g_tools)
            cmd_pat = "|".join(g_cmds)
            fp_lines.append(f"      {tool_pat})")
            fp_lines.append(
                f'        case "$1" in {cmd_pat}) command "$tool" "$@"; return $? ;; esac'
            )
            fp_lines.append("        ;;")
        fp_lines.extend(["    esac", "  fi"])
        lines = [
            f'# hedgerow shell hook for {shell}. Add: eval "$(hedgerow shell-hook {shell})"',
            "_hedgerow_wrap() {",
            '  local tool="$1"; shift',
            '  if [ "${HEDGEROW_BYPASS:-0}" = "1" ]; then',
            '    command "$tool" "$@"',
            "    return $?",
            "  fi",
            *fp_lines,
            '  local url="${HEDGEROW_PROXY_URL:-}"',
            '  if [ -z "$url" ]; then',
            '    local state_base="${XDG_STATE_HOME:-}"',
            '    if [ -z "$state_base" ] && [ -n "${MSYSTEM:-}" ]'
            ' && [ -n "${LOCALAPPDATA:-}" ]; then',
            "      if command -v cygpath >/dev/null 2>&1; then",
            '        state_base="$(cygpath -u "$LOCALAPPDATA" 2>/dev/null'
            ' || printf \'%s\' "$LOCALAPPDATA")"',
            "      else",
            '        state_base="$LOCALAPPDATA"',
            "      fi",
            "    fi",
            '    local state_file="${state_base:-$HOME/.local/state}/hedgerow/daemon.json"',
            '    local _hr_py=""',
            "    if command -v python3 >/dev/null 2>&1; then",
            '      _hr_py="python3"',
            "    elif command -v python >/dev/null 2>&1; then",
            '      _hr_py="python"',
            "    fi",
            '    if [ -r "$state_file" ] && [ ! -L "$state_file" ] && [ -n "$_hr_py" ]; then',
            '      url=$("$_hr_py" -I - "$state_file" <<\'PY\'',
            *_HOOK_PROBE_PY.splitlines(),
            "PY",
            "      )",
            "    fi",
            "  fi",
            '  if [ "$url" = "PAUSED" ]; then',
            '    command "$tool" "$@"',
            "    return $?",
            "  fi",
            '  if [ -n "$url" ]; then',
            "    local -a _hr_dyn_unset=()",
            "    local _hr_k",
            "    while IFS= read -r _hr_k; do",
            '      [ -n "$_hr_k" ] && _hr_dyn_unset+=(-u "$_hr_k")',
            "    done <<EOF",
            "$(env | awk -F= '{k=tolower($1); "
            "if (k ~ /^(npm|pnpm)_config_.*(registry|:registry|userconfig|globalconfig)$/) "
            "print $1}')",
            "EOF",
            f'    command env {unset_args} ${{_hr_dyn_unset[@]+"${{_hr_dyn_unset[@]}}"}} \\',
            '      PIP_INDEX_URL="${url%/}/pypi/" \\',
            '      UV_DEFAULT_INDEX="${url%/}/pypi/" \\',
            '      PDM_PYPI_URL="${url%/}/pypi/" \\',
            '      npm_config_registry="${url%/}/npm/" \\',
            '      BUN_CONFIG_REGISTRY="${url%/}/npm/" \\',
            '      YARN_REGISTRY="${url%/}/npm/" \\',
            '      YARN_NPM_REGISTRY_SERVER="${url%/}/npm/" \\',
            '      HF_ENDPOINT="${url%/}/hf" \\',
            '      HF_HUB_DISABLE_XET="1" \\',
            '      "$tool" "$@"',
            "  else",
            '    hedgerow run -- "$tool" "$@"',
            "  fi",
            "}",
        ]
        for tool in tools:
            lines.append(f'{tool}() {{ _hedgerow_wrap "{tool}" "$@"; }}')
        return "\n".join(lines) + "\n"

    if shell == "fish":
        fp_lines = [
            "    if test (count $rest) -gt 0",
            "        set -l sub $rest[1]",
            "        switch $tool",
        ]
        for g_tools, g_cmds in groups:
            tool_pat = " ".join(g_tools)
            cmd_pat = " ".join(g_cmds)
            fp_lines.append(f"            case {tool_pat}")
            fp_lines.append(f"                switch $sub; case {cmd_pat}")
            fp_lines.append("                    command $tool $rest; return $status")
            fp_lines.append("                end")
        fp_lines.extend(["        end", "    end"])
        lines = [
            "# hedgerow shell hook for fish. Add: hedgerow shell-hook fish | source",
            "function _hedgerow_wrap",
            "    set -l tool $argv[1]",
            "    set -l rest $argv[2..-1]",
            '    if test "$HEDGEROW_BYPASS" = "1"',
            "        command $tool $rest",
            "        return $status",
            "    end",
            *fp_lines,
            '    set -l url "$HEDGEROW_PROXY_URL"',
            '    if test -z "$url"',
            "        set -l base_state $XDG_STATE_HOME",
            '        if test -z "$base_state"',
            '            set base_state "$HOME/.local/state"',
            "        end",
            '        set -l state_file "$base_state/hedgerow/daemon.json"',
            '        if test -r "$state_file"; and not test -L "$state_file";'
            " and command -q python3",
            "            set url (printf '%s\\n' \\",
            *[f'                "{line}" \\' for line in _HOOK_PROBE_PY.splitlines()],
            '                | python3 -I - "$state_file" 2>/dev/null)',
            "        end",
            "    end",
            '    if test "$url" = "PAUSED"',
            "        command $tool $rest",
            "        return $status",
            "    end",
            '    if test -n "$url"',
            '        set -l clean (string trim -r -c / "$url")',
            "        set -l _hr_dyn_unset",
            "        for _hr_k in (set -nx)",
            "            set -l _hr_kl (string lower -- $_hr_k)",
            "            set -l _hr_re "
            "'^(npm|pnpm)_config_.*(registry|:registry|userconfig|globalconfig)$'",
            "            if string match -qr $_hr_re -- $_hr_kl",
            "                set -a _hr_dyn_unset -u $_hr_k",
            "            end",
            "        end",
            f"        command env {unset_args} $_hr_dyn_unset \\",
            '            PIP_INDEX_URL="$clean/pypi/" \\',
            '            UV_DEFAULT_INDEX="$clean/pypi/" \\',
            '            PDM_PYPI_URL="$clean/pypi/" \\',
            '            npm_config_registry="$clean/npm/" \\',
            '            BUN_CONFIG_REGISTRY="$clean/npm/" \\',
            '            YARN_REGISTRY="$clean/npm/" \\',
            '            YARN_NPM_REGISTRY_SERVER="$clean/npm/" \\',
            '            HF_ENDPOINT="$clean/hf" \\',
            '            HF_HUB_DISABLE_XET="1" \\',
            "            $tool $rest",
            "    else",
            "        hedgerow run -- $tool $rest",
            "    end",
            "end",
        ]
        for tool in tools:
            lines.append(f"function {tool}; _hedgerow_wrap {tool} $argv; end")
        return "\n".join(lines) + "\n"

    if shell == "powershell":
        bypass_ps = ", ".join(f'"{k}"' for k in BYPASS_ENV_VARS)
        fp_lines = [
            "    if ($rest.Count -gt 0) {",
            "        $sub = [string]$rest[0]",
            "        $fast = $false",
            "        switch -Exact ($tool) {",
        ]
        for g_tools, g_cmds in groups:
            tool_pat = ", ".join(f'"{t}"' for t in g_tools)
            cmd_pat = ", ".join(f'"{c}"' for c in g_cmds)
            fp_lines.append(f"            {{ $_ -in @({tool_pat}) }} {{")
            fp_lines.append(f"                $fast = $sub -cin @({cmd_pat})")
            fp_lines.append("            }")
        fp_lines.extend(
            [
                "        }",
                "        if ($fast) {",
                "            & $orig.Source @rest",
                "            return",
                "        }",
                "    }",
            ]
        )
        lines = [
            "# hedgerow shell hook for powershell. Add: "
            "Invoke-Expression (hedgerow shell-hook powershell | Out-String)",
            "function _hedgerow_wrap {",
            "    if ($args.Count -lt 1) { return }",
            "    $tool = [string]$args[0]",
            "    $rest = @(if ($args.Count -gt 1) { $args[1..($args.Count - 1)] })",
            "    $orig = Get-Command -Name $tool -CommandType Application "
            "-ErrorAction SilentlyContinue | Select-Object -First 1",
            "    if (-not $orig) {",
            '        Write-Error "hedgerow: command not found: $tool"',
            "        $global:LASTEXITCODE = 127",
            "        return",
            "    }",
            '    if ($env:HEDGEROW_BYPASS -eq "1") {',
            "        & $orig.Source @rest",
            "        return",
            "    }",
            *fp_lines,
            "    $url = $env:HEDGEROW_PROXY_URL",
            "    if ([string]::IsNullOrEmpty($url)) {",
            "        $baseState = if (-not [string]::IsNullOrEmpty($env:XDG_STATE_HOME)) {",
            "            $env:XDG_STATE_HOME",
            "        } elseif (-not [string]::IsNullOrEmpty($env:LOCALAPPDATA)) {",
            "            $env:LOCALAPPDATA",
            '        } elseif ($IsWindows -or ($env:OS -eq "Windows_NT")) {',
            '            Join-Path $HOME "AppData\\Local"',
            "        } else {",
            '            Join-Path $HOME ".local/state"',
            "        }",
            '        $stateFile = Join-Path (Join-Path $baseState "hedgerow") "daemon.json"',
            "        if (Test-Path -LiteralPath $stateFile -PathType Leaf) {",
            "            $item = Get-Item -LiteralPath $stateFile -Force "
            "-ErrorAction SilentlyContinue",
            "            if ($item -and -not "
            "($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {",
            "                $py = Get-Command -Name python3 -CommandType Application "
            "-ErrorAction SilentlyContinue | Select-Object -First 1",
            "                if (-not $py) {",
            "                    $py = Get-Command -Name python -CommandType Application "
            "-ErrorAction SilentlyContinue | Select-Object -First 1",
            "                }",
            "                if ($py) {",
            "                    $probe = @'",
            *_HOOK_PROBE_PY.splitlines(),
            "'@",
            "                    $url = ($probe | & $py.Source -I - $stateFile 2>$null "
            "| Out-String).Trim()",
            "                }",
            "            }",
            "        }",
            "    }",
            '    if ($url -eq "PAUSED") {',
            "        & $orig.Source @rest",
            "        return",
            "    }",
            "    if (-not [string]::IsNullOrEmpty($url)) {",
            '        $clean = $url.TrimEnd("/")',
            "        $proxyVars = @{",
            '            "PIP_INDEX_URL" = "$clean/pypi/"',
            '            "UV_DEFAULT_INDEX" = "$clean/pypi/"',
            '            "PDM_PYPI_URL" = "$clean/pypi/"',
            '            "npm_config_registry" = "$clean/npm/"',
            '            "BUN_CONFIG_REGISTRY" = "$clean/npm/"',
            '            "YARN_REGISTRY" = "$clean/npm/"',
            '            "YARN_NPM_REGISTRY_SERVER" = "$clean/npm/"',
            '            "HF_ENDPOINT" = "$clean/hf"',
            '            "HF_HUB_DISABLE_XET" = "1"',
            "        }",
            f"        $bypassVars = @({bypass_ps})",
            "        $procEnv = [System.Environment]::GetEnvironmentVariables('Process')",
            "        $npmRe = '^(npm|pnpm)_config_.*(registry|:registry|userconfig|globalconfig)$'",
            "        foreach ($envItem in $procEnv.GetEnumerator()) {",
            "            $ek = [string]$envItem.Key",
            "            if ($ek -imatch $npmRe) {",
            "                if ($bypassVars -notcontains $ek) { $bypassVars += $ek }",
            "            }",
            "        }",
            "        $saved = @{}",
            "        foreach ($k in ($proxyVars.Keys + $bypassVars)) {",
            '            $saved[$k] = [System.Environment]::GetEnvironmentVariable($k, "Process")',
            "        }",
            "        try {",
            "            foreach ($k in $bypassVars) {",
            '                [System.Environment]::SetEnvironmentVariable($k, $null, "Process")',
            "            }",
            "            foreach ($entry in $proxyVars.GetEnumerator()) {",
            "                [System.Environment]::SetEnvironmentVariable("
            '$entry.Key, $entry.Value, "Process")',
            "            }",
            "            & $orig.Source @rest",
            "        } finally {",
            "            foreach ($entry in $saved.GetEnumerator()) {",
            "                [System.Environment]::SetEnvironmentVariable("
            '$entry.Key, $entry.Value, "Process")',
            "            }",
            "        }",
            "    } else {",
            "        & hedgerow run -- $tool @rest",
            "    }",
            "}",
        ]
        for tool in tools:
            lines.append(f'function {tool} {{ _hedgerow_wrap "{tool}" @args }}')
        return "\n".join(lines) + "\n"

    raise ValueError(f"unsupported shell: {shell}")


def _powershell_profile_candidates(home: Path | None = None) -> list[Path]:
    """Return candidate PowerShell profile paths (PS 7+ and 5.1, respecting OneDrive)."""
    base = (home or Path.home()).expanduser()
    doc_roots: list[Path] = []
    if home is None:
        for env_name in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
            raw = os.environ.get(env_name, "").strip()
            if raw:
                od_docs = Path(raw).expanduser() / "Documents"
                if od_docs.is_dir():
                    doc_roots.append(od_docs)
    doc_roots.append(base / "Documents")

    candidates: list[Path] = []
    seen: set[Path] = set()
    for docs in doc_roots:
        for subdir in ("PowerShell", "WindowsPowerShell"):
            p = docs / subdir / "Microsoft.PowerShell_profile.ps1"
            if p not in seen:
                seen.add(p)
                candidates.append(p)
    return candidates


def _default_shell_profile(shell: str, home: Path | None = None) -> Path:
    base = (home or Path.home()).expanduser()
    if shell == "zsh":
        return base / ".zshrc"
    if shell == "bash":
        return base / ".bashrc"
    if shell == "fish":
        return base / ".config" / "fish" / "config.fish"
    if shell == "powershell":
        env_profile = os.environ.get("PROFILE", "").strip()
        if env_profile and home is None:
            return Path(env_profile).expanduser()
        candidates = _powershell_profile_candidates(home)
        for cand in candidates:
            if cand.is_symlink() or cand.exists():
                return cand
        for cand in candidates:
            if cand.parent.is_symlink() or cand.parent.exists():
                return cand
        return candidates[0]
    raise ValueError(f"unsupported shell: {shell}")


def _shell_hook_line(shell: str) -> str:
    if shell in ("zsh", "bash"):
        return f'eval "$(hedgerow shell-hook {shell})"'
    if shell == "fish":
        return "hedgerow shell-hook fish | source"
    if shell == "powershell":
        return "Invoke-Expression (hedgerow shell-hook powershell | Out-String)"
    raise ValueError(f"unsupported shell: {shell}")


def _find_hook_block(lines: list[str]) -> tuple[int, int] | None:
    starts: list[int] = []
    ends: list[int] = []
    for i, line in enumerate(lines):
        stripped = line.rstrip("\r\n")
        if stripped == _HOOK_START:
            starts.append(i)
        elif stripped == _HOOK_END:
            ends.append(i)
    if not starts and not ends:
        return None
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        raise ConfigError("corrupted hedgerow shell hook markers")
    return starts[0], ends[0]


def shell_install(
    shell: str,
    *,
    uninstall: bool = False,
    dry_run: bool = False,
    path: Path | None = None,
) -> tuple[int, str]:
    if shell not in ("zsh", "bash", "fish", "powershell"):
        return 2, f"unsupported shell: {shell}"

    target = path.expanduser() if path is not None else _default_shell_profile(shell)
    if target.is_symlink():
        return 2, f"refusing symlink: {target}"
    if target.parent.is_symlink():
        return 2, f"refusing symlink directory: {target.parent}"
    home = Path.home().expanduser()
    try:
        target.relative_to(home)
        under_home = True
    except ValueError:
        under_home = False
    if under_home:
        cur = target.parent
        while cur != home and cur != cur.parent:
            if cur.is_symlink():
                return 2, f"refusing symlink directory: {cur}"
            cur = cur.parent

    file_mode = 0o644
    if target.exists():
        try:
            file_mode = stat.S_IMODE(os.lstat(target).st_mode)
            raw_bytes = read_regular_file_bytes(target, "shell profile", _MAX_SHELL_PROFILE_BYTES)
            original = raw_bytes.decode("utf-8")
        except (ConfigError, OSError, UnicodeDecodeError) as exc:
            return 2, str(exc)
    else:
        original = ""

    eol = "\r\n" if "\r\n" in original else "\n"
    hook_line = _shell_hook_line(shell)
    block = f"{_HOOK_START}{eol}{hook_line}{eol}{_HOOK_END}{eol}"
    lines = original.splitlines(keepends=True)
    try:
        span = _find_hook_block(lines)
    except ConfigError as exc:
        return 2, f"{exc} in {target}; fix markers manually"

    if uninstall:
        if span is None:
            return 0, f"hedgerow shell hook not found in {target}"
        start_idx, end_idx = span
        updated = "".join(lines[:start_idx] + lines[end_idx + 1 :])
        action_msg = f"removed hedgerow shell hook from {target}"
    else:
        if span is not None:
            start_idx, end_idx = span
            existing_block = "".join(lines[start_idx : end_idx + 1])
            if existing_block == block:
                return 0, f"hedgerow shell hook already installed in {target}"
            updated = "".join(lines[:start_idx] + [block] + lines[end_idx + 1 :])
        elif original:
            prefix = original if original.endswith(("\n", "\r\n")) else original + eol
            updated = prefix + eol + block
        else:
            updated = block
        action_msg = f"installed hedgerow shell hook in {target}"

    if dry_run:
        diff = "".join(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=f"a/{target.name}",
                tofile=f"b/{target.name}",
            )
        )
        return 0, diff or action_msg

    try:
        write_private_text(target, updated, force=True, mode=file_mode)
    except (ConfigError, OSError) as exc:
        return 2, str(exc)
    return 0, action_msg


def _claude_hook_configured(text: str) -> bool:
    try:
        data = json.loads(text)
    except ValueError:
        return False
    if not isinstance(data, Mapping):
        return False
    hooks = data.get("hooks")
    if not isinstance(hooks, Mapping):
        return False
    for entries in hooks.values():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            cmds: list[str] = []
            if isinstance(entry.get("command"), str):
                cmds.append(entry["command"])
            nested = entry.get("hooks")
            if isinstance(nested, list):
                for sub in nested:
                    if isinstance(sub, Mapping) and isinstance(sub.get("command"), str):
                        cmds.append(sub["command"])
            for cmd in cmds:
                low = cmd.lower()
                if "buckthorn" in low or "hedgerow" in low:
                    return True
    return False


def _safe_read_profile_text(path: Path) -> tuple[str | None, str | None]:
    if path.is_symlink():
        return None, f"refusing symlink: {path}"
    if not path.exists():
        return None, None
    try:
        raw = read_regular_file_bytes(path, "file", _MAX_SHELL_PROFILE_BYTES)
    except ConfigError as exc:
        return None, str(exc)
    return raw.decode("utf-8", errors="replace"), None


def collect_shell_status(home: Path | None = None) -> dict[str, Any]:
    base = (home or Path.home()).expanduser()
    targets: list[dict[str, Any]] = []

    for shell_id, display_name in (
        ("zsh", "zsh"),
        ("bash", "bash"),
        ("fish", "fish"),
        ("powershell", "PowerShell"),
    ):
        profile_path = _default_shell_profile(shell_id, home)
        if shell_id == "powershell":
            installed = shutil.which("pwsh") is not None or shutil.which("powershell") is not None
        else:
            installed = shutil.which(shell_id) is not None
        text, err = _safe_read_profile_text(profile_path)
        has_hook = False
        if text is not None:
            try:
                has_block = _find_hook_block(text.splitlines(keepends=True)) is not None
            except ConfigError as exc:
                has_block = False
                err = str(exc)
            has_hook = has_block or (err is None and f"hedgerow shell-hook {shell_id}" in text)
        if has_hook:
            status = "connected"
            detail = "hedgerow shell hook configured"
        elif installed:
            status = "not_connected"
            detail = err or "hedgerow shell hook not configured"
        else:
            status = "unavailable"
            detail = f"{display_name} is not installed"
        targets.append(
            {
                "id": shell_id,
                "name": display_name,
                "kind": "shell",
                "installed": installed,
                "status": status,
                "path": str(profile_path),
                "detail": detail,
            }
        )

    claude_dir = base / ".claude"
    claude_settings = claude_dir / "settings.json"
    claude_installed = shutil.which("claude") is not None or (
        claude_dir.is_dir() and not claude_dir.is_symlink()
    )
    claude_text, claude_err = _safe_read_profile_text(claude_settings)
    claude_connected = _claude_hook_configured(claude_text) if claude_text is not None else False
    if claude_connected:
        c_status = "connected"
        c_detail = "hook configured in settings.json"
    elif claude_installed:
        c_status = "not_connected"
        c_detail = claude_err or "hook not configured in settings.json"
    else:
        c_status = "unavailable"
        c_detail = "Claude Code is not installed"
    targets.append(
        {
            "id": "claude-code",
            "name": "Claude Code",
            "kind": "agent",
            "installed": claude_installed,
            "status": c_status,
            "path": str(claude_settings),
            "detail": c_detail,
        }
    )

    return {"targets": targets}


def cache_status(config: HedgerowConfig) -> dict[str, Any]:
    target = config.proxy.effective_cache_dir()
    if target is None:
        return {"enabled": False, "path": None, "exists": False, "files": 0, "bytes": 0}
    if target.is_symlink():
        raise ConfigError(f"refusing symlink cache directory: {target}")
    if not target.exists():
        return {"enabled": True, "path": str(target), "exists": False, "files": 0, "bytes": 0}
    if not target.is_dir():
        raise ConfigError(f"cache path is not a directory: {target}")
    file_count = 0
    total_bytes = 0
    for root, dirs, files in os.walk(target, followlinks=False):
        dirs[:] = [d for d in dirs if not Path(root, d).is_symlink()]
        for name in files:
            p = Path(root, name)
            if p.is_symlink():
                continue
            with contextlib.suppress(OSError):
                st = os.lstat(p)
                if stat.S_ISREG(st.st_mode):
                    file_count += 1
                    total_bytes += st.st_size
    return {
        "enabled": True,
        "path": str(target),
        "exists": True,
        "files": file_count,
        "bytes": total_bytes,
    }


def cache_clear(config: HedgerowConfig) -> dict[str, Any]:
    target = config.proxy.effective_cache_dir()
    if target is None:
        return {"path": None, "removed_files": 0, "freed_bytes": 0}
    if target.is_symlink():
        raise ConfigError(f"refusing symlink cache directory: {target}")
    if not target.exists():
        return {"path": str(target), "removed_files": 0, "freed_bytes": 0}
    if not target.is_dir():
        raise ConfigError(f"cache path is not a directory: {target}")
    resolved = target.resolve()
    if resolved in (Path.home().resolve(), Path("/").resolve()):
        raise ConfigError(f"refusing to clear unsafe cache path: {target}")
    removed = 0
    freed = 0
    for root, dirs, files in os.walk(target, topdown=False, followlinks=False):
        for name in files:
            p = Path(root, name)
            if p.is_symlink():
                continue
            with contextlib.suppress(OSError):
                st = os.lstat(p)
                if stat.S_ISREG(st.st_mode):
                    p.unlink()
                    removed += 1
                    freed += st.st_size
        for d in dirs:
            dp = Path(root, d)
            if dp.is_symlink():
                continue
            with contextlib.suppress(OSError):
                dp.rmdir()
    return {"path": str(target), "removed_files": removed, "freed_bytes": freed}


def _detect_default_shell() -> str:
    raw = os.environ.get("SHELL", "").strip()
    if raw:
        name = Path(raw).name.lower()
        if name in ("zsh", "bash", "fish"):
            return name
    if os.name == "nt" or sys.platform == "win32":
        return "powershell"
    for cand in ("zsh", "bash", "fish"):
        if shutil.which(cand) is not None:
            return cand
    if shutil.which("pwsh") is not None or shutil.which("powershell") is not None:
        return "powershell"
    return "bash"


def reload_daemon_if_running(home: Path | None = None) -> dict[str, Any]:
    """Reload the active Hedgerow daemon (via OS service manager or stop+start)."""
    from hedgerow.service import service_restart_if_active

    handled, svc_rc, svc_msg = service_restart_if_active(home=home)
    if handled:
        return {
            "running": True,
            "reloaded": svc_rc == 0,
            "method": "service",
            "returncode": svc_rc,
            "detail": svc_msg,
        }

    st = read_daemon_state()
    if st is None:
        return {
            "running": False,
            "reloaded": False,
            "method": "none",
            "returncode": 0,
            "detail": "hedgerow daemon is not running",
        }
    url = str(st.get("url", ""))
    if not url or query_health(url, timeout=1.0, nonce=_state_nonce(st)) is None:
        return {
            "running": False,
            "reloaded": False,
            "method": "none",
            "returncode": 0,
            "detail": "hedgerow daemon is not running",
        }

    cfg_src_raw = st.get("config_source")
    explicit_cfg: Path | None = None
    if isinstance(cfg_src_raw, str) and cfg_src_raw.strip():
        candidate = Path(cfg_src_raw)
        if candidate.is_file() and not candidate.is_symlink():
            explicit_cfg = candidate
    try:
        cfg = load_config(explicit_cfg)
    except ConfigError as exc:
        return {
            "running": True,
            "reloaded": False,
            "method": "restart",
            "returncode": 2,
            "detail": str(exc),
        }

    parsed = urllib.parse.urlparse(url)
    bind_host = parsed.hostname if parsed.hostname is not None else cfg.proxy.host
    try:
        bind_port = parsed.port if parsed.port is not None else cfg.proxy.port
    except ValueError:
        bind_port = cfg.proxy.port
    allow_remote = cfg.proxy.allow_non_loopback
    if not allow_remote and not bkt_proxy.is_loopback(bind_host):
        return {
            "running": True,
            "reloaded": False,
            "method": "restart",
            "returncode": 2,
            "detail": (
                f"refusing to bind non-loopback host {bind_host!r} without allow_non_loopback"
            ),
        }
    try:
        lock_ctx = _daemon_lock()
    except (OSError, ConfigError) as exc:
        return {
            "running": True,
            "reloaded": False,
            "method": "restart",
            "returncode": 2,
            "detail": str(exc),
        }
    with lock_ctx:
        down_rc, down_msg = _daemon_down_unlocked()
        if down_rc != 0:
            return {
                "running": True,
                "reloaded": False,
                "method": "restart",
                "returncode": down_rc,
                "detail": down_msg,
            }
        up_rc, up_msg = _daemon_up_unlocked(
            cfg,
            bind_host,
            bind_port,
            explicit_config=explicit_cfg,
            allow_remote=allow_remote,
        )
    return {
        "running": True,
        "reloaded": up_rc == 0,
        "method": "restart",
        "returncode": up_rc,
        "detail": up_msg,
    }


def enable_workstation(
    *,
    dry_run: bool = False,
    home: Path | None = None,
    shell: str | None = None,
) -> dict[str, Any]:
    """Install the per-user daemon service and shell hook (or preview when dry_run=True)."""
    from hedgerow.service import service_install

    if shell is None or shell == "auto":
        chosen_shell = _detect_default_shell()
    else:
        chosen_shell = shell.strip().lower()
    if chosen_shell not in ("zsh", "bash", "fish", "powershell"):
        return {
            "ok": False,
            "dry_run": dry_run,
            "shell": chosen_shell,
            "service": {"ok": False, "returncode": 2, "detail": "skipped (unsupported shell)"},
            "shell_hook": {
                "ok": False,
                "returncode": 2,
                "path": None,
                "detail": f"unsupported shell: {chosen_shell}",
            },
        }

    svc_rc, svc_msg = service_install(dry_run=dry_run, home=home)
    profile_path = _default_shell_profile(chosen_shell, home=home)
    shell_rc, shell_msg = shell_install(chosen_shell, dry_run=dry_run, path=profile_path)
    return {
        "ok": svc_rc == 0 and shell_rc == 0,
        "dry_run": dry_run,
        "shell": chosen_shell,
        "service": {"ok": svc_rc == 0, "returncode": svc_rc, "detail": svc_msg},
        "shell_hook": {
            "ok": shell_rc == 0,
            "returncode": shell_rc,
            "path": str(profile_path),
            "detail": shell_msg,
        },
    }
