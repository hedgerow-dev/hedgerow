"""Background daemon lifecycle, status, doctor checks, and shell integration."""

from __future__ import annotations

import contextlib
import importlib.metadata
import importlib.util
import json
import os
import pickle
import signal
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from buckthorn import cli as bkt_cli
from buckthorn import lock as bkt_lock
from buckthorn import osv as bkt_osv
from buckthorn import proxy as bkt_proxy

from hedgerow import __version__
from hedgerow.config import (
    ConfigError,
    HedgerowConfig,
    ensure_private_dir,
    read_audit_events,
    state_dir,
    write_private_json,
)

BYPASS_ENV_VARS = (
    "PIP_EXTRA_INDEX_URL",
    "UV_EXTRA_INDEX_URL",
    "PIP_FIND_LINKS",
    "UV_FIND_LINKS",
    "UV_INDEX",
)
_PROXY_ENV_KEYS = ("PIP_INDEX_URL", "UV_DEFAULT_INDEX", "npm_config_registry", "HF_ENDPOINT")
_MAX_HEALTH_BYTES = 64 * 1024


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


def _loopback_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def query_health(url: str, timeout: float = 1.5) -> dict[str, Any] | None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    target = url.rstrip("/") + "/healthz"
    req = urllib.request.Request(target, method="GET")  # noqa: S310
    try:
        with _loopback_opener().open(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            if resp.headers.get("X-Hedgerow-Proxy") != "active":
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
    return True


def _read_raw_state(path: Path) -> dict[str, Any] | None:
    if not path.exists() or path.is_symlink():
        return None
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_HEALTH_BYTES:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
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
) -> bkt_proxy.ProxyConfig:
    ps = config.proxy
    max_bytes = bkt_proxy.parse_byte_size(ps.max_bytes)
    cache_max_bytes = bkt_proxy.parse_byte_size(ps.cache_max_bytes)
    min_age_s = int(bkt_lock.parse_min_age(ps.min_age)) if ps.min_age else 0
    allow: list[dict[str, str]] = []
    ack: list[dict[str, str]] = []
    if ps.allowlist is not None:
        allow, ack = bkt_cli._load_allowlist_file(ps.allowlist)
    return bkt_proxy.ProxyConfig(
        pypi_upstream=ps.pypi_upstream,
        npm_upstream=ps.npm_upstream,
        hf_upstream=ps.hf_upstream,
        max_bytes=max_bytes,
        cache_dir=ps.effective_cache_dir(),
        cache_max_bytes=cache_max_bytes,
        min_age_seconds=min_age_s,
        enable_hayward=True,
        osv_snapshot=osv_snapshot,
        allow_entries=allow,
        ack_entries=ack,
    )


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
            proxy_cfg = build_proxy_config(config, snap)
            server, _state, base_url = bkt_proxy.start_server(
                proxy_cfg,
                host=host,
                port=port,
                allow_non_loopback=config.proxy.allow_non_loopback,
            )

            stop_started = threading.Event()

            def _request_stop(_signum: int, _frame: Any) -> None:
                if not stop_started.is_set():
                    stop_started.set()
                    threading.Thread(target=server.shutdown, daemon=True).start()

            signal.signal(signal.SIGTERM, _request_stop)
            signal.signal(signal.SIGINT, _request_stop)

            bound_host, bound_port = server.server_address[:2]
            my_pid = os.getpid()
            write_private_json(
                target_state,
                {
                    "pid": my_pid,
                    "host": bound_host,
                    "port": bound_port,
                    "url": base_url,
                    "started_at": datetime.now(UTC).isoformat(),
                    "config_source": str(config.source) if config.source else None,
                },
            )
            try:
                server.serve_forever()
            finally:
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
    try:
        import fcntl
    except ImportError:
        yield
        return
    ensure_private_dir(state_dir())
    lock_file = daemon_lock_path()
    if lock_file.is_symlink():
        raise ConfigError(f"refusing symlink daemon lock: {lock_file}")
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_file, flags, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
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
        target_state = daemon_state_path()
        existing = read_daemon_state(target_state)
        if existing is not None:
            url = str(existing.get("url", ""))
            if url and query_health(url) is not None:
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
        try:
            proc = subprocess.Popen(  # noqa: S603
                cmd,
                cwd=str(state_dir()),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=log_fd,
                start_new_session=True,
            )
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
                if url and query_health(url, timeout=0.5) is not None:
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


def daemon_down(state_path: Path | None = None) -> tuple[int, str]:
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
    if not url or query_health(url, timeout=1.0) is None:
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

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            with contextlib.suppress(OSError):
                target.unlink(missing_ok=True)
            return 0, f"hedgerow daemon stopped (pid {pid})"
        time.sleep(0.05)

    return 1, f"hedgerow daemon (pid {pid}) did not exit within 5s"


def _osv_summary() -> dict[str, Any]:
    rc, lines = bkt_osv.status_lines(bkt_osv.default_dir())
    status = "unknown"
    for line in lines:
        if line.startswith("status: "):
            status = line.split("status: ", 1)[1].strip()
            break
    return {"ok": rc == 0 and status == "ok", "status": status, "lines": lines}


def _bypass_vars(env: Mapping[str, str]) -> list[str]:
    return [name for name in BYPASS_ENV_VARS if env.get(name, "").strip()]


def collect_status(config: HedgerowConfig, env: Mapping[str, str] | None = None) -> dict[str, Any]:
    cur_env = os.environ if env is None else env
    st = read_daemon_state()
    health = query_health(str(st["url"])) if st and st.get("url") else None
    running = st is not None and health is not None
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
            "url": st.get("url") if running and st else None,
            "started_at": st.get("started_at") if running and st else None,
            "health": health,
        },
        "osv": _osv_summary(),
        "bypass_env": _bypass_vars(cur_env),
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

    bypasses = _bypass_vars(cur_env)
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

    st = read_daemon_state()
    if st and st.get("url") and query_health(str(st["url"])) is not None:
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


def render_shell_hook(shell: str) -> str:
    tools = ("pip", "pip3", "uv", "npm", "pnpm", "yarn", "npx")
    if shell in ("zsh", "bash"):
        lines = [
            f'# hedgerow shell hook for {shell}. Add: eval "$(hedgerow shell-hook {shell})"',
            "_hedgerow_wrap() {",
            '  local tool="$1"; shift',
            '  if [ "${HEDGEROW_BYPASS:-0}" = "1" ]; then',
            '    command "$tool" "$@"',
            "    return $?",
            "  fi",
            '  local url="${HEDGEROW_PROXY_URL:-}"',
            '  if [ -z "$url" ]; then',
            '    local state_file="${XDG_STATE_HOME:-$HOME/.local/state}/hedgerow/daemon.json"',
            '    if [ -r "$state_file" ] && [ ! -L "$state_file" ]'
            " && command -v python3 >/dev/null 2>&1; then",
            "      url=$(python3 -I - \"$state_file\" <<'PY'",
            "import json, os, sys, urllib.request",
            "try:",
            "    p = sys.argv[1]",
            "    if os.path.islink(p):",
            "        raise SystemExit(0)",
            "    d = json.load(open(p, encoding='utf-8'))",
            "    pid = d.get('pid')",
            "    u = str(d.get('url', '')).rstrip('/')",
            "    if (",
            "        isinstance(pid, int) and not isinstance(pid, bool) and pid > 0",
            "        and u.startswith(('http://', 'https://'))",
            "    ):",
            "        os.kill(pid, 0)",
            "        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))",
            "        with op.open(u + '/healthz', timeout=0.4) as r:",
            "            if r.status == 200 and r.headers.get('X-Hedgerow-Proxy') == 'active':",
            "                print(u)",
            "except Exception:",
            "    pass",
            "PY",
            "      )",
            "    fi",
            "  fi",
            '  if [ -n "$url" ]; then',
            '    PIP_INDEX_URL="${url%/}/pypi/" \\',
            '    UV_DEFAULT_INDEX="${url%/}/pypi/" \\',
            '    npm_config_registry="${url%/}/npm/" \\',
            '    YARN_NPM_REGISTRY_SERVER="${url%/}/npm/" \\',
            '    HF_ENDPOINT="${url%/}/hf" \\',
            '    HF_HUB_DISABLE_XET="1" \\',
            '    command "$tool" "$@"',
            "  else",
            '    hedgerow run -- "$tool" "$@"',
            "  fi",
            "}",
        ]
        for tool in tools:
            lines.append(f'{tool}() {{ _hedgerow_wrap "{tool}" "$@"; }}')
        return "\n".join(lines) + "\n"

    if shell == "fish":
        lines = [
            "# hedgerow shell hook for fish. Add: hedgerow shell-hook fish | source",
            "function _hedgerow_wrap",
            "    set -l tool $argv[1]",
            "    set -l rest $argv[2..-1]",
            '    if test "$HEDGEROW_BYPASS" = "1"',
            "        command $tool $rest",
            "        return $status",
            "    end",
            '    set -l url "$HEDGEROW_PROXY_URL"',
            '    if test -z "$url"',
            "        set -l base_state $XDG_STATE_HOME",
            '        if test -z "$base_state"',
            '            set base_state "$HOME/.local/state"',
            "        end",
            '        set -l state_file "$base_state/hedgerow/daemon.json"',
            '        if test -r "$state_file"; and not test -L "$state_file";'
            " and command -q python3",
            '            set url (python3 -I -c "import json,os,sys,urllib.request; '
            "p=sys.argv[1]; "
            "sys.exit(0) if os.path.islink(p) else None; "
            "d=json.load(open(p,encoding='utf-8')); pid=d.get('pid'); "
            "u=str(d.get('url','')).rstrip('/'); "
            "ok=isinstance(pid,int) and not isinstance(pid,bool) and pid>0 "
            "and u.startswith(('http://','https://')); "
            "sys.exit(0) if not ok else None; os.kill(pid,0); "
            "op=urllib.request.build_opener(urllib.request.ProxyHandler({})); "
            "r=op.open(u+'/healthz',timeout=0.4); "
            "print(u) if r.status==200 and r.headers.get('X-Hedgerow-Proxy')=='active' "
            'else None" "$state_file" 2>/dev/null)',
            "        end",
            "    end",
            '    if test -n "$url"',
            '        set -l clean (string trim -r -c / "$url")',
            "        begin",
            '            set -lx PIP_INDEX_URL "$clean/pypi/"',
            '            set -lx UV_DEFAULT_INDEX "$clean/pypi/"',
            '            set -lx npm_config_registry "$clean/npm/"',
            '            set -lx YARN_NPM_REGISTRY_SERVER "$clean/npm/"',
            '            set -lx HF_ENDPOINT "$clean/hf"',
            "            set -lx HF_HUB_DISABLE_XET 1",
            "            command $tool $rest",
            "        end",
            "    else",
            "        hedgerow run -- $tool $rest",
            "    end",
            "end",
        ]
        for tool in tools:
            lines.append(f"function {tool}; _hedgerow_wrap {tool} $argv; end")
        return "\n".join(lines) + "\n"

    raise ValueError(f"unsupported shell: {shell}")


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
