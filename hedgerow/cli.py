"""Unified CLI wrapping Buckthorn and Hayward.

hedgerow run [flags] -- <command...>
hedgerow init | audit | allow | cache | up | down | ui | status | doctor | shell-hook | config | log
hedgerow proxy | check | diff | env | osv | guard | hook | hf | mcp ...
hedgerow scan | hub | verify | receipt | lock ...
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import importlib.machinery
import importlib.metadata
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hedgerow import __version__
from hedgerow.allow import (
    DEFAULT_ALLOWLIST_NAME,
    add_ack_entry,
    add_allow_entry,
    last_blocked_event,
    list_entries,
    parse_expires,
    remove_entries,
)
from hedgerow.audit import AuditError, audit_repo, render_sarif, render_text
from hedgerow.config import (
    FAIL_ON_CHOICES,
    MODE_CHOICES,
    ConfigError,
    HedgerowConfig,
    _is_within,
    append_audit_event,
    config_dir,
    load_config,
    read_audit_events,
    starter_config_toml,
    state_dir,
    update_user_config,
    validate_remote_code,
    validate_upstream_url,
    write_private_text,
)
from hedgerow.daemon import (
    BYPASS_ENV_VARS,
    _state_nonce,
    build_proxy_config,
    cache_clear,
    cache_status,
    collect_shell_status,
    collect_status,
    daemon_down,
    daemon_pause,
    daemon_resume,
    daemon_up,
    enable_workstation,
    query_health,
    read_daemon_state,
    reload_daemon_if_running,
    render_shell_hook,
    resolve_osv_snapshot,
    run_doctor,
    serve_daemon,
    shell_install,
)
from hedgerow.service import (
    SERVICE_PLATFORMS,
    service_install,
    service_status,
    service_uninstall,
)

_BUCKTHORN_COMMANDS = frozenset({"proxy", "check", "diff", "env", "osv", "guard", "hook", "hf"})
_HAYWARD_COMMANDS = frozenset({"scan", "hub", "verify", "receipt", "lock", "explain"})
_SUMMARY_KEYS = (
    "clean_scans",
    "clean_cache_hits",
    "disk_cache_hits",
    "blocked_flagged",
    "blocked_not_verified",
    "blocked_osv",
    "blocked_size_cap",
    "blocked_disallowed_url",
    "filtered_min_age",
)

_USAGE = """usage: hedgerow [-h] [-V] <command> [args...]

Unified local proxy, package checker, and model load guard.

commands:
  run         run a command with Buckthorn's proxy and Hayward's load guard
  enable      install per-user auto-start service and shell hook in one step
  init        set up hedgerow.toml, Buckthorn CI/pre-commit, and optional Claude hook
  audit       scan lockfiles, MCP configs, agent files, and model files in one report
  allow       manage allow and hash-pinned acknowledge_unverified entries
  agent       install, uninstall, or inspect coding-agent hooks
  cache       show or clear the clean artifact proxy cache
  up            start the background localhost proxy daemon
  down          stop the background localhost proxy daemon
  pause         temporarily bypass the daemon proxy (e.g. 15m or until 09:00)
  resume        resume a paused daemon proxy immediately
  ui            open the local web dashboard (loopback only, zero telemetry)
  status        show daemon, OSV snapshot, and config status
  doctor        verify proxy, Hayward detection, OSV snapshot, and environment
  shell-hook    print zsh, bash, fish, or powershell functions to protect package installs
  shell-install install or remove the fenced hedgerow shell hook in a profile
  shell-status  check shell hook and agent integration status
  service       install, uninstall, or inspect per-user daemon auto-start
  mcp           start unified Buckthorn, Hayward, and hedgerow_audit MCP server
  mcp-wrap      wrap a stdio MCP server with poisoning, rug-pull, and policy guards
  mcp-proxy     proxy a Streamable HTTP or SSE MCP server with runtime guards
  mcp-policy    create or validate pinfold.dev/mcp-guardrails/v1 MCP policy files
  config        init, show, or set hedgerow.toml configuration
  log           show recent audit events from hedgerow run

Buckthorn pass-through:
  proxy, check, diff, env, osv, guard, hook, hf

Hayward pass-through:
  scan, hub, verify, receipt, lock, explain

options:
  -h, --help     show this help message and exit
  -V, --version  show hedgerow, buckthorn, and hayward versions
"""

_SITECUSTOMIZE_CODE = (
    "import importlib.machinery, importlib.util, os, sys\n"
    "_self_dir = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))\n"
    "if os.environ.get('HAYWARD_GUARD', '').lower() not in ('off', '0', 'false'):\n"
    "    try:\n"
    "        import hayward.guard  # noqa: F401\n"
    "    except Exception:\n"
    "        _raw_fb = os.environ.get('HEDGEROW_FALLBACK_PATHS', '')\n"
    "        _fallback = [p for p in _raw_fb.split(os.pathsep) if p]\n"
    "        for _p in _fallback:\n"
    "            if _p not in sys.path:\n"
    "                sys.path.append(_p)\n"
    "        try:\n"
    "            import hayward.guard  # noqa: F401\n"
    "        except Exception as _exc:\n"
    "            sys.stderr.write(f'hedgerow: failed to activate hayward.guard: {_exc}\\n')\n"
    "            sys.stderr.flush()\n"
    "            os._exit(2)\n"
    "_other_paths = [\n"
    "    p for p in sys.path\n"
    "    if os.path.realpath(os.path.abspath(p or '.')) != _self_dir\n"
    "]\n"
    "_spec = importlib.machinery.PathFinder.find_spec('sitecustomize', _other_paths)\n"
    "if _spec and _spec.loader is not None:\n"
    "    _mod = importlib.util.module_from_spec(_spec)\n"
    "    _spec.loader.exec_module(_mod)\n"
)


def _fallback_site_paths() -> str:
    paths: list[str] = []
    for mod_name in ("hayward", "buckthorn"):
        spec = importlib.machinery.PathFinder.find_spec(mod_name)
        if spec and spec.origin:
            root = str(Path(spec.origin).resolve().parent.parent)
            if root not in paths:
                paths.append(root)
    return os.pathsep.join(paths)


def _warn_daemon_reload() -> None:
    if read_daemon_state() is not None:
        print(
            "hedgerow: note: daemon is running; "
            "run 'hedgerow down && hedgerow up' to apply changes",
            file=sys.stderr,
        )


def _reload_or_warn_daemon() -> None:
    st = read_daemon_state()
    if st is None:
        return
    url = str(st.get("url") or "")
    if url and query_health(url, timeout=1.0, nonce=_state_nonce(st)) is not None:
        res = reload_daemon_if_running()
        if res.get("reloaded"):
            print(
                f"hedgerow: reloaded running daemon ({res.get('method')})",
                file=sys.stderr,
            )
            return
    _warn_daemon_reload()


def _version_line() -> str:
    bkt = importlib.metadata.version("buckthorn")
    hw = importlib.metadata.version("hayward")
    return f"hedgerow {__version__} (buckthorn {bkt}, hayward {hw})"


def _format_summary(stats: dict[str, Any]) -> str | None:
    scans = int(stats.get("clean_scans", 0))
    cached = int(stats.get("clean_cache_hits", 0)) + int(stats.get("disk_cache_hits", 0))
    blocked = (
        int(stats.get("blocked_flagged", 0))
        + int(stats.get("blocked_not_verified", 0))
        + int(stats.get("blocked_osv", 0))
        + int(stats.get("blocked_size_cap", 0))
        + int(stats.get("blocked_disallowed_url", 0))
    )
    held = int(stats.get("filtered_min_age", 0))
    if not (scans or cached or blocked or held):
        return None
    parts = [f"{scans} scanned", f"{cached} cached", f"{blocked} blocked"]
    if held:
        parts.append(f"{held} held (min-age)")
    return "hedgerow: " + ", ".join(parts)


def _extract_blocks(proxy_state: Any) -> list[dict[str, Any]]:
    if proxy_state is None or not hasattr(proxy_state, "events_since"):
        return []
    raw = proxy_state.events_since(0)
    if not isinstance(raw, Mapping):
        return []
    events = raw.get("events")
    if not isinstance(events, list):
        return []
    blocks: list[dict[str, Any]] = []
    for ev in events:
        if not isinstance(ev, Mapping):
            continue
        verdict = ev.get("verdict")
        if verdict is None or verdict in ("clean", "cached"):
            continue
        rules_raw = ev.get("rules") or []
        rule_ids = [
            str(r["rule_id"]) for r in rules_raw if isinstance(r, Mapping) and r.get("rule_id")
        ]
        blocks.append(
            {
                "ecosystem": str(ev.get("ecosystem") or ""),
                "artifact": str(ev.get("artifact") or ""),
                "sha256": str(ev.get("sha256") or ""),
                "verdict": str(verdict),
                "rule_ids": rule_ids,
            }
        )
    return blocks


def _run(argv: list[str]) -> int:
    from buckthorn import cli as bkt_cli
    from buckthorn import lock, osv
    from buckthorn import proxy as proxy_mod

    parser = argparse.ArgumentParser(
        prog="hedgerow run",
        description=(
            "Run a command with Buckthorn's localhost proxy and Hayward's load guard active."
        ),
    )
    parser.add_argument("--config", type=Path, default=None, help="path to hedgerow.toml")
    parser.add_argument("--no-config", action="store_true", help="ignore user config.toml")
    parser.add_argument("--no-proxy", action="store_true", help="disable the localhost proxy")
    parser.add_argument("--host", default=None, help="loopback bind host (default: 127.0.0.1)")
    parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="allow binding a non-loopback host",
    )
    parser.add_argument(
        "--min-age",
        metavar="AGE",
        default=None,
        help=(
            f"hold back PyPI or npm releases younger than AGE (90m, 48h, 7d); "
            f"defaults to config or ${lock.MIN_AGE_ENV}"
        ),
    )
    osv_group = parser.add_mutually_exclusive_group()
    osv_group.add_argument(
        "--osv",
        dest="osv",
        action="store_const",
        const=True,
        default=None,
        help=f"check the offline OSV malware snapshot (default: config or ${osv.ENABLE_ENV})",
    )
    osv_group.add_argument(
        "--no-osv",
        dest="osv",
        action="store_const",
        const=False,
        help="skip the offline OSV malware snapshot",
    )
    parser.add_argument("--allowlist", type=Path, default=None, help="Buckthorn allowlist JSON")
    parser.add_argument("--cache-dir", type=Path, default=None, help="clean artifact cache folder")
    parser.add_argument("--no-cache", action="store_true", help="disable the clean artifact cache")
    parser.add_argument("--cache-max-bytes", default=None, help="max clean cache size")
    parser.add_argument("--max-bytes", default=None, help="max buffered scan size")
    parser.add_argument("--pypi-upstream", default=None, help="custom PyPI Simple index URL")
    parser.add_argument("--npm-upstream", default=None, help="custom npm registry URL")
    parser.add_argument("--hf-upstream", default=None, help="custom Hugging Face Hub URL")
    parser.add_argument(
        "--fresh",
        action="store_true",
        help="bypass local pip, uv, and npm caches so installs pass through the proxy",
    )
    parser.add_argument("--quiet", action="store_true", help="suppress summary and warnings")
    parser.add_argument("--audit-log", type=Path, default=None, help="override audit.jsonl path")
    parser.add_argument("--no-audit-log", action="store_true", help="do not write audit events")

    parser.add_argument("--no-guard", action="store_true", help="disable hayward.guard")
    parser.add_argument("--mode", choices=MODE_CHOICES, default=None)
    parser.add_argument("--fail-on", choices=FAIL_ON_CHOICES, default=None)
    parser.add_argument(
        "--strict", action="store_true", default=None, help="refuse unvouched loads"
    )
    vet_group = parser.add_mutually_exclusive_group()
    vet_group.add_argument(
        "--vet-remote-code",
        dest="vet_remote_code",
        action="store_const",
        const=True,
        default=None,
        help="vet unallowlisted trust_remote_code files with Buckthorn instead of failing closed",
    )
    vet_group.add_argument(
        "--no-vet-remote-code",
        dest="vet_remote_code",
        action="store_const",
        const=False,
        help="refuse unallowlisted trust_remote_code files fail-closed (default)",
    )
    parser.add_argument(
        "--remote-code",
        action="append",
        default=[],
        metavar="REPO",
        help="allow trust_remote_code from this repo id (may be repeated)",
    )

    if "--" in argv:
        split = argv.index("--")
        flag_args, cmd = argv[:split], argv[split + 1 :]
    else:
        flag_args, cmd = argv, []
    args = parser.parse_args(flag_args)
    if not cmd:
        print("hedgerow run: missing command after --", file=sys.stderr)
        return 2

    try:
        cfg = load_config(args.config, no_config=args.no_config)
        if args.pypi_upstream is not None:
            cfg.proxy.pypi_upstream = validate_upstream_url(args.pypi_upstream, "--pypi-upstream")
        if args.npm_upstream is not None:
            cfg.proxy.npm_upstream = validate_upstream_url(args.npm_upstream, "--npm-upstream")
        if args.hf_upstream is not None:
            cfg.proxy.hf_upstream = validate_upstream_url(args.hf_upstream, "--hf-upstream")
        if args.remote_code:
            validated = validate_remote_code(args.remote_code, "--remote-code")
            cfg.guard.remote_code = [*cfg.guard.remote_code, *validated]
    except ConfigError as exc:
        print(f"hedgerow run: {exc}", file=sys.stderr)
        return 2

    proxy_enabled = cfg.proxy.enabled and not args.no_proxy
    guard_enabled = cfg.guard.enabled and not args.no_guard
    if args.host is not None:
        cfg.proxy.host = args.host
    if args.allow_non_loopback:
        cfg.proxy.allow_non_loopback = True
    if args.min_age is not None:
        cfg.proxy.min_age = args.min_age
    elif not cfg.proxy.min_age and os.environ.get(lock.MIN_AGE_ENV, "").strip():
        cfg.proxy.min_age = os.environ[lock.MIN_AGE_ENV].strip()
    if args.osv is not None:
        cfg.proxy.osv = args.osv
    if args.allowlist is not None:
        cfg.proxy.allowlist = args.allowlist
    if args.no_cache:
        cfg.proxy.cache_enabled = False
    elif args.cache_dir is not None:
        cfg.proxy.cache_enabled = True
        cfg.proxy.cache_dir = args.cache_dir
    if args.cache_max_bytes is not None:
        cfg.proxy.cache_max_bytes = args.cache_max_bytes
    if args.max_bytes is not None:
        cfg.proxy.max_bytes = args.max_bytes

    if args.mode is not None:
        cfg.guard.mode = args.mode
    if args.fail_on is not None:
        cfg.guard.fail_on = args.fail_on
    if args.strict is True:
        cfg.guard.strict = True
    if args.vet_remote_code is not None:
        cfg.guard.vet_remote_code = args.vet_remote_code

    if args.no_audit_log:
        cfg.audit_enabled = False
    elif args.audit_log is not None:
        cfg.audit_enabled = True
        cfg.audit_log = args.audit_log

    env = os.environ.copy()
    if proxy_enabled:
        from hedgerow.daemon import is_npm_pnpm_bypass_key

        bypasses = [
            k
            for k in env
            if env.get(k, "").strip() and (k in BYPASS_ENV_VARS or is_npm_pnpm_bypass_key(k))
        ]
        for k in list(bypasses):
            env.pop(k, None)
        for k in BYPASS_ENV_VARS:
            env.pop(k, None)
        if bypasses and not args.quiet:
            names = ", ".join(sorted(bypasses))
            print(
                f"hedgerow: warning: {names} set; stripped so installs use the proxy",
                file=sys.stderr,
            )

    if args.fresh:
        env["PIP_NO_CACHE_DIR"] = "1"
        env["UV_NO_CACHE"] = "1"
        env["npm_config_prefer_online"] = "true"

    if guard_enabled:
        env["HAYWARD_GUARD"] = "on"
        env["HAYWARD_GUARD_MODE"] = cfg.guard.mode
        env["HAYWARD_GUARD_FAIL_ON"] = cfg.guard.fail_on
        env["HAYWARD_GUARD_STRICT"] = "1" if cfg.guard.strict else "0"
        env["HAYWARD_GUARD_VET_REMOTE_CODE"] = "1" if cfg.guard.vet_remote_code else "0"
        env["HAYWARD_GUARD_REMOTE_CODE"] = ",".join(cfg.guard.remote_code)
        fallback = _fallback_site_paths()
        if fallback:
            env["HEDGEROW_FALLBACK_PATHS"] = fallback
    else:
        env["HAYWARD_GUARD"] = "off"

    proxy_state = None
    snapshot: dict[str, Any] = {}
    blocks: list[dict[str, Any]] = []
    exit_code = 2
    with contextlib.ExitStack() as stack:
        if guard_enabled:
            tmp_dir = stack.enter_context(tempfile.TemporaryDirectory(prefix="hedgerow-run-"))
            (Path(tmp_dir) / "sitecustomize.py").write_text(_SITECUSTOMIZE_CODE, encoding="utf-8")
            existing = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = f"{tmp_dir}{os.pathsep}{existing}" if existing else tmp_dir

        if proxy_enabled:
            try:
                osv_state = stack.enter_context(osv.consult(cfg.proxy.osv))
                snap = resolve_osv_snapshot(osv_state, quiet=args.quiet)
                proxy_cfg = build_proxy_config(cfg, snap)
                server, proxy_state, base_url = proxy_mod.start_server(
                    proxy_cfg,
                    host=cfg.proxy.host,
                    port=0,
                    allow_non_loopback=cfg.proxy.allow_non_loopback,
                )
            except (OSError, ValueError, ConfigError, bkt_cli.InputError, osv.SnapshotError) as exc:
                print(f"hedgerow run: {exc}", file=sys.stderr)
                return 2

            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            def _stop_proxy() -> None:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)

            stack.callback(_stop_proxy)
            env.update(proxy_mod.proxy_env_vars(base_url))
            pypi_url = f"{base_url.rstrip('/')}/pypi/"
            npm_url = f"{base_url.rstrip('/')}/npm/"
            env["PDM_PYPI_URL"] = pypi_url
            env["YARN_NPM_REGISTRY_SERVER"] = npm_url
            env["BUN_CONFIG_REGISTRY"] = npm_url
            env["YARN_REGISTRY"] = npm_url

        try:
            proc = subprocess.run(cmd, env=env, shell=False)  # noqa: S603
            exit_code = proc.returncode
        except KeyboardInterrupt:
            exit_code = 130
        except OSError as exc:
            print(f"hedgerow run: could not execute {cmd[0]}: {exc}", file=sys.stderr)
            exit_code = 2
        finally:
            if proxy_state is not None:
                snapshot = proxy_state.health_snapshot()
                blocks = _extract_blocks(proxy_state)

    if not args.quiet and snapshot:
        summary = _format_summary(snapshot)
        if summary:
            print(summary, file=sys.stderr)

    audit_path = cfg.effective_audit_log()
    if audit_path is not None:
        counts = {k: int(snapshot.get(k, 0)) for k in _SUMMARY_KEYS} if snapshot else {}
        audit_event: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "event": "run",
            "cmd": Path(cmd[0]).name,
            "exit_code": exit_code,
            "proxy_enabled": proxy_enabled,
            "guard_enabled": guard_enabled,
            "counts": counts,
        }
        if blocks:
            audit_event["blocks"] = blocks
        with contextlib.suppress(OSError, ConfigError):
            append_audit_event(audit_path, audit_event)

    return exit_code


def _cmd_up(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hedgerow up")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--no-config", action="store_true")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--allow-non-loopback", action="store_true")
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config, no_config=args.no_config)
    except ConfigError as exc:
        print(f"hedgerow up: {exc}", file=sys.stderr)
        return 2
    rc, msg = daemon_up(
        cfg,
        host=args.host,
        port=args.port,
        explicit_config=args.config,
        allow_non_loopback=args.allow_non_loopback,
    )
    stream = sys.stdout if rc == 0 else sys.stderr
    print(msg, file=stream)
    return rc


def _cmd_down(argv: list[str]) -> int:
    argparse.ArgumentParser(prog="hedgerow down").parse_args(argv)
    rc, msg = daemon_down()
    stream = sys.stdout if rc == 0 else sys.stderr
    print(msg, file=stream)
    return rc


def _cmd_pause(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hedgerow pause")
    parser.add_argument("duration", nargs="+", help="duration (15m, 1h, 2d) or 'until HH:MM'")
    args = parser.parse_args(argv)
    rc, msg = daemon_pause(" ".join(args.duration))
    stream = sys.stdout if rc == 0 else sys.stderr
    print(msg, file=stream)
    return rc


def _cmd_resume(argv: list[str]) -> int:
    argparse.ArgumentParser(prog="hedgerow resume").parse_args(argv)
    rc, msg = daemon_resume()
    stream = sys.stdout if rc == 0 else sys.stderr
    print(msg, file=stream)
    return rc


def _cmd_ui(argv: list[str]) -> int:
    from hedgerow.ui_server import run_ui_server

    parser = argparse.ArgumentParser(prog="hedgerow ui")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--no-open", action="store_true")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--no-config", action="store_true")
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config, no_config=args.no_config)
        return run_ui_server(
            cfg,
            host=args.host,
            port=args.port,
            open_browser=not args.no_open,
            explicit_config=args.config,
            no_config=args.no_config,
        )
    except (ConfigError, ValueError, OSError) as exc:
        print(f"hedgerow ui: {exc}", file=sys.stderr)
        return 2


def _cmd_serve(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hedgerow _serve")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--allow-non-loopback", action="store_true")
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        print(f"hedgerow _serve: {exc}", file=sys.stderr)
        return 2
    if args.allow_non_loopback:
        cfg.proxy.allow_non_loopback = True
    return serve_daemon(cfg, host=args.host, port=args.port)


def _cmd_status(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hedgerow status")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--no-config", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config, no_config=args.no_config)
    except ConfigError as exc:
        print(f"hedgerow status: {exc}", file=sys.stderr)
        return 2
    data = collect_status(cfg)
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    daemon = data["daemon"]
    daemon_line = (
        f"running at {daemon['url']} (pid {daemon['pid']})" if daemon["running"] else "stopped"
    )
    if daemon["running"] and daemon.get("paused"):
        daemon_line += f" (paused until {daemon['paused_until']})"
    print(f"hedgerow {data['version']} (buckthorn {data['buckthorn']}, hayward {data['hayward']})")
    print(f"daemon: {daemon_line}")
    print(f"config: {data['config_source'] or 'built-in defaults'}")
    print(f"osv: {data['osv']['status']}")
    if data["bypass_env"]:
        print(f"warning: bypass env set: {', '.join(data['bypass_env'])}")
    print(f"recent blocks (last 50 runs): {data['recent_blocks']}")
    return 0


def _cmd_doctor(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hedgerow doctor")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--no-config", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    cfg: HedgerowConfig | None = None
    cfg_err: str | None = None
    try:
        cfg = load_config(args.config, no_config=args.no_config)
    except ConfigError as exc:
        cfg_err = str(exc)
    rc, checks = run_doctor(cfg, config_error=cfg_err)
    if args.json:
        print(json.dumps({"ok": rc == 0, "checks": checks}, indent=2))
        return rc
    for chk in checks:
        print(f"[{chk['status'].upper():4}] {chk['name']}: {chk['detail']}")
    return rc


def _cmd_shell_hook(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hedgerow shell-hook")
    parser.add_argument("shell", choices=("zsh", "bash", "fish", "powershell"))
    args = parser.parse_args(argv)
    print(render_shell_hook(args.shell), end="")
    return 0


def _cmd_shell_install(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hedgerow shell-install")
    parser.add_argument("shell", choices=("zsh", "bash", "fish", "powershell"))
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--path", type=Path, default=None)
    args = parser.parse_args(argv)
    rc, msg = shell_install(
        args.shell,
        uninstall=args.uninstall,
        dry_run=args.dry_run,
        path=args.path,
    )
    stream = sys.stdout if rc == 0 else sys.stderr
    print(msg, end="" if msg.endswith("\n") else "\n", file=stream)
    return rc


def _cmd_service(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hedgerow service")
    sub = parser.add_subparsers(dest="action", required=True)
    install_p = sub.add_parser("install", help="install per-user login auto-start")
    install_p.add_argument("--platform", choices=("auto", *SERVICE_PLATFORMS), default="auto")
    install_p.add_argument("--dry-run", action="store_true")
    install_p.add_argument("--config", type=Path, default=None)
    uninstall_p = sub.add_parser("uninstall", help="remove per-user login auto-start")
    uninstall_p.add_argument("--platform", choices=("auto", *SERVICE_PLATFORMS), default="auto")
    uninstall_p.add_argument("--dry-run", action="store_true")
    status_p = sub.add_parser("status", help="show per-user login auto-start status")
    status_p.add_argument("--platform", choices=("auto", *SERVICE_PLATFORMS), default="auto")
    status_p.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.action == "install":
            rc, msg = service_install(
                args.platform,
                dry_run=args.dry_run,
                config_path=args.config,
            )
            stream = sys.stdout if rc == 0 else sys.stderr
            print(msg, end="" if msg.endswith("\n") else "\n", file=stream)
            return rc
        if args.action == "uninstall":
            rc, msg = service_uninstall(args.platform, dry_run=args.dry_run)
            stream = sys.stdout if rc == 0 else sys.stderr
            print(msg, end="" if msg.endswith("\n") else "\n", file=stream)
            return rc
        data = service_status(args.platform)
    except (ConfigError, OSError) as exc:
        print(f"hedgerow service {args.action}: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    state = "installed" if data["installed"] else "not installed"
    print(f"{data['platform']}: {state} ({data['target']}) - {data['detail']}")
    return 0


def _cmd_shell_status(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hedgerow shell-status")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    data = collect_shell_status()
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    for target in data["targets"]:
        print(f"{target['name']}: {target['status']} ({target['path']})")
    return 0


def _cmd_config(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hedgerow config")
    sub = parser.add_subparsers(dest="action", required=True)
    init_p = sub.add_parser("init", help="write a starter config file")
    init_p.add_argument("--path", type=Path, default=None)
    init_p.add_argument("--force", action="store_true")
    show_p = sub.add_parser("show", help="print the resolved configuration")
    show_p.add_argument("--config", type=Path, default=None)
    show_p.add_argument("--no-config", action="store_true")
    show_p.add_argument("--json", action="store_true")
    set_p = sub.add_parser("set", help="update a supported configuration key")
    set_p.add_argument("key")
    set_p.add_argument("value")
    set_p.add_argument("--path", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.action == "init":
        target = args.path.expanduser() if args.path else config_dir() / "config.toml"
        mode = 0o600 if _is_within(target.parent, config_dir()) else 0o644
        try:
            write_private_text(target, starter_config_toml(), force=args.force, mode=mode)
        except (ConfigError, OSError) as exc:
            print(f"hedgerow config init: {exc}", file=sys.stderr)
            return 2
        print(f"wrote {target}")
        return 0

    if args.action == "set":
        try:
            target, _cfg = update_user_config(args.key, args.value, path=args.path)
        except (ConfigError, OSError) as exc:
            print(f"hedgerow config set: {exc}", file=sys.stderr)
            return 2
        print(f"set {args.key} in {target}")
        _warn_daemon_reload()
        return 0

    try:
        cfg = load_config(args.config, no_config=args.no_config)
    except ConfigError as exc:
        print(f"hedgerow config show: {exc}", file=sys.stderr)
        return 2
    data = cfg.to_dict()
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    print(f"source: {data['source'] or 'built-in defaults'}")
    p = data["proxy"]
    print(
        f"proxy: enabled={p['enabled']} {p['host']}:{p['port']} "
        f"min_age={p['min_age'] or 'none'} osv={p['osv']}"
    )
    g = data["guard"]
    print(
        f"guard: enabled={g['enabled']} mode={g['mode']} fail_on={g['fail_on']} "
        f"vet_remote_code={g['vet_remote_code']}"
    )
    a = data["audit"]
    print(f"audit: enabled={a['enabled']} path={a['path']}")
    return 0


def _sanitize_terminal(value: Any) -> str:
    """Strip ANSI escape sequences and ASCII control characters before terminal output."""
    text = str(value if value is not None else "")
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
    text = re.sub(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)", "", text)
    return "".join(ch for ch in text if ord(ch) >= 0x20 and ord(ch) != 0x7F)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _clean_package_name(artifact: str) -> str:
    name = artifact.strip()
    for suffix in (".whl", ".tar.gz", ".tgz", ".zip"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    if "-" in name and "/" not in name:
        return name.split("-", 1)[0]
    return name


def _cmd_log(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hedgerow log")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--no-config", action="store_true")
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--path", type=Path, default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.path is not None:
            target = args.path.expanduser()
        else:
            cfg = load_config(args.config, no_config=args.no_config)
            target = cfg.effective_audit_log() or (state_dir() / "audit.jsonl")
        events = read_audit_events(target, limit=args.limit)
    except ConfigError as exc:
        print(f"hedgerow log: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(events, indent=2))
        return 0
    if not events:
        print("no audit events yet")
        return 0
    for ev in events:
        if ev.get("event") == "block":
            raw_rids = ev.get("rule_ids")
            rids_list = (
                [_sanitize_terminal(r) for r in raw_rids] if isinstance(raw_rids, list) else []
            )
            rules = ", ".join(rids_list) or _sanitize_terminal(ev.get("verdict") or "blocked")
            print(
                f"{_sanitize_terminal(ev.get('ts', ''))}  BLOCK  "
                f"{_sanitize_terminal(ev.get('artifact', '?'))}  "
                f"verdict={_sanitize_terminal(ev.get('verdict', '?'))}  rules={rules}"
            )
            continue
        counts = ev.get("counts") or {}
        blocked = (
            int(counts.get("blocked_flagged", 0))
            + int(counts.get("blocked_not_verified", 0))
            + int(counts.get("blocked_osv", 0))
            + int(counts.get("blocked_size_cap", 0))
            + int(counts.get("blocked_disallowed_url", 0))
        )
        ts_s = _sanitize_terminal(ev.get("ts", ""))
        cmd_s = _sanitize_terminal(ev.get("cmd", "?"))
        exit_s = _sanitize_terminal(ev.get("exit_code", "?"))
        print(
            f"{ts_s}  cmd={cmd_s}  exit={exit_s}  "
            f"scanned={counts.get('clean_scans', 0)}  blocked={blocked}"
        )
    return 0


def _cmd_init(argv: list[str]) -> int:
    from buckthorn import init as bkt_init

    parser = argparse.ArgumentParser(
        prog="hedgerow init",
        description=(
            "Write hedgerow.toml and set up Buckthorn CI/pre-commit checks in a repository."
        ),
    )
    parser.add_argument("root", nargs="?", type=Path, default=Path("."))
    parser.add_argument("--branch", default=None, help="push branch for the CI workflow")
    parser.add_argument(
        "--claude-hook",
        action="store_true",
        help="also install Buckthorn's PreToolUse hook in .claude/settings.json",
    )
    parser.add_argument("--no-config", action="store_true", help="skip writing hedgerow.toml")
    parser.add_argument("--dry-run", action="store_true", help="show changes without writing")
    parser.add_argument("--force", action="store_true", help="replace differing files")
    args = parser.parse_args(argv)

    root = args.root
    if not root.is_dir():
        print(f"hedgerow init: {root}: not a folder", file=sys.stderr)
        return 2

    rc = 0
    if not args.no_config:
        cfg_path = root / "hedgerow.toml"
        wanted = starter_config_toml()
        if cfg_path.is_symlink():
            print(f"hedgerow init: refusing symlink {cfg_path}", file=sys.stderr)
            return 2
        current: str | None = None
        if cfg_path.exists():
            try:
                current = cfg_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                print(f"hedgerow init: {cfg_path}: {exc}", file=sys.stderr)
                return 2
        if current == wanted:
            print("hedgerow.toml already set up")
        elif current is not None and not args.force:
            diff = "".join(
                difflib.unified_diff(
                    current.splitlines(keepends=True),
                    wanted.splitlines(keepends=True),
                    fromfile="a/hedgerow.toml",
                    tofile="b/hedgerow.toml",
                )
            )
            print(diff, end="")
            print("hedgerow.toml differs from what init writes; --force replaces it")
            rc = 1
        elif args.dry_run:
            old = current or ""
            diff = "".join(
                difflib.unified_diff(
                    old.splitlines(keepends=True),
                    wanted.splitlines(keepends=True),
                    fromfile="a/hedgerow.toml",
                    tofile="b/hedgerow.toml",
                )
            )
            if diff:
                print(diff, end="")
            print("would write hedgerow.toml")
        else:
            try:
                write_private_text(cfg_path, wanted, force=True, mode=0o644)
            except (ConfigError, OSError) as exc:
                print(f"hedgerow init: {exc}", file=sys.stderr)
                return 2
            print("wrote hedgerow.toml")

    found, _skipped = bkt_init.find_lockfiles(root)
    if found or args.claude_hook:
        bkt_rc = bkt_init.run(
            root,
            force=args.force,
            dry_run=args.dry_run,
            branch=args.branch,
            claude_hook=args.claude_hook,
        )
        rc = max(rc, bkt_rc)
    else:
        print("no lockfile found for CI workflow; add one and re-run hedgerow init")

    if not args.dry_run and rc == 0:
        print("tip: add 'eval \"$(hedgerow shell-hook zsh)\"' to your shell profile")
    return rc


def _cmd_enable(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="hedgerow enable",
        description="Install per-user daemon auto-start service and shell hook.",
    )
    parser.add_argument("--dry-run", action="store_true", help="show planned actions only")
    parser.add_argument(
        "--shell",
        choices=("zsh", "bash", "fish", "powershell"),
        default=None,
        help="override detected shell",
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        res = enable_workstation(dry_run=args.dry_run, shell=args.shell)
    except (ConfigError, OSError) as exc:
        print(f"hedgerow enable: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1
    prefix = "[dry-run] " if res.get("dry_run") else ""
    svc = res.get("service") or {}
    hook = res.get("shell_hook") or {}
    print(f"{prefix}service: {svc.get('detail', '')}".rstrip())
    print(f"{prefix}shell ({res.get('shell')}): {hook.get('detail', '')}".rstrip())
    return 0 if res.get("ok") else 1


def _cmd_agent(argv: list[str]) -> int:
    from hedgerow.agent_scan import (
        SUPPORTED_HOOK_AGENTS,
        AgentScanError,
        agent_hook_status,
        install_agent_hook,
        uninstall_agent_hook,
    )

    parser = argparse.ArgumentParser(
        prog="hedgerow agent",
        description="Install, uninstall, or inspect coding-agent hooks.",
    )
    sub = parser.add_subparsers(dest="action", required=True)
    install_p = sub.add_parser("install", help="install agent hook config")
    install_p.add_argument("agent", choices=SUPPORTED_HOOK_AGENTS)
    install_p.add_argument("--dry-run", action="store_true")
    uninstall_p = sub.add_parser("uninstall", help="remove agent hook config")
    uninstall_p.add_argument("agent", choices=SUPPORTED_HOOK_AGENTS)
    uninstall_p.add_argument("--dry-run", action="store_true")
    status_p = sub.add_parser("status", help="show agent hook status")
    status_p.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.action == "install":
            res = install_agent_hook(args.agent, dry_run=args.dry_run)
            print(json.dumps(res, indent=2))
            return 0
        if args.action == "uninstall":
            res = uninstall_agent_hook(args.agent, dry_run=args.dry_run)
            print(json.dumps(res, indent=2))
            return 0
        statuses = agent_hook_status()
    except (AgentScanError, ConfigError, OSError, ValueError) as exc:
        print(f"hedgerow agent {args.action}: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(statuses, indent=2))
        return 0
    for name, info in statuses.items():
        state = "installed" if info.get("installed") else "not installed"
        print(f"{name}: {state} ({info.get('path', '')})")
    return 0


def _cmd_mcp(argv: list[str]) -> int:
    from hedgerow.mcp_unified import serve_unified_mcp

    argparse.ArgumentParser(
        prog="hedgerow mcp",
        description="Start unified Buckthorn, Hayward, and hedgerow_audit MCP stdio server.",
    ).parse_args(argv)
    return serve_unified_mcp()


def _cmd_mcp_wrap(argv: list[str]) -> int:
    from hedgerow.mcp_policy import PRESET_NAMES
    from hedgerow.mcp_proxy import run_mcp_wrap

    parser = argparse.ArgumentParser(
        prog="hedgerow mcp-wrap",
        description="Wrap a stdio MCP server with poisoning, rug-pull, and policy guards.",
    )
    parser.add_argument("--name", dest="server_name", default=None, help="logical server name")
    parser.add_argument("--mode", choices=("block", "warn"), default="block")
    parser.add_argument("--pin-file", type=Path, default=None)
    parser.add_argument("--policy", type=Path, default=None, help="Pinfold guardrails policy file")
    parser.add_argument("--preset", choices=PRESET_NAMES, default=None, help="built-in preset")
    parser.add_argument("--reset-pins", action="store_true")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="server command after --")
    args = parser.parse_args(argv)
    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("hedgerow mcp-wrap: missing server command after --", file=sys.stderr)
        return 2
    try:
        return run_mcp_wrap(
            cmd,
            server_name=args.server_name,
            mode=args.mode,
            pin_file=args.pin_file,
            policy_path=args.policy,
            preset=args.preset,
            reset_pins=args.reset_pins,
        )
    except (ConfigError, OSError, ValueError) as exc:
        print(f"hedgerow mcp-wrap: {exc}", file=sys.stderr)
        return 2


def _cmd_mcp_proxy(argv: list[str]) -> int:
    from hedgerow.mcp_http_proxy import run_mcp_http_proxy
    from hedgerow.mcp_policy import PRESET_NAMES

    parser = argparse.ArgumentParser(
        prog="hedgerow mcp-proxy",
        description="Proxy a Streamable HTTP or SSE MCP server on loopback with runtime guards.",
    )
    parser.add_argument("--upstream", required=True, help="upstream http(s) MCP server URL")
    parser.add_argument("--host", default="127.0.0.1", help="loopback bind host")
    parser.add_argument("--port", type=int, default=0, help="loopback bind port (0 for random)")
    parser.add_argument("--name", dest="server_name", default=None, help="logical server name")
    parser.add_argument("--mode", choices=("block", "warn"), default="block")
    parser.add_argument("--pin-file", type=Path, default=None)
    parser.add_argument("--policy", type=Path, default=None, help="Pinfold guardrails policy file")
    parser.add_argument("--preset", choices=PRESET_NAMES, default=None, help="built-in preset")
    parser.add_argument(
        "--allow-private-upstream",
        action="store_true",
        help="allow loopback or private upstream MCP hosts",
    )
    parser.add_argument("--reset-pins", action="store_true")
    args = parser.parse_args(argv)
    try:
        return run_mcp_http_proxy(
            args.upstream,
            host=args.host,
            port=args.port,
            server_name=args.server_name,
            mode=args.mode,
            pin_file=args.pin_file,
            policy_path=args.policy,
            preset=args.preset,
            allow_private_upstream=args.allow_private_upstream,
            reset_pins=args.reset_pins,
        )
    except (ConfigError, OSError, ValueError) as exc:
        print(f"hedgerow mcp-proxy: {exc}", file=sys.stderr)
        return 2


def _cmd_mcp_policy(argv: list[str]) -> int:
    from hedgerow.mcp_policy import PRESET_NAMES, starter_policy_json, validate_policy_file

    parser = argparse.ArgumentParser(
        prog="hedgerow mcp-policy",
        description="Create or validate pinfold.dev/mcp-guardrails/v1 policy files.",
    )
    sub = parser.add_subparsers(dest="action", required=True)
    init_p = sub.add_parser("init", help="write or print a starter policy file")
    init_p.add_argument("--profile", choices=PRESET_NAMES, default="balanced")
    init_p.add_argument("--output", type=Path, default=None)
    init_p.add_argument("--force", action="store_true")

    check_p = sub.add_parser("check", help="validate an MCP policy YAML/JSON file")
    check_p.add_argument("path", type=Path)
    check_p.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.action == "init":
            content = starter_policy_json(args.profile)
            if args.output is None:
                print(content, end="" if content.endswith("\n") else "\n")
            else:
                write_private_text(args.output, content, force=args.force, mode=0o600)
                print(f"wrote {args.output}")
            return 0
        summary = validate_policy_file(args.path)
    except (ConfigError, OSError, ValueError) as exc:
        print(f"hedgerow mcp-policy {args.action}: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0
    print(
        f"ok: schema={summary.get('schema')} profile={summary.get('profile')} "
        f"default_action={summary.get('default_action')} "
        f"tools={summary.get('tool_rules')} servers={summary.get('server_rules')} "
        f"trifecta={summary.get('trifecta_enabled')}"
    )
    return 0


def _cmd_hook(argv: list[str]) -> int:
    if argv and argv[0] == "antigravity":
        from hedgerow.agent_scan import evaluate_antigravity_hook

        max_hook_bytes = 1024 * 1024
        try:
            raw = sys.stdin.read(max_hook_bytes + 1)
            if len(raw) > max_hook_bytes:
                print(json.dumps({"decision": "deny", "reason": "hook payload exceeds 1 MiB"}))
                return 0
            if not raw.strip():
                print(json.dumps({"decision": "deny", "reason": "empty hook JSON payload"}))
                return 0
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                print(
                    json.dumps({"decision": "deny", "reason": "hook payload must be a JSON object"})
                )
                return 0
        except (OSError, ValueError, RecursionError):
            print(json.dumps({"decision": "deny", "reason": "invalid hook JSON payload"}))
            return 0
        print(json.dumps(evaluate_antigravity_hook(payload)))
        return 0
    from buckthorn.cli import main as buckthorn_main

    return buckthorn_main(["hook", *argv])


def _cmd_audit(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="hedgerow audit",
        description="Scan model files, lockfiles, MCP configs, and agent files in one report.",
    )
    parser.add_argument("target", nargs="?", type=Path, default=Path("."))
    parser.add_argument("--host", action="store_true", help="audit this workstation (read-only)")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--no-config", action="store_true", help="ignore user config.toml")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--offline", action="store_true", help="skip network lockfile/MCP checks")
    parser.add_argument("--no-models", action="store_true", help="skip Hayward model scans")
    parser.add_argument("--no-lockfiles", action="store_true", help="skip Buckthorn lockfiles")
    parser.add_argument("--no-mcp", action="store_true", help="skip Buckthorn MCP configs")
    parser.add_argument("--no-agents", action="store_true", help="skip agent/skill/git-hook scan")
    parser.add_argument("--cache-dir", type=Path, default=None, help="override Buckthorn cache dir")
    parser.add_argument("--no-cache", action="store_true", help="disable Buckthorn download cache")
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="exclude model paths matching GLOB (may be repeated)",
    )
    parser.add_argument("--fail-on", choices=FAIL_ON_CHOICES, default="low")
    parser.add_argument("--fail-on-coverage", action="store_true")
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config, no_config=args.no_config)
        if args.host:
            from hedgerow.host_audit import audit_host

            allowlist_path = cfg.proxy.effective_allowlist(use_default=not cfg.no_config)
            report = audit_host(offline=args.offline, allowlist_path=allowlist_path)
            findings = report.get("findings") or []
            sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            threshold = -1 if args.fail_on == "never" else sev_order[args.fail_on]
            fails_threshold = any(
                (not f.get("coverage_gap"))
                and sev_order.get(str(f.get("severity", "info")).lower(), 9) <= threshold
                for f in findings
            )
            has_gap = any(bool(f.get("coverage_gap")) for f in findings)
            rc = 1 if (fails_threshold or (args.fail_on_coverage and has_gap)) else 0
            if args.format == "text":
                counts = report.get("counts") or {}
                lines = [
                    f"host audit: {report.get('verdict')} ({report.get('target')})",
                    (
                        f"counts: mcp_configs={counts.get('mcp_configs', 0)} "
                        f"mcp_servers={counts.get('mcp_servers', 0)} "
                        f"agent_files={counts.get('agent_files', 0)} "
                        f"extensions={counts.get('extensions', 0)} "
                        f"ollama_models={counts.get('ollama_models', 0)}"
                    ),
                ]
                for f in findings:
                    lines.append(
                        f"[{str(f.get('severity', 'info')).upper()}] {f.get('rule_id')} "
                        f"{f.get('target')}: {f.get('message')}"
                    )
                rendered = "\n".join(lines) + "\n"
            elif args.format == "json":
                rendered = json.dumps(report, indent=2) + "\n"
            else:
                rendered = json.dumps(render_sarif(report), indent=2) + "\n"
        else:
            rc, report = audit_repo(
                args.target,
                cfg,
                offline=args.offline,
                include_models=not args.no_models,
                include_lockfiles=not args.no_lockfiles,
                include_mcp=not args.no_mcp,
                include_agents=False if args.no_agents else None,
                fail_on=args.fail_on,
                fail_on_coverage=args.fail_on_coverage,
                exclude=args.exclude,
                cache_dir_override=args.cache_dir,
                no_cache=args.no_cache,
            )
            if args.format == "text":
                rendered = render_text(report)
            elif args.format == "json":
                rendered = json.dumps(report, indent=2) + "\n"
            else:
                rendered = json.dumps(render_sarif(report), indent=2) + "\n"
    except (ConfigError, AuditError, OSError, ValueError) as exc:
        print(f"hedgerow audit: {exc}", file=sys.stderr)
        return 2

    if args.output is not None:
        try:
            write_private_text(args.output, rendered, force=True, mode=0o644)
        except (ConfigError, OSError) as exc:
            print(f"hedgerow audit: {exc}", file=sys.stderr)
            return 2
        print(f"wrote {args.output}")
    else:
        print(rendered, end="")
    return rc


def _cmd_allow(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="hedgerow allow",
        description="Manage allow and hash-pinned acknowledge_unverified entries.",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    def _add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--allowlist", type=Path, default=None)
        p.add_argument("--config", type=Path, default=None)
        p.add_argument("--no-config", action="store_true")

    add_p = sub.add_parser("add", help="allow a non-coverage finding")
    _add_common(add_p)
    add_p.add_argument("--rule", required=True)
    add_p.add_argument("--package", required=True)
    add_p.add_argument("--reason", required=True)
    add_p.add_argument("--version", default=None)
    add_p.add_argument("--ecosystem", default=None)
    add_p.add_argument("--file", default=None)
    add_p.add_argument("--expires", default=None, help="duration (e.g. 24h, 7d) or ISO-8601 UTC")

    ack_p = sub.add_parser("ack", help="acknowledge a coverage gap pinned by exact sha256")
    _add_common(ack_p)
    ack_p.add_argument("--rule", required=True)
    ack_p.add_argument("--package", required=True)
    ack_p.add_argument("--version", required=True)
    ack_p.add_argument("--sha256", required=True)
    ack_p.add_argument("--reason", required=True)
    ack_p.add_argument("--expires", default=None, help="duration (e.g. 24h, 7d) or ISO-8601 UTC")

    list_p = sub.add_parser("list", help="list allowlist entries")
    _add_common(list_p)
    list_p.add_argument("--json", action="store_true")

    last_p = sub.add_parser("last", help="show the most recent blocked event from audit.jsonl")
    _add_common(last_p)
    last_p.add_argument("--json", action="store_true")

    rm_p = sub.add_parser("remove", help="remove matching entries")
    _add_common(rm_p)
    rm_p.add_argument("--rule", required=True)
    rm_p.add_argument("--package", required=True)
    rm_p.add_argument("--version", default=None)
    rm_p.add_argument("--sha256", default=None)

    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config, no_config=args.no_config)
        target = args.allowlist or cfg.proxy.allowlist or (config_dir() / DEFAULT_ALLOWLIST_NAME)
        if args.action == "last":
            audit_path = cfg.effective_audit_log() or (state_dir() / "audit.jsonl")
            ev = last_blocked_event(audit_path)
            if ev is None:
                if args.json:
                    print("null")
                else:
                    print("no blocked events found")
                return 0
            if args.json:
                print(json.dumps(ev, indent=2))
            else:
                raw_rules = ev.get("rule_ids")
                raw_rules_list = [str(r) for r in raw_rules] if isinstance(raw_rules, list) else []
                rules_list = [_sanitize_terminal(r) for r in raw_rules_list]
                rules = ", ".join(rules_list) or _sanitize_terminal(ev.get("verdict") or "")
                raw_artifact = str(ev.get("artifact") or "?")
                raw_eco = str(ev.get("ecosystem") or "")
                raw_sha = str(ev.get("sha256") or "")
                artifact = _sanitize_terminal(raw_artifact)
                eco = _sanitize_terminal(raw_eco)
                sha = _sanitize_terminal(raw_sha)
                ts_s = _sanitize_terminal(ev.get("ts", ""))
                verdict_s = _sanitize_terminal(ev.get("verdict", "?"))
                print(
                    f"{ts_s}  {artifact}  "
                    f"ecosystem={eco or '?'}  verdict={verdict_s}  "
                    f"rules={rules}" + (f"  sha256={sha}" if sha else "")
                )
                first_rule_raw = raw_rules_list[0] if raw_rules_list else "<RULE_ID>"
                pkg_raw = _clean_package_name(raw_artifact)
                unsafe_suggest = any(
                    _has_control_chars(v) for v in (first_rule_raw, pkg_raw, raw_eco, raw_sha)
                )
                if not unsafe_suggest:
                    import shlex

                    q_rule = shlex.quote(first_rule_raw)
                    q_pkg = shlex.quote(pkg_raw)
                    if ev.get("verdict") == "not_verified" and raw_sha:
                        q_sha = shlex.quote(raw_sha)
                        print(
                            f"suggest: hedgerow allow ack --rule {q_rule} "
                            f"--package {q_pkg} --version <VERSION> --sha256 {q_sha} "
                            '--reason "reviewed" --expires 7d'
                        )
                    else:
                        eco_flag = f" --ecosystem {shlex.quote(raw_eco)}" if raw_eco else ""
                        print(
                            f"suggest: hedgerow allow add --rule {q_rule} "
                            f'--package {q_pkg}{eco_flag} --reason "reviewed" --expires 7d'
                        )
            return 0
        if args.action == "add":
            expires_at = parse_expires(args.expires)
            entry = add_allow_entry(
                target,
                rule=args.rule,
                package=args.package,
                reason=args.reason,
                version=args.version,
                ecosystem=args.ecosystem,
                file=args.file,
                expires_at=expires_at,
            )
            print(f"added allow entry to {target}: {entry['rule']} {entry['package']}")
            _reload_or_warn_daemon()
        elif args.action == "ack":
            expires_at = parse_expires(args.expires)
            entry = add_ack_entry(
                target,
                rule=args.rule,
                package=args.package,
                version=args.version,
                sha256=args.sha256,
                reason=args.reason,
                expires_at=expires_at,
            )
            print(f"added ack entry to {target}: {entry['rule']} {entry['package']}")
            _reload_or_warn_daemon()
        elif args.action == "list":
            doc = list_entries(target)
            if args.json:
                print(json.dumps(doc, indent=2))
            else:
                print(
                    f"{target}: {len(doc['allow'])} allow, "
                    f"{len(doc['acknowledge_unverified'])} acknowledge_unverified"
                )
                for e in doc["allow"]:
                    exp = f" expires={e['expires_at']}" if e.get("expires_at") else ""
                    print(f"  [allow] {e['rule']} {e['package']} ({e['reason']}){exp}")
                for e in doc["acknowledge_unverified"]:
                    exp = f" expires={e['expires_at']}" if e.get("expires_at") else ""
                    print(
                        f"  [ack]   {e['rule']} {e['package']}=={e['version']} "
                        f"{e['sha256'][:12]} ({e['reason']}){exp}"
                    )
        else:
            removed = remove_entries(
                target,
                rule=args.rule,
                package=args.package,
                version=args.version,
                sha256=args.sha256,
            )
            print(f"removed {removed} entry(s) from {target}")
            _reload_or_warn_daemon()
        return 0
    except (ConfigError, OSError) as exc:
        print(f"hedgerow allow {args.action}: {exc}", file=sys.stderr)
        return 2


def _cmd_cache(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="hedgerow cache")
    sub = parser.add_subparsers(dest="action", required=True)
    status_p = sub.add_parser("status", help="show clean proxy cache size")
    status_p.add_argument("--config", type=Path, default=None)
    status_p.add_argument("--no-config", action="store_true")
    status_p.add_argument("--json", action="store_true")
    clear_p = sub.add_parser("clear", help="remove cached clean artifacts")
    clear_p.add_argument("--config", type=Path, default=None)
    clear_p.add_argument("--no-config", action="store_true")
    clear_p.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config, no_config=args.no_config)
        data = cache_status(cfg) if args.action == "status" else cache_clear(cfg)
    except ConfigError as exc:
        print(f"hedgerow cache {args.action}: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    if args.action == "status":
        if not data["enabled"]:
            print("cache: disabled")
        else:
            print(f"cache: {data['path']} ({data['files']} files, {data['bytes']} bytes)")
    else:
        print(
            f"cleared {data['removed_files']} file(s), freed {data['freed_bytes']} bytes "
            f"from {data['path']}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    args_list = sys.argv[1:] if argv is None else list(argv)
    if not args_list:
        print(_USAGE, end="", file=sys.stderr)
        return 2
    head, rest = args_list[0], args_list[1:]
    if head in ("-h", "--help"):
        print(_USAGE, end="")
        return 0
    if head in ("-V", "--version"):
        print(_version_line())
        return 0
    if head == "run":
        return _run(rest)
    if head == "enable":
        return _cmd_enable(rest)
    if head == "init":
        return _cmd_init(rest)
    if head == "audit":
        return _cmd_audit(rest)
    if head == "allow":
        return _cmd_allow(rest)
    if head == "agent":
        return _cmd_agent(rest)
    if head == "cache":
        return _cmd_cache(rest)
    if head == "up":
        return _cmd_up(rest)
    if head == "down":
        return _cmd_down(rest)
    if head == "pause":
        return _cmd_pause(rest)
    if head == "resume":
        return _cmd_resume(rest)
    if head == "ui":
        return _cmd_ui(rest)
    if head == "status":
        return _cmd_status(rest)
    if head == "doctor":
        return _cmd_doctor(rest)
    if head == "shell-hook":
        return _cmd_shell_hook(rest)
    if head == "shell-install":
        return _cmd_shell_install(rest)
    if head == "shell-status":
        return _cmd_shell_status(rest)
    if head == "service":
        return _cmd_service(rest)
    if head == "mcp":
        return _cmd_mcp(rest)
    if head == "mcp-wrap":
        return _cmd_mcp_wrap(rest)
    if head == "mcp-proxy":
        return _cmd_mcp_proxy(rest)
    if head == "mcp-policy":
        return _cmd_mcp_policy(rest)
    if head == "hook":
        return _cmd_hook(rest)
    if head == "config":
        return _cmd_config(rest)
    if head == "log":
        return _cmd_log(rest)
    if head == "_serve":
        return _cmd_serve(rest)
    if head in _BUCKTHORN_COMMANDS:
        from buckthorn.cli import main as buckthorn_main

        return buckthorn_main([head, *rest])
    if head in _HAYWARD_COMMANDS:
        from hayward.cli import main as hayward_main

        return hayward_main([head, *rest])
    print(f"hedgerow: unknown command {head!r}\n", file=sys.stderr)
    print(_USAGE, end="", file=sys.stderr)
    return 2
