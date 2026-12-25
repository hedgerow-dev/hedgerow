"""Unified CLI wrapping Buckthorn and Hayward.

hedgerow run [flags] -- <command...>
hedgerow proxy | check | diff | env | init ...
hedgerow scan | hub ...
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.metadata
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from hedgerow import __version__

_BUCKTHORN_COMMANDS = frozenset({"proxy", "check", "diff", "env", "init"})
_HAYWARD_COMMANDS = frozenset({"scan", "hub"})
_FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "info", "never")

_USAGE = """usage: hedgerow [-h] [-V] <command> [args...]

Unified local proxy, package checker, and model load guard.

commands:
  run      run a command with Buckthorn's localhost proxy and Hayward's load guard
  proxy    run or manage Buckthorn's localhost proxy
  check    check a lockfile or MCP config (Buckthorn)
  diff     compare two releases or lockfiles (Buckthorn)
  env      scan installed packages and IDE extensions (Buckthorn)
  init     set up Buckthorn checks in a repository
  scan     scan model files or folders (Hayward)
  hub      scan a Hugging Face repo (Hayward)

options:
  -h, --help     show this help message and exit
  -V, --version  show hedgerow, buckthorn, and hayward versions
"""

_SITECUSTOMIZE_CODE = (
    "import importlib.util, os, sys\n"
    "_self_dir = os.path.dirname(os.path.abspath(__file__))\n"
    "import hayward.guard  # noqa: F401\n"
    "_orig = list(sys.path)\n"
    "try:\n"
    "    sys.path = [p for p in _orig if os.path.abspath(p or '.') != _self_dir]\n"
    "    _spec = importlib.util.find_spec('sitecustomize')\n"
    "    if (\n"
    "        _spec\n"
    "        and _spec.origin\n"
    "        and os.path.dirname(os.path.abspath(_spec.origin)) != _self_dir\n"
    "    ):\n"
    "        _mod = importlib.util.module_from_spec(_spec)\n"
    "        _spec.loader.exec_module(_mod)\n"
    "finally:\n"
    "    sys.path = _orig\n"
)


def _version_line() -> str:
    bkt = importlib.metadata.version("buckthorn")
    hw = importlib.metadata.version("hayward")
    return f"hedgerow {__version__} (buckthorn {bkt}, hayward {hw})"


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
    parser.add_argument("--no-proxy", action="store_true", help="disable the localhost proxy")
    parser.add_argument("--host", default="127.0.0.1", help="loopback bind host")
    parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="allow binding a non-loopback host",
    )
    parser.add_argument(
        "--min-age",
        metavar="AGE",
        help=(
            f"hold back PyPI or npm releases younger than AGE (90m, 48h, 7d); "
            f"defaults to ${lock.MIN_AGE_ENV} if set"
        ),
    )
    osv_group = parser.add_mutually_exclusive_group()
    osv_group.add_argument(
        "--osv",
        dest="osv",
        action="store_const",
        const=True,
        help=f"check the offline OSV malware snapshot (default: ${osv.ENABLE_ENV})",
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
    parser.add_argument("--cache-max-bytes", default="512M", help="max clean cache size")
    parser.add_argument("--max-bytes", default="50M", help="max buffered scan size")

    parser.add_argument("--no-guard", action="store_true", help="disable hayward.guard")
    parser.add_argument("--mode", choices=("block", "warn"), default="block")
    parser.add_argument("--fail-on", choices=_FAIL_ON_CHOICES, default="high")
    parser.add_argument("--strict", action="store_true", help="refuse unvouched loads")
    parser.add_argument(
        "--no-vet-remote-code",
        action="store_true",
        help="do not vet unallowlisted trust_remote_code files with Buckthorn",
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

    env = os.environ.copy()
    if not args.no_guard:
        env["HAYWARD_GUARD"] = "on"
        env["HAYWARD_GUARD_MODE"] = args.mode
        env["HAYWARD_GUARD_FAIL_ON"] = args.fail_on
        env["HAYWARD_GUARD_STRICT"] = "1" if args.strict else "0"
        env["HAYWARD_GUARD_VET_REMOTE_CODE"] = "0" if args.no_vet_remote_code else "1"
        env["HAYWARD_GUARD_REMOTE_CODE"] = ",".join(args.remote_code)

    with contextlib.ExitStack() as stack:
        if not args.no_guard:
            tmp_dir = stack.enter_context(tempfile.TemporaryDirectory(prefix="hedgerow-run-"))
            (Path(tmp_dir) / "sitecustomize.py").write_text(_SITECUSTOMIZE_CODE, encoding="utf-8")
            existing = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = f"{tmp_dir}{os.pathsep}{existing}" if existing else tmp_dir

        if not args.no_proxy:
            try:
                max_bytes = proxy_mod.parse_byte_size(args.max_bytes)
                cache_max_bytes = proxy_mod.parse_byte_size(args.cache_max_bytes)
                min_age_s = int(bkt_cli._min_age(args.min_age)[0])
                allow, ack = (
                    bkt_cli._load_allowlist_file(args.allowlist) if args.allowlist else ([], [])
                )
            except (ValueError, bkt_cli.InputError) as exc:
                print(f"hedgerow run: {exc}", file=sys.stderr)
                return 2

            try:
                osv_state = stack.enter_context(osv.consult(args.osv))
                snap = osv_state.snapshot if osv_state.status == "ok" else None
                config = proxy_mod.ProxyConfig(
                    max_bytes=max_bytes,
                    cache_dir=args.cache_dir,
                    cache_max_bytes=cache_max_bytes,
                    min_age_seconds=min_age_s,
                    enable_hayward=True,
                    osv_snapshot=snap,
                    allow_entries=allow,
                    ack_entries=ack,
                )
                server, _state, base_url = proxy_mod.start_server(
                    config,
                    host=args.host,
                    port=0,
                    allow_non_loopback=args.allow_non_loopback,
                )
            except (ValueError, osv.SnapshotError) as exc:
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

        try:
            proc = subprocess.run(cmd, env=env, shell=False)  # noqa: S603
            return proc.returncode
        except OSError as exc:
            print(f"hedgerow run: could not execute {cmd[0]}: {exc}", file=sys.stderr)
            return 2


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
    if head in _BUCKTHORN_COMMANDS:
        from buckthorn.cli import main as buckthorn_main

        return buckthorn_main([head, *rest])
    if head in _HAYWARD_COMMANDS:
        from hayward.cli import main as hayward_main

        return hayward_main([head, *rest])
    print(f"hedgerow: unknown command {head!r}\n", file=sys.stderr)
    print(_USAGE, end="", file=sys.stderr)
    return 2
