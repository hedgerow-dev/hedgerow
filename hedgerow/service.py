"""Per-user login auto-start service management for systemd, launchd, and Windows."""

from __future__ import annotations

import os
import plistlib
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from hedgerow.config import ConfigError, write_private_text

SERVICE_PLATFORMS = ("systemd", "launchd", "windows")
_SYSTEMD_UNIT_NAME = "hedgerow.service"
_LAUNCHD_LABEL = "dev.hedgerow.daemon"
_WIN_TASK_NAME = "HedgerowDaemon"

Runner = Callable[..., subprocess.CompletedProcess[str]]


def detect_platform(requested: str = "auto") -> str:
    """Resolve 'auto' or validate an explicit service manager name."""
    if requested != "auto":
        if requested not in SERVICE_PLATFORMS:
            raise ConfigError(f"unsupported service platform: {requested}")
        return requested
    if sys.platform == "darwin":
        return "launchd"
    if sys.platform == "win32":
        return "windows"
    return "systemd"


def _validate_exec_path(path: str | Path) -> str:
    """Reject empty paths, NUL, newlines, control chars, or quotes."""
    raw = str(path)
    if not raw or not raw.strip():
        raise ConfigError("executable or config path must not be empty")
    for ch in raw:
        code = ord(ch)
        if code < 32 or code == 127:
            raise ConfigError(f"refusing path containing control character: {raw!r}")
        if ch in ('"', "'"):
            raise ConfigError(f"refusing path containing quote character: {raw!r}")
    return raw


def _refuse_symlinks_under(target: Path, base: Path) -> None:
    cur = target
    while cur != base and cur != cur.parent:
        if cur.is_symlink():
            raise ConfigError(f"refusing symlink: {cur}")
        cur = cur.parent


def _service_target(plat: str, home: Path | None = None) -> tuple[Path, Path | None]:
    base = (home or Path.home()).expanduser()
    if plat == "systemd":
        return base, base / ".config" / "systemd" / "user" / _SYSTEMD_UNIT_NAME
    if plat == "launchd":
        return base, base / "Library" / "LaunchAgents" / f"{_LAUNCHD_LABEL}.plist"
    return base, None


def _windows_python_exe() -> str:
    py_path = Path(sys.executable)
    pyw_path = py_path.with_name("pythonw.exe")
    exe = str(pyw_path) if pyw_path.is_file() else str(py_path)
    return _validate_exec_path(exe)


def _serve_argv(python_exe: str, config_path: Path | None = None) -> list[str]:
    argv = [_validate_exec_path(python_exe), "-P", "-m", "hedgerow", "_serve"]
    if config_path is not None:
        resolved = _validate_exec_path(config_path.expanduser().resolve())
        argv.extend(["--config", resolved])
    return argv


def _render_systemd_unit(serve_argv: list[str]) -> str:
    exe = serve_argv[0]
    rest = serve_argv[1:]
    parts = [f'"{exe}"']
    for item in rest:
        if any(ch.isspace() for ch in item):
            parts.append(f'"{item}"')
        else:
            parts.append(item)
    exec_start = " ".join(parts)
    return (
        "[Unit]\n"
        "Description=Hedgerow local package and model security proxy\n"
        "After=network.target\n"
        "StartLimitIntervalSec=60\n"
        "StartLimitBurst=5\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={exec_start}\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def _render_launchd_plist(serve_argv: list[str]) -> str:
    payload: dict[str, Any] = {
        "Label": _LAUNCHD_LABEL,
        "ProgramArguments": serve_argv,
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 30,
    }
    return plistlib.dumps(payload, sort_keys=False).decode("utf-8")


def _windows_create_cmd(serve_argv: list[str]) -> list[str]:
    exe = serve_argv[0]
    rest = serve_argv[1:]
    tr_parts = [f'"{exe}"']
    for item in rest:
        if any(ch.isspace() for ch in item):
            tr_parts.append(f'"{item}"')
        else:
            tr_parts.append(item)
    return [
        "schtasks",
        "/Create",
        "/F",
        "/SC",
        "ONLOGON",
        "/RL",
        "LIMITED",
        "/TN",
        _WIN_TASK_NAME,
        "/TR",
        " ".join(tr_parts),
    ]


def _run_cmd(runner: Runner, cmd: list[str]) -> tuple[int, str]:
    try:
        proc = runner(cmd, shell=False, capture_output=True, text=True)
    except OSError as exc:
        return 1, f"failed to run {cmd[0]}: {exc}"
    rc = int(getattr(proc, "returncode", 0))
    if rc != 0:
        err = (getattr(proc, "stderr", "") or getattr(proc, "stdout", "") or "").strip()
        return rc, err or f"{cmd[0]} exited with status {rc}"
    out = (getattr(proc, "stdout", "") or "").strip()
    return 0, out


def _launchd_domain() -> str:
    uid = os.getuid() if hasattr(os, "getuid") else 0
    return f"gui/{uid}"


def service_install(
    platform: str = "auto",
    *,
    dry_run: bool = False,
    home: Path | None = None,
    config_path: Path | None = None,
    runner: Runner = subprocess.run,
) -> tuple[int, str]:
    """Install per-user login auto-start for systemd, launchd, or Windows."""
    try:
        plat = detect_platform(platform)
        base, target = _service_target(plat, home)
        python_exe = _windows_python_exe() if plat == "windows" else sys.executable
        serve_argv = _serve_argv(python_exe, config_path=config_path)
    except ConfigError as exc:
        return 2, str(exc)

    if plat == "windows":
        cmd = _windows_create_cmd(serve_argv)
        if dry_run:
            return 0, f"would run: {' '.join(cmd)}"
        rc, msg = _run_cmd(runner, cmd)
        if rc != 0:
            return rc, msg
        return 0, f"installed Windows scheduled task {_WIN_TASK_NAME}"

    if target is None:
        return 2, f"missing service target path for {plat}"
    try:
        _refuse_symlinks_under(target, base)
    except ConfigError as exc:
        return 2, str(exc)

    if plat == "systemd":
        content = _render_systemd_unit(serve_argv)
        cmds = [
            ["systemctl", "--user", "daemon-reload"],
            ["systemctl", "--user", "enable", "--now", "hedgerow"],
        ]
    else:
        content = _render_launchd_plist(serve_argv)
        cmds = [["launchctl", "bootstrap", _launchd_domain(), str(target)]]

    if dry_run:
        cmd_preview = "\n".join(f"would run: {' '.join(c)}" for c in cmds)
        return 0, f"would write {target}:\n{content}{cmd_preview}"

    try:
        write_private_text(target, content, force=True, mode=0o644)
    except (ConfigError, OSError) as exc:
        return 2, str(exc)

    for cmd in cmds:
        rc, msg = _run_cmd(runner, cmd)
        if rc != 0:
            return rc, msg
    return 0, f"installed {plat} service at {target}"


def service_uninstall(
    platform: str = "auto",
    *,
    dry_run: bool = False,
    home: Path | None = None,
    runner: Runner = subprocess.run,
) -> tuple[int, str]:
    """Unload and remove per-user login auto-start for systemd, launchd, or Windows."""
    try:
        plat = detect_platform(platform)
        base, target = _service_target(plat, home)
    except ConfigError as exc:
        return 2, str(exc)

    if plat == "windows":
        cmd = ["schtasks", "/Delete", "/F", "/TN", _WIN_TASK_NAME]
        if dry_run:
            return 0, f"would run: {' '.join(cmd)}"
        rc, msg = _run_cmd(runner, cmd)
        if rc != 0:
            return rc, msg
        return 0, f"removed Windows scheduled task {_WIN_TASK_NAME}"

    if target is None:
        return 2, f"missing service target path for {plat}"
    try:
        _refuse_symlinks_under(target, base)
    except ConfigError as exc:
        return 2, str(exc)

    if plat == "systemd":
        cmd = ["systemctl", "--user", "disable", "--now", "hedgerow"]
    else:
        cmd = ["launchctl", "bootout", _launchd_domain(), str(target)]

    if dry_run:
        return 0, f"would run: {' '.join(cmd)}\nwould remove: {target}"

    rc, msg = _run_cmd(runner, cmd)
    try:
        target.unlink(missing_ok=True)
    except OSError as exc:
        return 2, f"failed to remove {target}: {exc}"
    if rc != 0:
        return rc, msg
    return 0, f"removed {plat} service at {target}"


def service_status(
    platform: str = "auto",
    *,
    home: Path | None = None,
    runner: Runner = subprocess.run,
) -> dict[str, Any]:
    """Return structured status for the per-user login auto-start service."""
    plat = detect_platform(platform)
    base, target = _service_target(plat, home)

    if plat == "windows":
        cmd = ["schtasks", "/Query", "/TN", _WIN_TASK_NAME]
        rc, msg = _run_cmd(runner, cmd)
        return {
            "platform": plat,
            "target": _WIN_TASK_NAME,
            "installed": rc == 0,
            "detail": "scheduled task present" if rc == 0 else (msg or "not installed"),
        }

    if target is None:
        raise ConfigError(f"missing service target path for {plat}")
    try:
        _refuse_symlinks_under(target, base)
    except ConfigError as exc:
        return {
            "platform": plat,
            "target": str(target),
            "installed": False,
            "detail": str(exc),
        }

    if not target.exists():
        return {
            "platform": plat,
            "target": str(target),
            "installed": False,
            "detail": "not installed",
        }

    if plat == "systemd":
        rc, msg = _run_cmd(runner, ["systemctl", "--user", "is-active", "hedgerow"])
        detail = msg if msg else ("active" if rc == 0 else "installed (inactive)")
    else:
        rc, msg = _run_cmd(runner, ["launchctl", "print", f"{_launchd_domain()}/{_LAUNCHD_LABEL}"])
        detail = "loaded" if rc == 0 else (msg or "installed (not loaded)")

    return {
        "platform": plat,
        "target": str(target),
        "installed": True,
        "detail": detail,
    }
