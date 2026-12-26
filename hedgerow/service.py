"""Per-user login auto-start service management for systemd, launchd, and Windows."""

from __future__ import annotations

import os
import plistlib
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Callable
from pathlib import Path
from typing import Any

from hedgerow.config import ConfigError, write_private_text

SERVICE_PLATFORMS = ("systemd", "launchd", "windows")
_SYSTEMD_UNIT_NAME = "hedgerow.service"
_LAUNCHD_LABEL = "dev.hedgerow.daemon"
_WIN_TASK_NAME = "HedgerowDaemon"
_WIN_TASK_NS = "http://schemas.microsoft.com/windows/2004/02/mit/task"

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
        xdg_cfg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        if xdg_cfg and home is None:
            cfg_base = Path(xdg_cfg).expanduser()
            return cfg_base, cfg_base / "systemd" / "user" / _SYSTEMD_UNIT_NAME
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


def _escape_systemd_arg(arg: str) -> str:
    return arg.replace("\\", "\\\\").replace("%", "%%").replace("$", "$$")


def _render_systemd_unit(serve_argv: list[str]) -> str:
    parts = [f'"{_escape_systemd_arg(serve_argv[0])}"']
    for item in serve_argv[1:]:
        escaped = _escape_systemd_arg(item)
        if escaped != item or any(ch.isspace() for ch in item):
            parts.append(f'"{escaped}"')
        else:
            parts.append(escaped)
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


def _render_windows_task_xml(serve_argv: list[str]) -> str:
    task = ET.Element("Task", {"version": "1.2", "xmlns": _WIN_TASK_NS})
    reg = ET.SubElement(task, "RegistrationInfo")
    ET.SubElement(reg, "Description").text = "Hedgerow local package and model security proxy"

    triggers = ET.SubElement(task, "Triggers")
    logon = ET.SubElement(triggers, "LogonTrigger")
    ET.SubElement(logon, "Enabled").text = "true"

    principals = ET.SubElement(task, "Principals")
    principal = ET.SubElement(principals, "Principal", {"id": "Author"})
    ET.SubElement(principal, "LogonType").text = "InteractiveToken"
    ET.SubElement(principal, "RunLevel").text = "LeastPrivilege"

    settings = ET.SubElement(task, "Settings")
    ET.SubElement(settings, "MultipleInstancesPolicy").text = "IgnoreNew"
    ET.SubElement(settings, "DisallowStartIfOnBatteries").text = "false"
    ET.SubElement(settings, "StopIfGoingOnBatteries").text = "false"
    ET.SubElement(settings, "StartWhenAvailable").text = "true"
    ET.SubElement(settings, "ExecutionTimeLimit").text = "PT0S"
    ET.SubElement(settings, "Enabled").text = "true"

    actions = ET.SubElement(task, "Actions", {"Context": "Author"})
    exec_el = ET.SubElement(actions, "Exec")
    ET.SubElement(exec_el, "Command").text = serve_argv[0]
    if len(serve_argv) > 1:
        ET.SubElement(exec_el, "Arguments").text = subprocess.list2cmdline(serve_argv[1:])

    ET.indent(task, space="  ")
    return ET.tostring(task, encoding="unicode")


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


def _is_absent_service_error(plat: str, msg: str) -> bool:
    low = msg.lower()
    if plat == "launchd":
        markers = (
            "could not find service",
            "no such process",
            "no such file",
            "not found",
            "input/output error",
        )
    elif plat == "systemd":
        markers = ("not loaded", "no such file", "does not exist", "not found")
    else:
        markers = ("cannot find the file", "does not exist", "cannot find")
    return any(m in low for m in markers)


def service_install(
    platform: str = "auto",
    *,
    dry_run: bool = False,
    home: Path | None = None,
    config_path: Path | None = None,
    runner: Runner = subprocess.run,
    stop_daemon: Callable[[], tuple[int, str]] | None = None,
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
        xml_content = _render_windows_task_xml(serve_argv)
        if dry_run:
            return (
                0,
                f"would run: schtasks /Create /TN {_WIN_TASK_NAME} /XML <temp.xml> /F\n"
                f"{xml_content}",
            )
        fd, tmp_xml_name = tempfile.mkstemp(prefix="hedgerow-task-", suffix=".xml")
        tmp_xml = Path(tmp_xml_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fd = -1
                if hasattr(os, "fchmod"):
                    os.fchmod(fh.fileno(), 0o600)
                fh.write(
                    ('<?xml version="1.0" encoding="UTF-16"?>\n' + xml_content).encode("utf-16")
                )
            cmd = ["schtasks", "/Create", "/TN", _WIN_TASK_NAME, "/XML", str(tmp_xml), "/F"]
            rc, msg = _run_cmd(runner, cmd)
        finally:
            if fd >= 0:
                os.close(fd)
            tmp_xml.unlink(missing_ok=True)
        if rc != 0:
            return rc, msg
        return 0, f"installed Windows scheduled task {_WIN_TASK_NAME}"

    if target is None:
        return 2, f"missing service target path for {plat}"
    try:
        _refuse_symlinks_under(target, base)
    except ConfigError as exc:
        return 2, str(exc)

    pre_cmds: list[list[str]] = []
    if plat == "systemd":
        content = _render_systemd_unit(serve_argv)
        pre_cmds = [["systemctl", "--user", "stop", "hedgerow"]]
        cmds = [
            ["systemctl", "--user", "daemon-reload"],
            ["systemctl", "--user", "enable", "--now", "hedgerow"],
        ]
    else:
        content = _render_launchd_plist(serve_argv)
        pre_cmds = [["launchctl", "bootout", _launchd_domain(), str(target)]]
        cmds = [["launchctl", "bootstrap", _launchd_domain(), str(target)]]

    if dry_run:
        cmd_preview = "\n".join(f"would run: {' '.join(c)}" for c in (*pre_cmds, *cmds))
        return 0, f"would write {target}:\n{content}{cmd_preview}"

    existed = target.exists()
    try:
        write_private_text(target, content, force=True, mode=0o644)
    except (ConfigError, OSError) as exc:
        return 2, str(exc)

    for cmd in pre_cmds:
        _run_cmd(runner, cmd)

    if stop_daemon is not None:
        stop_daemon()
    elif home is None and runner is subprocess.run:
        from hedgerow.daemon import daemon_down

        daemon_down()

    for cmd in cmds:
        rc, msg = _run_cmd(runner, cmd)
        if rc != 0:
            if not existed:
                try:
                    target.unlink(missing_ok=True)
                except OSError:
                    pass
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
            if _is_absent_service_error(plat, msg):
                return 0, f"Windows scheduled task {_WIN_TASK_NAME} not installed"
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
        if _is_absent_service_error(plat, msg):
            return 0, f"removed {plat} service at {target}"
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


def service_restart_if_active(
    platform: str = "auto",
    *,
    home: Path | None = None,
    runner: Runner = subprocess.run,
) -> tuple[bool, int, str]:
    """Restart the OS-managed service when installed and active/loaded."""
    st = service_status(platform, home=home, runner=runner)
    if not st["installed"]:
        return False, 0, ""
    plat = str(st["platform"])
    detail = str(st["detail"])
    if plat == "systemd" and detail == "active":
        rc, msg = _run_cmd(runner, ["systemctl", "--user", "restart", "hedgerow"])
        return True, rc, msg
    if plat == "launchd" and detail == "loaded":
        rc, msg = _run_cmd(
            runner, ["launchctl", "kickstart", "-k", f"{_launchd_domain()}/{_LAUNCHD_LABEL}"]
        )
        return True, rc, msg
    if plat == "windows":
        from hedgerow.daemon import _state_nonce, daemon_down, query_health, read_daemon_state

        daemon_st = read_daemon_state()
        daemon_url = str(daemon_st.get("url") or "") if daemon_st else ""
        if (
            daemon_st is None
            or not daemon_url
            or query_health(daemon_url, timeout=1.0, nonce=_state_nonce(daemon_st)) is None
        ):
            return False, 0, ""
        down_rc, down_msg = daemon_down()
        if down_rc != 0:
            return True, down_rc, down_msg
        rc, msg = _run_cmd(runner, ["schtasks", "/Run", "/TN", _WIN_TASK_NAME])
        return True, rc, msg
    return False, 0, ""
