"""Tests for hedgerow.service (systemd, launchd, and Windows login auto-start)."""

from __future__ import annotations

import json
import os
import plistlib
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from hedgerow import service as service_mod
from hedgerow.cli import main
from hedgerow.config import ConfigError
from hedgerow.service import (
    _validate_exec_path,
    detect_platform,
    service_install,
    service_status,
    service_uninstall,
)


class _RecordingRunner:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr

    def __call__(self, cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append((list(cmd), dict(kwargs)))
        return subprocess.CompletedProcess(
            cmd, self.returncode, stdout=self.stdout, stderr=self.stderr
        )


def test_detect_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    assert detect_platform("systemd") == "systemd"
    assert detect_platform("launchd") == "launchd"
    assert detect_platform("windows") == "windows"
    with pytest.raises(ConfigError):
        detect_platform("unknown")

    monkeypatch.setattr(sys, "platform", "darwin")
    assert detect_platform("auto") == "launchd"
    monkeypatch.setattr(sys, "platform", "win32")
    assert detect_platform("auto") == "windows"
    monkeypatch.setattr(sys, "platform", "linux")
    assert detect_platform("auto") == "systemd"


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "/usr/bin/python\x00evil",
        "/usr/bin/python\nExecStart=/bin/sh",
        "/usr/bin/python\r\nfoo",
        "/usr/bin/python\tbar",
        "/usr/bin/python\x7f",
        '/usr/bin/"python"',
        "/usr/bin/'python'",
    ],
)
def test_validate_exec_path_rejects_unsafe_values(bad_path: str) -> None:
    with pytest.raises(ConfigError):
        _validate_exec_path(bad_path)


def test_service_systemd_install_dry_run_status_uninstall(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    cfg_file = tmp_path / "config.toml"
    cfg_file.write_text("[proxy]\nenabled = true\n", encoding="utf-8")
    unit_path = fake_home / ".config" / "systemd" / "user" / "hedgerow.service"

    # Dry-run writes nothing and invokes no subprocess.
    dry_runner = _RecordingRunner()
    rc, msg = service_install(
        "systemd", dry_run=True, home=fake_home, config_path=cfg_file, runner=dry_runner
    )
    assert rc == 0
    assert "would write" in msg
    assert "ExecStart=" in msg
    assert not unit_path.exists()
    assert dry_runner.calls == []

    # Install writes unit file and runs daemon-reload + enable --now with shell=False.
    runner = _RecordingRunner()
    rc, msg = service_install("systemd", home=fake_home, config_path=cfg_file, runner=runner)
    assert rc == 0
    assert unit_path.is_file()
    if os.name != "nt":
        assert (unit_path.stat().st_mode & 0o777) == 0o644
    content = unit_path.read_text(encoding="utf-8")
    assert (
        f'ExecStart="{sys.executable}" -P -m hedgerow _serve --config {cfg_file.resolve()}'
        in content
    )
    assert "Restart=on-failure" in content
    assert "RestartSec=5" in content
    assert "StartLimitIntervalSec=60" in content
    assert "StartLimitBurst=5" in content
    assert len(runner.calls) == 2
    assert runner.calls[0][0] == ["systemctl", "--user", "daemon-reload"]
    assert runner.calls[1][0] == ["systemctl", "--user", "enable", "--now", "hedgerow"]
    assert all(kw["shell"] is False for _, kw in runner.calls)

    # Status reports installed.
    status_runner = _RecordingRunner(returncode=0, stdout="active\n")
    st = service_status("systemd", home=fake_home, runner=status_runner)
    assert st == {
        "platform": "systemd",
        "target": str(unit_path),
        "installed": True,
        "detail": "active",
    }

    # Uninstall dry-run leaves file intact.
    un_dry = _RecordingRunner()
    rc, msg = service_uninstall("systemd", dry_run=True, home=fake_home, runner=un_dry)
    assert rc == 0
    assert unit_path.exists()
    assert un_dry.calls == []

    # Uninstall disables service and removes unit file.
    un_runner = _RecordingRunner()
    rc, msg = service_uninstall("systemd", home=fake_home, runner=un_runner)
    assert rc == 0
    assert not unit_path.exists()
    assert un_runner.calls[0][0] == ["systemctl", "--user", "disable", "--now", "hedgerow"]
    assert un_runner.calls[0][1]["shell"] is False

    # Status after uninstall reports not installed.
    st_after = service_status("systemd", home=fake_home, runner=_RecordingRunner())
    assert st_after["installed"] is False


def test_service_launchd_plist_round_trip_and_xml_safety(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    # XML metacharacters must be safely encoded by plistlib, never interpolated.
    cfg_file = tmp_path / "dir&<tag>" / "config.toml"
    cfg_file.parent.mkdir(parents=True)
    cfg_file.write_text("[proxy]\nenabled = true\n", encoding="utf-8")
    plist_path = fake_home / "Library" / "LaunchAgents" / "dev.hedgerow.daemon.plist"

    runner = _RecordingRunner()
    rc, msg = service_install("launchd", home=fake_home, config_path=cfg_file, runner=runner)
    assert rc == 0
    assert plist_path.is_file()
    if os.name != "nt":
        assert (plist_path.stat().st_mode & 0o777) == 0o644

    parsed = plistlib.loads(plist_path.read_bytes())
    assert parsed["Label"] == "dev.hedgerow.daemon"
    assert parsed["RunAtLoad"] is True
    assert parsed["KeepAlive"] == {"SuccessfulExit": False}
    assert parsed["ThrottleInterval"] == 30
    assert parsed["ProgramArguments"] == [
        sys.executable,
        "-P",
        "-m",
        "hedgerow",
        "_serve",
        "--config",
        str(cfg_file.resolve()),
    ]
    assert len(runner.calls) == 1
    cmd, kw = runner.calls[0]
    uid = os.getuid() if hasattr(os, "getuid") else 0
    assert cmd == ["launchctl", "bootstrap", f"gui/{uid}", str(plist_path)]
    assert kw["shell"] is False

    # Status reports installed.
    st = service_status("launchd", home=fake_home, runner=_RecordingRunner(returncode=0))
    assert st["platform"] == "launchd"
    assert st["installed"] is True

    # Uninstall boots out and removes plist.
    un_runner = _RecordingRunner()
    rc, _ = service_uninstall("launchd", home=fake_home, runner=un_runner)
    assert rc == 0
    assert not plist_path.exists()
    assert un_runner.calls[0][0] == ["launchctl", "bootout", f"gui/{uid}", str(plist_path)]


def test_service_windows_schtasks_and_pythonw(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_bin = tmp_path / "Python"
    fake_bin.mkdir()
    fake_py = fake_bin / "python.exe"
    fake_pyw = fake_bin / "pythonw.exe"
    fake_py.write_bytes(b"")
    fake_pyw.write_bytes(b"")
    monkeypatch.setattr(sys, "executable", str(fake_py))

    # Dry-run shows schtasks argv and prefers pythonw.exe.
    dry_runner = _RecordingRunner()
    rc, msg = service_install("windows", dry_run=True, runner=dry_runner)
    assert rc == 0
    assert dry_runner.calls == []
    assert "schtasks /Create /F /SC ONLOGON /RL LIMITED /TN HedgerowDaemon /TR" in msg
    assert str(fake_pyw) in msg

    runner = _RecordingRunner()
    rc, _ = service_install("windows", runner=runner)
    assert rc == 0
    assert len(runner.calls) == 1
    cmd, kw = runner.calls[0]
    assert cmd[:9] == [
        "schtasks",
        "/Create",
        "/F",
        "/SC",
        "ONLOGON",
        "/RL",
        "LIMITED",
        "/TN",
        "HedgerowDaemon",
    ]
    assert cmd[9] == "/TR"
    assert f'"{fake_pyw}" -P -m hedgerow _serve' == cmd[10]
    assert kw["shell"] is False

    # Status queries task name.
    st_runner = _RecordingRunner(returncode=0)
    st = service_status("windows", runner=st_runner)
    assert st["platform"] == "windows"
    assert st["target"] == "HedgerowDaemon"
    assert st["installed"] is True
    assert st_runner.calls[0][0] == ["schtasks", "/Query", "/TN", "HedgerowDaemon"]

    # Uninstall deletes task.
    un_runner = _RecordingRunner()
    rc, _ = service_uninstall("windows", runner=un_runner)
    assert rc == 0
    assert un_runner.calls[0][0] == ["schtasks", "/Delete", "/F", "/TN", "HedgerowDaemon"]


def test_service_refuses_symlinks_and_bad_executable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    unit_dir = fake_home / ".config" / "systemd" / "user"
    unit_dir.mkdir(parents=True)
    real_file = tmp_path / "real.service"
    real_file.write_text("", encoding="utf-8")
    link_unit = unit_dir / "hedgerow.service"
    link_unit.symlink_to(real_file)

    runner = _RecordingRunner()
    rc, msg = service_install("systemd", home=fake_home, runner=runner)
    assert rc == 2
    assert "refusing symlink" in msg
    assert runner.calls == []

    rc, msg = service_uninstall("systemd", home=fake_home, runner=runner)
    assert rc == 2
    assert "refusing symlink" in msg

    st = service_status("systemd", home=fake_home, runner=runner)
    assert st["installed"] is False
    assert "symlink" in st["detail"]

    # Symlink parent dir refused for launchd.
    real_agents = tmp_path / "real_agents"
    real_agents.mkdir()
    lib_dir = fake_home / "Library"
    lib_dir.mkdir()
    (lib_dir / "LaunchAgents").symlink_to(real_agents)
    rc, msg = service_install("launchd", home=fake_home, runner=runner)
    assert rc == 2
    assert "refusing symlink" in msg

    # Control-char executable rejected before writing anything.
    monkeypatch.setattr(service_mod.sys, "executable", "/usr/bin/py\nExecStart=/bin/sh")
    clean_home = tmp_path / "clean_home"
    clean_home.mkdir()
    rc, msg = service_install("systemd", home=clean_home, runner=runner)
    assert rc == 2
    assert "control character" in msg


def test_cli_service_dry_run_and_status_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    assert main(["service", "install", "--platform", "launchd", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "dev.hedgerow.daemon.plist" in out
    assert "launchctl bootstrap" in out

    assert main(["service", "status", "--platform", "systemd", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(data) == {"platform", "target", "installed", "detail"}
    assert data["platform"] == "systemd"
    assert data["installed"] is False
