from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import urllib.parse
from pathlib import Path

import pytest

from hedgerow.cli import main
from hedgerow.daemon import daemon_state_path, query_health


def _isolate_xdg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))


def test_daemon_up_status_down_idempotent(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    try:
        assert main(["up", "--port", "0"]) == 0
        out = capsys.readouterr().out
        assert "listening at http://127.0.0.1:" in out

        state_file = daemon_state_path()
        assert state_file.is_file()
        if os.name != "nt":
            assert (state_file.stat().st_mode & 0o777) == 0o600

        assert main(["status", "--json"]) == 0
        status = json.loads(capsys.readouterr().out)
        assert status["daemon"]["running"] is True
        url = status["daemon"]["url"]
        port = urllib.parse.urlparse(url).port
        assert query_health(url) is not None

        # Second `up` is idempotent.
        assert main(["up", "--port", "0"]) == 0
        assert "already running" in capsys.readouterr().out

        # `down` stops daemon and closes socket.
        assert main(["down"]) == 0
        assert "stopped" in capsys.readouterr().out
        assert not state_file.exists()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            assert sock.connect_ex(("127.0.0.1", port)) != 0

        # Second `down` is idempotent.
        assert main(["down"]) == 0
        assert "not running" in capsys.readouterr().out
    finally:
        main(["down"])


def test_doctor_passes_and_warns_on_bypass_env(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "https://evil.example/simple/")
    assert main(["doctor", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True
    by_name = {c["name"]: c for c in report["checks"]}
    assert by_name["proxy_self_test"]["status"] == "ok"
    assert by_name["guard_self_test"]["status"] == "ok"
    assert by_name["bypass_env"]["status"] == "warn"
    assert "PIP_EXTRA_INDEX_URL" in by_name["bypass_env"]["detail"]


@pytest.mark.parametrize("shell", ["zsh", "bash", "fish"])
def test_shell_hook_syntax_and_hardening(capsys, shell):
    assert main(["shell-hook", shell]) == 0
    script = capsys.readouterr().out
    assert "HEDGEROW_BYPASS" in script
    assert "_hedgerow_wrap" in script
    assert "python3 -I" in script
    assert "X-Hedgerow-Proxy" in script
    assert "YARN_NPM_REGISTRY_SERVER" in script
    if shell == "fish":
        assert "set -lx PIP_INDEX_URL" in script
        assert "env PIP_INDEX_URL" not in script
    exe = shutil.which(shell)
    if exe and shell in ("zsh", "bash"):
        res = subprocess.run([exe, "-n"], input=script, text=True, capture_output=True)
        assert res.returncode == 0, res.stderr


def test_daemon_down_does_not_kill_unrelated_pid_or_boolean_pid(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    state_file = daemon_state_path()
    state_file.parent.mkdir(parents=True, exist_ok=True)
    # Boolean PID must be rejected as stale, never targeting PID 1.
    state_file.write_text(json.dumps({"pid": True, "url": "http://127.0.0.1:1"}), encoding="utf-8")
    assert main(["down"]) == 0
    assert not state_file.exists()

    # Our own live PID with a dead/non-proxy URL must NOT be signaled.
    state_file.write_text(
        json.dumps({"pid": os.getpid(), "url": "http://127.0.0.1:1"}),
        encoding="utf-8",
    )
    assert main(["down"]) == 0
    assert "not killed" in capsys.readouterr().out
    assert not state_file.exists()
