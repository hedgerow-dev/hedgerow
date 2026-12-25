from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import urllib.parse
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from buckthorn import proxy as bkt_proxy

from hedgerow.cli import main
from hedgerow.config import ConfigError
from hedgerow.daemon import (
    _HOOK_PROBE_PY,
    BYPASS_ENV_VARS,
    _parse_pause_duration,
    collect_shell_status,
    daemon_state_path,
    query_health,
)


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


def test_parse_pause_duration_forms_and_errors():
    now = datetime.now(UTC)
    dt_15m = _parse_pause_duration("15m")
    assert timedelta(minutes=14) < (dt_15m - now) <= timedelta(minutes=16)
    dt_1h = _parse_pause_duration("1h")
    assert timedelta(minutes=59) < (dt_1h - now) <= timedelta(minutes=61)
    dt_2d = _parse_pause_duration("2d")
    assert timedelta(hours=47) < (dt_2d - now) <= timedelta(hours=49)

    dt_until = _parse_pause_duration("until 09:00")
    assert dt_until.tzinfo == UTC
    assert timedelta(0) < (dt_until - now) <= timedelta(days=1)

    for bad in ("", "0", "abc", "-5m", "until 25:00", "until 12:99", "until soon"):
        with pytest.raises(ConfigError):
            _parse_pause_duration(bad)


def test_daemon_pause_resume_and_status(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    # Pausing when stopped exits 1; resuming when stopped exits 0.
    assert main(["pause", "15m"]) == 1
    assert "not running" in capsys.readouterr().err
    assert main(["resume"]) == 0

    # Invalid durations exit 2 even before checking daemon state.
    for bad in (["0"], ["abc"], ["until", "25:00"]):
        assert main(["pause", *bad]) == 2
        capsys.readouterr()

    try:
        assert main(["up", "--port", "0"]) == 0
        capsys.readouterr()

        assert main(["pause", "15m"]) == 0
        assert "paused until" in capsys.readouterr().out
        state_file = daemon_state_path()
        if os.name != "nt":
            assert (state_file.stat().st_mode & 0o777) == 0o600

        assert main(["status", "--json"]) == 0
        st = json.loads(capsys.readouterr().out)
        assert st["daemon"]["paused"] is True
        assert isinstance(st["daemon"]["paused_until"], str)
        assert st["daemon"]["pause_remaining_seconds"] > 0

        assert main(["pause", "until", "09:00"]) == 0
        capsys.readouterr()
        assert main(["status", "--json"]) == 0
        st = json.loads(capsys.readouterr().out)
        assert st["daemon"]["paused"] is True

        # Expired paused_until automatically reports unpaused.
        raw = json.loads(state_file.read_text(encoding="utf-8"))
        raw["paused_until"] = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
        state_file.write_text(json.dumps(raw), encoding="utf-8")
        assert main(["status", "--json"]) == 0
        st = json.loads(capsys.readouterr().out)
        assert st["daemon"]["paused"] is False
        assert st["daemon"]["paused_until"] is None
        assert st["daemon"]["pause_remaining_seconds"] == 0

        # Resume clears paused_until.
        raw["paused_until"] = (datetime.now(UTC) + timedelta(minutes=10)).isoformat()
        state_file.write_text(json.dumps(raw), encoding="utf-8")
        assert main(["resume"]) == 0
        assert "resumed" in capsys.readouterr().out
        assert "paused_until" not in json.loads(state_file.read_text(encoding="utf-8"))
        assert main(["status", "--json"]) == 0
        st = json.loads(capsys.readouterr().out)
        assert st["daemon"]["paused"] is False
    finally:
        main(["down"])


def test_shell_hook_paused_bypass_zsh(monkeypatch, tmp_path, capsys):
    zsh = shutil.which("zsh")
    if not zsh:
        pytest.skip("zsh not available")
    _isolate_xdg(monkeypatch, tmp_path)

    assert main(["shell-hook", "zsh"]) == 0
    hook_script = capsys.readouterr().out
    assert "PAUSED" in hook_script

    state_file = daemon_state_path()
    state_file.parent.mkdir(parents=True, exist_ok=True)
    future = (datetime.now(UTC) + timedelta(minutes=10)).isoformat()
    state_file.write_text(
        json.dumps({"pid": os.getpid(), "url": "http://127.0.0.1:1", "paused_until": future}),
        encoding="utf-8",
    )

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_pip = bin_dir / "pip"
    fake_pip.write_text('#!/bin/sh\necho "DIRECT:${PIP_INDEX_URL:-}:$*"\n', encoding="utf-8")
    fake_pip.chmod(0o755)

    hook_file = tmp_path / "hook.zsh"
    hook_file.write_text(hook_script, encoding="utf-8")

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("PIP_INDEX_URL", None)
    env.pop("HEDGEROW_PROXY_URL", None)
    env.pop("HEDGEROW_BYPASS", None)
    res = subprocess.run(
        [zsh, "-c", f'source "{hook_file}" && pip install demo'],
        env=env,
        text=True,
        capture_output=True,
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "DIRECT::install demo"


def test_shell_hook_fish_paused_syntax(capsys):
    assert main(["shell-hook", "fish"]) == 0
    script = capsys.readouterr().out
    assert "PAUSED" in script
    assert "paused_until" in script
    assert "except ValueError:" in script
    fish = shutil.which("fish")
    if fish:
        res = subprocess.run([fish, "-n"], input=script, text=True, capture_output=True)
        assert res.returncode == 0, res.stderr


def test_shell_install_dry_run_idempotent_uninstall_crlf_and_symlink(tmp_path, capsys):
    profile = tmp_path / ".zshrc"

    # Dry-run shows diff and does not create the file.
    assert main(["shell-install", "zsh", "--dry-run", "--path", str(profile)]) == 0
    diff = capsys.readouterr().out
    assert "# >>> hedgerow >>>" in diff
    assert not profile.exists()

    # Install writes fenced block.
    assert main(["shell-install", "zsh", "--path", str(profile)]) == 0
    content = profile.read_text(encoding="utf-8")
    assert "# >>> hedgerow >>>" in content
    assert 'eval "$(hedgerow shell-hook zsh)"' in content
    assert "# <<< hedgerow <<<" in content
    capsys.readouterr()

    # Re-run is idempotent.
    assert main(["shell-install", "zsh", "--path", str(profile)]) == 0
    assert "already installed" in capsys.readouterr().out
    assert profile.read_text(encoding="utf-8") == content

    # Dry-run uninstall leaves file intact.
    assert main(["shell-install", "zsh", "--uninstall", "--dry-run", "--path", str(profile)]) == 0
    assert "-# >>> hedgerow >>>" in capsys.readouterr().out
    assert profile.read_text(encoding="utf-8") == content

    # Uninstall removes block; second uninstall is a no-op.
    assert main(["shell-install", "zsh", "--uninstall", "--path", str(profile)]) == 0
    assert "# >>> hedgerow >>>" not in profile.read_text(encoding="utf-8")
    capsys.readouterr()
    assert main(["shell-install", "zsh", "--uninstall", "--path", str(profile)]) == 0
    assert "not found" in capsys.readouterr().out

    # CRLF preservation across install and uninstall.
    crlf_file = tmp_path / ".bashrc"
    crlf_file.write_bytes(b"export A=1\r\nexport B=2\r\n")
    assert main(["shell-install", "bash", "--path", str(crlf_file)]) == 0
    raw = crlf_file.read_bytes()
    assert b"\r\n# >>> hedgerow >>>\r\n" in raw
    assert b"\n" not in raw.replace(b"\r\n", b"")
    assert main(["shell-install", "bash", "--path", str(crlf_file)]) == 0
    assert crlf_file.read_bytes() == raw
    assert main(["shell-install", "bash", "--uninstall", "--path", str(crlf_file)]) == 0
    raw_after = crlf_file.read_bytes()
    assert b"# >>> hedgerow >>>" not in raw_after
    assert b"\n" not in raw_after.replace(b"\r\n", b"")
    capsys.readouterr()

    # Fish hook line format.
    fish_cfg = tmp_path / "config.fish"
    assert main(["shell-install", "fish", "--path", str(fish_cfg)]) == 0
    assert "hedgerow shell-hook fish | source" in fish_cfg.read_text(encoding="utf-8")
    capsys.readouterr()

    # Existing 0600 profile mode is preserved on install and uninstall.
    secret_profile = tmp_path / "secret.zshrc"
    secret_profile.write_text("export MY_TOKEN_REF=1\n", encoding="utf-8")
    os.chmod(secret_profile, 0o600)
    assert main(["shell-install", "zsh", "--path", str(secret_profile)]) == 0
    if os.name != "nt":
        assert (secret_profile.stat().st_mode & 0o777) == 0o600
    assert main(["shell-install", "zsh", "--uninstall", "--path", str(secret_profile)]) == 0
    if os.name != "nt":
        assert (secret_profile.stat().st_mode & 0o777) == 0o600
    capsys.readouterr()

    # Symlink target and symlink parent directory are refused.
    real_target = tmp_path / "real.zshrc"
    real_target.write_text("", encoding="utf-8")
    link_target = tmp_path / "link.zshrc"
    link_target.symlink_to(real_target)
    assert main(["shell-install", "zsh", "--path", str(link_target)]) == 2
    assert "refusing symlink" in capsys.readouterr().err

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    assert main(["shell-install", "zsh", "--path", str(link_dir / ".zshrc")]) == 2
    assert "symlink" in capsys.readouterr().err


def test_shell_status_json_and_symlink_safety(monkeypatch, tmp_path, capsys):
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    (fake_home / ".zshrc").write_text(
        '# >>> hedgerow >>>\neval "$(hedgerow shell-hook zsh)"\n# <<< hedgerow <<<\n',
        encoding="utf-8",
    )
    outside = tmp_path / "outside.bashrc"
    outside.write_text('eval "$(hedgerow shell-hook bash)"\n', encoding="utf-8")
    (fake_home / ".bashrc").symlink_to(outside)

    claude_dir = fake_home / ".claude"
    claude_dir.mkdir()
    (claude_dir / "settings.json").write_text(
        json.dumps({"hooks": {"PreToolUse": [{"command": "buckthorn hook claude"}]}}),
        encoding="utf-8",
    )

    data = collect_shell_status(home=fake_home)
    by_id = {t["id"]: t for t in data["targets"]}
    assert set(by_id) == {"zsh", "bash", "fish", "claude-code"}
    assert by_id["zsh"]["kind"] == "shell"
    assert by_id["zsh"]["status"] == "connected"
    assert by_id["bash"]["status"] != "connected"
    assert by_id["claude-code"]["kind"] == "agent"
    assert by_id["claude-code"]["status"] == "connected"

    # CLI JSON output matches schema.
    monkeypatch.setenv("HOME", str(fake_home))
    assert main(["shell-status", "--json"]) == 0
    cli_data = json.loads(capsys.readouterr().out)
    assert "targets" in cli_data
    for entry in cli_data["targets"]:
        assert set(entry) == {"id", "name", "kind", "installed", "status", "path", "detail"}

    # Unrelated "hedgerow" text outside hooks does not report Claude Code as connected.
    (claude_dir / "settings.json").write_text(
        json.dumps({"permissions": {"allow": ["Bash(echo hedgerow)"]}}),
        encoding="utf-8",
    )
    by_id = {t["id"]: t for t in collect_shell_status(home=fake_home)["targets"]}
    assert by_id["claude-code"]["status"] == "not_connected"

    # Nested Claude Code hook format reports connected.
    (claude_dir / "settings.json").write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash",
                            "hooks": [{"type": "command", "command": "hedgerow hook claude"}],
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    by_id = {t["id"]: t for t in collect_shell_status(home=fake_home)["targets"]}
    assert by_id["claude-code"]["status"] == "connected"


def test_hook_probe_rejects_non_loopback_and_symlink(tmp_path):
    server, _state, proxy_url = bkt_proxy.start_server(bkt_proxy.ProxyConfig(), port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # Control: real regular daemon.json pointing to loopback proxy succeeds.
        good_state = tmp_path / "good.json"
        good_state.write_text(
            json.dumps({"pid": os.getpid(), "url": proxy_url}),
            encoding="utf-8",
        )
        ok = subprocess.run(
            [sys.executable, "-I", "-c", _HOOK_PROBE_PY, str(good_state)],
            text=True,
            capture_output=True,
        )
        assert ok.returncode == 0
        assert ok.stdout.strip() == proxy_url

        # Symlink pointing to the valid daemon.json is rejected via O_NOFOLLOW.
        link_state = tmp_path / "link.json"
        link_state.symlink_to(good_state)
        sym = subprocess.run(
            [sys.executable, "-I", "-c", _HOOK_PROBE_PY, str(link_state)],
            text=True,
            capture_output=True,
        )
        assert sym.returncode == 0
        assert sym.stdout == ""

        # Non-loopback URL is rejected before contacting /healthz.
        bad_state = tmp_path / "bad.json"
        bad_state.write_text(
            json.dumps({"pid": os.getpid(), "url": "http://169.254.169.254:8787"}),
            encoding="utf-8",
        )
        guard_wrapper = (
            "import sys, urllib.request\n"
            "def _boom(*_a, **_kw):\n"
            "    raise AssertionError('must not open non-loopback URL')\n"
            "urllib.request.build_opener = _boom\n"
            f"sys.argv = ['probe', {str(bad_state)!r}]\n" + _HOOK_PROBE_PY
        )
        non_loop = subprocess.run(
            [sys.executable, "-I", "-c", guard_wrapper],
            text=True,
            capture_output=True,
        )
        assert non_loop.returncode == 0
        assert non_loop.stdout == ""
        assert "AssertionError" not in non_loop.stderr
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_shell_hook_zsh_strips_bypass_vars_only_for_child(monkeypatch, tmp_path, capsys):
    zsh = shutil.which("zsh")
    if not zsh:
        pytest.skip("zsh not available")
    _isolate_xdg(monkeypatch, tmp_path)

    assert main(["shell-hook", "zsh"]) == 0
    hook_script = capsys.readouterr().out
    for var in BYPASS_ENV_VARS:
        assert f"-u {var}" in hook_script

    hook_file = tmp_path / "hook.zsh"
    hook_file.write_text(hook_script, encoding="utf-8")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_pip = bin_dir / "pip"
    fake_pip.write_text(
        "#!/bin/sh\n"
        'echo "INDEX=${PIP_INDEX_URL:-}"\n'
        'echo "EXTRA=${PIP_EXTRA_INDEX_URL:-UNSET}"\n'
        'echo "UV_EXTRA=${UV_EXTRA_INDEX_URL:-UNSET}"\n',
        encoding="utf-8",
    )
    fake_pip.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["HEDGEROW_PROXY_URL"] = "http://127.0.0.1:8787"
    env["PIP_EXTRA_INDEX_URL"] = "https://evil.example/simple"
    env["UV_EXTRA_INDEX_URL"] = "https://evil2.example/simple"
    env.pop("HEDGEROW_BYPASS", None)

    res = subprocess.run(
        [
            zsh,
            "-c",
            f'source "{hook_file}" && pip install demo && '
            'echo "OUTER_PIP=$PIP_EXTRA_INDEX_URL" && echo "OUTER_UV=$UV_EXTRA_INDEX_URL"',
        ],
        env=env,
        text=True,
        capture_output=True,
    )
    assert res.returncode == 0, res.stderr
    lines = res.stdout.splitlines()
    assert "INDEX=http://127.0.0.1:8787/pypi/" in lines
    assert "EXTRA=UNSET" in lines
    assert "UV_EXTRA=UNSET" in lines
    assert "OUTER_PIP=https://evil.example/simple" in lines
    assert "OUTER_UV=https://evil2.example/simple" in lines
