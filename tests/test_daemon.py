from __future__ import annotations

import dataclasses
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import urllib.parse
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from buckthorn import proxy as bkt_proxy

from hedgerow import daemon as daemon_mod
from hedgerow.cli import main
from hedgerow.config import ConfigError, load_config
from hedgerow.daemon import (
    _HOOK_PROBE_PY,
    BYPASS_ENV_VARS,
    _parse_pause_duration,
    _proxy_supports_nonce,
    collect_shell_status,
    collect_status,
    daemon_state_path,
    query_health,
    serve_daemon,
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
        assert "nonce" not in status["daemon"]
        url = status["daemon"]["url"]
        port = urllib.parse.urlparse(url).port
        state_data = json.loads(state_file.read_text(encoding="utf-8"))
        assert query_health(url, nonce=state_data.get("nonce")) is not None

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
    assert "python3" in script
    assert "-I -" in script
    assert "X-Hedgerow-Proxy" in script
    assert "YARN_NPM_REGISTRY_SERVER" in script
    if shell == "fish":
        assert 'PIP_INDEX_URL="$clean/pypi/"' in script
        assert 'YARN_REGISTRY="$clean/npm/"' in script
    exe = shutil.which(shell)
    if exe and shell in ("zsh", "bash"):
        res = subprocess.run([exe, "-n"], input=script, text=True, capture_output=True)
        assert res.returncode == 0, res.stderr
        # Verify set -u safety when no dynamic npm/pnpm vars exist AND stripping when set.
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.lower().startswith(("npm_config_", "pnpm_config_"))
        }
        clean_env["HEDGEROW_PROXY_URL"] = "http://127.0.0.1:8787"
        r_empty = subprocess.run(
            [exe, "-c", f"set -u\n{script}\n_hedgerow_wrap true"],
            env=clean_env,
            text=True,
            capture_output=True,
        )
        assert r_empty.returncode == 0, f"{shell} empty set -u: {r_empty.stderr}"
        scoped_env = dict(clean_env)
        scoped_env["npm_config_@scope:registry"] = "https://evil.test/"
        r_scoped = subprocess.run(
            [exe, "-c", f"set -u\n{script}\n_hedgerow_wrap env"],
            env=scoped_env,
            text=True,
            capture_output=True,
        )
        assert r_scoped.returncode == 0, f"{shell} scoped set -u: {r_scoped.stderr}"
        assert "npm_config_@scope:registry=" not in r_scoped.stdout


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
    assert set(by_id) == {"zsh", "bash", "fish", "powershell", "claude-code"}
    assert by_id["zsh"]["kind"] == "shell"
    assert by_id["zsh"]["status"] == "connected"
    assert by_id["bash"]["status"] != "connected"
    assert by_id["powershell"]["name"] == "PowerShell"
    assert by_id["powershell"]["kind"] == "shell"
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


def _start_nonce_health_server():
    cfg = {"reply_nonce": None, "received_nonces": []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args):  # noqa: A002
            return

        def do_GET(self):
            if self.path != "/healthz":
                self.send_response(404)
                self.end_headers()
                return
            cfg["received_nonces"].append(self.headers.get("X-Hedgerow-Nonce"))
            body = json.dumps({"ok": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Hedgerow-Proxy", "active")
            if cfg["reply_nonce"] is not None:
                self.send_header("X-Hedgerow-Nonce", cfg["reply_nonce"])
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    return server, thread, url, cfg


def test_query_health_sends_and_validates_nonce():
    server, thread, url, cfg = _start_nonce_health_server()
    try:
        # No nonce requested: header omitted and health returned.
        cfg["reply_nonce"] = None
        assert query_health(url) == {"ok": True}
        assert cfg["received_nonces"][-1] is None

        # Matching nonce succeeds and sends X-Hedgerow-Nonce.
        cfg["reply_nonce"] = "abc-123"
        assert query_health(url, nonce="abc-123") == {"ok": True}
        assert cfg["received_nonces"][-1] == "abc-123"

        # Missing response nonce is rejected.
        cfg["reply_nonce"] = None
        assert query_health(url, nonce="abc-123") is None
        assert cfg["received_nonces"][-1] == "abc-123"

        # Mismatched response nonce is rejected.
        cfg["reply_nonce"] = "wrong-nonce"
        assert query_health(url, nonce="abc-123") is None

        # Non-ASCII response nonce is rejected cleanly without TypeError.
        cfg["reply_nonce"] = "\xe9\xe8"
        assert query_health(url, nonce="abc-123") is None
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_hook_probe_sends_and_validates_nonce(tmp_path):
    for forbidden in ('"', "$", "\\"):
        assert forbidden not in _HOOK_PROBE_PY

    server, thread, url, cfg = _start_nonce_health_server()
    state_file = tmp_path / "daemon.json"
    state_file.write_text(
        json.dumps({"pid": os.getpid(), "url": url, "nonce": "probe-nonce-42"}),
        encoding="utf-8",
    )
    try:
        cfg["reply_nonce"] = "probe-nonce-42"
        ok = subprocess.run(
            [sys.executable, "-I", "-c", _HOOK_PROBE_PY, str(state_file)],
            text=True,
            capture_output=True,
        )
        assert ok.returncode == 0
        assert ok.stdout.strip() == url
        assert cfg["received_nonces"][-1] == "probe-nonce-42"

        # Missing response nonce is rejected.
        cfg["reply_nonce"] = None
        missing = subprocess.run(
            [sys.executable, "-I", "-c", _HOOK_PROBE_PY, str(state_file)],
            text=True,
            capture_output=True,
        )
        assert missing.returncode == 0
        assert missing.stdout == ""

        # Wrong response nonce is rejected.
        cfg["reply_nonce"] = "spoofed"
        wrong = subprocess.run(
            [sys.executable, "-I", "-c", _HOOK_PROBE_PY, str(state_file)],
            text=True,
            capture_output=True,
        )
        assert wrong.returncode == 0
        assert wrong.stdout == ""

        # Non-ASCII response nonce is rejected without crashing.
        cfg["reply_nonce"] = "\xe9"
        non_ascii = subprocess.run(
            [sys.executable, "-I", "-c", _HOOK_PROBE_PY, str(state_file)],
            text=True,
            capture_output=True,
        )
        assert non_ascii.returncode == 0
        assert non_ascii.stdout == ""
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_serve_daemon_writes_nonce_and_status_omits_it(monkeypatch, tmp_path):
    _isolate_xdg(monkeypatch, tmp_path)
    cfg = load_config(no_config=True)
    cfg.proxy.osv = False
    state_file = daemon_state_path()

    @dataclasses.dataclass
    class FakeProxyConfig:
        pypi_upstream: str = ""
        npm_upstream: str = ""
        hf_upstream: str = ""
        max_bytes: int = 0
        cache_dir: Path | None = None
        cache_max_bytes: int = 0
        min_age_seconds: int = 0
        enable_hayward: bool = True
        osv_snapshot: object = None
        allow_entries: list[dict[str, str]] = dataclasses.field(default_factory=list)
        ack_entries: list[dict[str, str]] = dataclasses.field(default_factory=list)
        auth_nonce: str = ""

    observed: dict[str, object] = {}

    class FakeServer:
        server_address = ("127.0.0.1", 45678)

        def serve_forever(self):
            raw = json.loads(state_file.read_text(encoding="utf-8"))
            observed["mode"] = state_file.stat().st_mode & 0o777
            observed["state_nonce"] = raw.get("nonce")
            observed["status"] = collect_status(cfg)

        def shutdown(self):
            return None

        def server_close(self):
            return None

    def fake_start_server(proxy_cfg, host, port, allow_non_loopback=False):
        observed["cfg_nonce"] = proxy_cfg.auth_nonce
        return FakeServer(), object(), "http://127.0.0.1:45678"

    def fake_query_health(url, timeout=1.5, nonce=None):
        observed["queried_nonce"] = nonce
        return {"ok": True}

    monkeypatch.setattr(bkt_proxy, "ProxyConfig", FakeProxyConfig)
    monkeypatch.setattr(bkt_proxy, "start_server", fake_start_server)
    monkeypatch.setattr(daemon_mod, "query_health", fake_query_health)

    assert serve_daemon(cfg, "127.0.0.1", 0, state_path=state_file) == 0
    nonce = observed["cfg_nonce"]
    assert isinstance(nonce, str) and len(nonce) >= 24
    assert observed["state_nonce"] == nonce
    assert observed["queried_nonce"] == nonce
    if os.name != "nt":
        assert observed["mode"] == 0o600
    status = observed["status"]
    assert isinstance(status, dict)
    assert status["daemon"]["running"] is True
    assert "nonce" not in status["daemon"]
    assert nonce not in json.dumps(status)


def test_real_daemon_nonce_when_supported(monkeypatch, tmp_path, capsys):
    if not _proxy_supports_nonce():
        pytest.skip("installed buckthorn ProxyConfig does not yet support auth_nonce")
    _isolate_xdg(monkeypatch, tmp_path)
    try:
        assert main(["up", "--port", "0"]) == 0
        capsys.readouterr()
        state_file = daemon_state_path()
        if os.name != "nt":
            assert (state_file.stat().st_mode & 0o777) == 0o600
        raw = json.loads(state_file.read_text(encoding="utf-8"))
        nonce = raw.get("nonce")
        assert isinstance(nonce, str) and nonce
        assert query_health(raw["url"], nonce=nonce) is not None
        assert query_health(raw["url"], nonce="wrong") is None

        assert main(["status", "--json"]) == 0
        status_text = capsys.readouterr().out
        assert nonce not in status_text
        assert "nonce" not in json.loads(status_text)["daemon"]
    finally:
        main(["down"])


def test_shell_hook_powershell_hardening_and_syntax(capsys):
    assert main(["shell-hook", "powershell"]) == 0
    script = capsys.readouterr().out
    for tool in ("pip", "pip3", "uv", "npm", "pnpm", "yarn", "npx"):
        assert f'function {tool} {{ _hedgerow_wrap "{tool}" @args }}' in script
    assert "HEDGEROW_BYPASS" in script
    assert "PAUSED" in script
    assert "X-Hedgerow-Nonce" in script
    assert "X-Hedgerow-Proxy" in script
    assert "Get-Command -Name $tool -CommandType Application" in script
    assert "LOCALAPPDATA" in script
    assert "XDG_STATE_HOME" in script
    assert "ReparsePoint" in script
    assert "finally {" in script
    assert "hedgerow run -- $tool @rest" in script
    for var in BYPASS_ENV_VARS:
        assert f'"{var}"' in script
    pwsh = shutil.which("pwsh")
    if pwsh:
        res = subprocess.run(
            [
                pwsh,
                "-NoProfile",
                "-Command",
                "$e=$null; $t=$null; "
                "$s=[Console]::In.ReadToEnd(); "
                "[void][System.Management.Automation.Language.Parser]::ParseInput("
                "$s,[ref]$t,[ref]$e); "
                "if ($e.Count -gt 0) { $e | ForEach-Object { Write-Error $_ }; exit 1 }",
            ],
            input=script,
            text=True,
            capture_output=True,
        )
        assert res.returncode == 0, res.stderr


def test_shell_install_powershell_crlf_idempotent_and_symlink(monkeypatch, tmp_path, capsys):
    profile = tmp_path / "Microsoft.PowerShell_profile.ps1"
    monkeypatch.setenv("PROFILE", str(profile))

    # Dry-run shows diff and honors $PROFILE without writing.
    assert main(["shell-install", "powershell", "--dry-run"]) == 0
    diff = capsys.readouterr().out
    assert "# >>> hedgerow >>>" in diff
    assert "Invoke-Expression (hedgerow shell-hook powershell | Out-String)" in diff
    assert not profile.exists()

    # Install writes fenced PowerShell hook.
    assert main(["shell-install", "powershell"]) == 0
    content = profile.read_text(encoding="utf-8")
    assert "# >>> hedgerow >>>" in content
    assert "Invoke-Expression (hedgerow shell-hook powershell | Out-String)" in content
    assert "# <<< hedgerow <<<" in content
    capsys.readouterr()

    # Idempotent re-run.
    assert main(["shell-install", "powershell"]) == 0
    assert "already installed" in capsys.readouterr().out
    assert profile.read_text(encoding="utf-8") == content

    # CRLF preservation across install and uninstall.
    crlf_ps = tmp_path / "crlf_profile.ps1"
    crlf_ps.write_bytes(b"$env:FOO = '1'\r\n")
    assert main(["shell-install", "powershell", "--path", str(crlf_ps)]) == 0
    raw = crlf_ps.read_bytes()
    assert b"\r\n# >>> hedgerow >>>\r\n" in raw
    assert b"\n" not in raw.replace(b"\r\n", b"")
    assert main(["shell-install", "powershell", "--uninstall", "--path", str(crlf_ps)]) == 0
    raw_after = crlf_ps.read_bytes()
    assert b"# >>> hedgerow >>>" not in raw_after
    assert b"\n" not in raw_after.replace(b"\r\n", b"")
    capsys.readouterr()

    # Symlink target is refused.
    real_ps = tmp_path / "real.ps1"
    real_ps.write_text("", encoding="utf-8")
    link_ps = tmp_path / "link.ps1"
    link_ps.symlink_to(real_ps)
    assert main(["shell-install", "powershell", "--path", str(link_ps)]) == 2
    assert "refusing symlink" in capsys.readouterr().err


def test_xdg_windows_appdata_fallback(monkeypatch, tmp_path):
    from pathlib import PosixPath

    from hedgerow import config as config_mod

    monkeypatch.setattr(config_mod, "Path", PosixPath)
    monkeypatch.setattr(config_mod.os, "name", "nt")
    for var in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        monkeypatch.delenv(var, raising=False)
    roaming = tmp_path / "Roaming"
    local = tmp_path / "Local"
    monkeypatch.setenv("APPDATA", str(roaming))
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    assert config_mod.config_dir() == roaming / "hedgerow"
    assert config_mod.cache_dir() == local / "hedgerow"
    assert config_mod.state_dir() == local / "hedgerow"

    # Explicit XDG_* still overrides Windows defaults.
    custom_cfg = tmp_path / "custom_cfg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(custom_cfg))
    assert config_mod.config_dir() == custom_cfg / "hedgerow"

    # Without APPDATA/LOCALAPPDATA, falls back under Path.home()/AppData/*.
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("APPDATA", raising=False)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    fake_home = tmp_path / "home"
    monkeypatch.setattr(PosixPath, "home", lambda: fake_home)
    assert config_mod.config_dir() == fake_home / "AppData/Roaming" / "hedgerow"
    assert config_mod.cache_dir() == fake_home / "AppData/Local" / "hedgerow"
    assert config_mod.state_dir() == fake_home / "AppData/Local" / "hedgerow"


def test_daemon_up_uses_creationflags_on_windows(monkeypatch, tmp_path):
    import contextlib

    _isolate_xdg(monkeypatch, tmp_path)
    cfg = load_config(no_config=True)
    state_root = tmp_path / "state" / "hedgerow"
    state_root.mkdir(parents=True, exist_ok=True)
    captured: dict[str, object] = {}

    class FakeProc:
        pid = 12345

        def poll(self):
            return 1

    def fake_popen(cmd, **kwargs):
        captured["kwargs"] = kwargs
        return FakeProc()

    monkeypatch.setattr(daemon_mod, "state_dir", lambda: state_root)
    monkeypatch.setattr(daemon_mod, "daemon_state_path", lambda: state_root / "daemon.json")
    monkeypatch.setattr(daemon_mod, "daemon_log_path", lambda: state_root / "daemon.log")
    monkeypatch.setattr(daemon_mod.os, "name", "nt")
    monkeypatch.setattr(daemon_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(daemon_mod.subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200, raising=False)
    monkeypatch.setattr(daemon_mod.subprocess, "DETACHED_PROCESS", 0x8, raising=False)
    monkeypatch.setattr(daemon_mod, "_daemon_lock", contextlib.nullcontext)
    monkeypatch.setattr(
        daemon_mod, "ensure_private_dir", lambda p: p.mkdir(parents=True, exist_ok=True)
    )

    rc, _ = daemon_mod.daemon_up(cfg, port=0)
    assert rc == 1
    assert "creationflags" in captured["kwargs"]
    assert captured["kwargs"]["creationflags"] == (0x200 | 0x8)
    assert "start_new_session" not in captured["kwargs"]


def test_pid_alive_windows_uses_win32_api_not_os_kill(monkeypatch):
    import ctypes
    import types

    closed: list[int] = []
    state = {"handle": 123, "exit_code": 259, "get_ok": 1, "last_err": 0}

    class _FakeKernel32:
        class OpenProcess:
            argtypes = None
            restype = None

            def __new__(cls, access: int, inherit: bool, pid: int) -> int:
                assert access == 0x1000
                assert inherit is False
                return state["handle"]

        class GetExitCodeProcess:
            argtypes = None
            restype = None

            def __new__(cls, handle: int, out_ptr: object) -> int:
                if state["get_ok"]:
                    ctypes.cast(out_ptr, ctypes.POINTER(ctypes.c_uint32))[0] = state["exit_code"]
                return state["get_ok"]

        class CloseHandle:
            argtypes = None

            def __new__(cls, handle: int) -> int:
                closed.append(handle)
                return 1

        @staticmethod
        def GetLastError() -> int:
            return state["last_err"]

    def _boom_kill(_pid: int, _sig: int) -> None:
        raise AssertionError("os.kill must not be called on Windows")

    monkeypatch.setattr(daemon_mod.os, "name", "nt")
    monkeypatch.setattr(daemon_mod.os, "kill", _boom_kill)
    monkeypatch.setattr(
        ctypes, "windll", types.SimpleNamespace(kernel32=_FakeKernel32()), raising=False
    )

    assert daemon_mod._pid_alive(4242) is True
    assert closed == [123]

    state["exit_code"] = 0
    assert daemon_mod._pid_alive(4242) is False
    assert closed == [123, 123]

    state["handle"] = 0
    state["last_err"] = 5
    assert daemon_mod._pid_alive(4242) is True

    state["last_err"] = 87
    assert daemon_mod._pid_alive(4242) is False


def test_powershell_hook_windows_appdata_fallback_and_read_raw_state_symlink(tmp_path, capsys):
    assert main(["shell-hook", "powershell"]) == 0
    script = capsys.readouterr().out
    assert '$IsWindows -or ($env:OS -eq "Windows_NT")' in script
    assert 'Join-Path $HOME "AppData\\Local"' in script

    real = tmp_path / "real.json"
    real.write_text(
        json.dumps({"pid": os.getpid(), "url": "http://127.0.0.1:8787"}), encoding="utf-8"
    )
    link = tmp_path / "daemon.json"
    link.symlink_to(real)
    assert daemon_mod._read_raw_state(real) is not None
    assert daemon_mod._read_raw_state(link) is None


def test_build_proxy_config_loads_default_allowlist_and_respects_no_config_and_symlink(
    monkeypatch, tmp_path
):
    from hedgerow import config as config_mod
    from hedgerow.allow import DEFAULT_ALLOWLIST_NAME, add_allow_entry

    _isolate_xdg(monkeypatch, tmp_path)
    default_allow = config_mod.config_dir() / DEFAULT_ALLOWLIST_NAME
    add_allow_entry(
        default_allow,
        rule="BKT-PTH-001",
        package="demo-pkg",
        reason="reviewed locally",
    )

    # Default config loads config_dir()/buckthorn-allow.json even when proxy.allowlist is unset.
    cfg = load_config()
    assert cfg.no_config is False
    proxy_cfg = daemon_mod.build_proxy_config(cfg, osv_snapshot=None)
    assert any(e.get("package") == "demo-pkg" for e in proxy_cfg.allow_entries)

    # no_config=True ignores the ambient user allowlist.
    no_cfg = load_config(no_config=True)
    assert no_cfg.no_config is True
    no_cfg_proxy = daemon_mod.build_proxy_config(no_cfg, osv_snapshot=None)
    assert no_cfg_proxy.allow_entries == []

    # Symlinked default allowlist is refused.
    real_allow = tmp_path / "real-allow.json"
    default_allow.replace(real_allow)
    default_allow.symlink_to(real_allow)
    assert cfg.proxy.effective_allowlist(use_default=True) is None
