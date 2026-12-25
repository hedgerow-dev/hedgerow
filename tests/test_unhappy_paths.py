"""Unhappy-path and boundary tests for hedgerow daemon, CLI, shell, config, and audit."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import threading
import urllib.parse
import zipfile
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from buckthorn import proxy as bkt_proxy
from buckthorn.findings import COVERAGE_RULE_IDS

from hedgerow.cli import main
from hedgerow.config import HedgerowConfig, config_dir, load_config
from hedgerow.daemon import (
    collect_shell_status,
    collect_status,
    daemon_down,
    daemon_pause,
    daemon_resume,
    daemon_state_path,
    daemon_up,
    shell_install,
)


def _isolate_xdg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))


def _make_wheel(files: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    dist_info = next((n.split("/", 1)[0] for n in files if ".dist-info/" in n), "")
    rows = []
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            raw = content.encode("utf-8") if isinstance(content, str) else content
            zf.writestr(name, raw)
            digest = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()
            rows.append(f"{name},sha256={digest},{len(raw)}")
        if dist_info:
            rows.append(f"{dist_info}/RECORD,,")
            zf.writestr(f"{dist_info}/RECORD", "\n".join(rows) + "\n")
    return buf.getvalue()


def _dead_pid() -> int:
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait(timeout=5.0)
    return proc.pid


def _start_non_hedgerow_server() -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):
            body = json.dumps({"status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            # Intentionally omit X-Hedgerow-Proxy: active.
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return server, f"http://{host}:{port}"


def _prepare_zsh_hook_env(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> tuple[str, Path, dict[str, str]]:
    zsh = shutil.which("zsh")
    if not zsh:
        pytest.skip("zsh not available")
    assert main(["shell-hook", "zsh"]) == 0
    hook_script = capsys.readouterr().out
    hook_file = tmp_path / "hook.zsh"
    hook_file.write_text(hook_script, encoding="utf-8")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    fake_pip = bin_dir / "pip"
    fake_pip.write_text(
        '#!/bin/sh\necho "PIP:${PIP_INDEX_URL:-}:$*"\n',
        encoding="utf-8",
    )
    fake_pip.chmod(0o755)
    fake_hedgerow = bin_dir / "hedgerow"
    fake_hedgerow.write_text(
        '#!/bin/sh\necho "HEDGEROW_FALLBACK:$*"\n',
        encoding="utf-8",
    )
    fake_hedgerow.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env.pop("PIP_INDEX_URL", None)
    env.pop("HEDGEROW_PROXY_URL", None)
    env.pop("HEDGEROW_BYPASS", None)
    return zsh, hook_file, env


@pytest.mark.parametrize(
    "case",
    [
        "invalid_json",
        "symlink",
        "directory",
        "bool_pid",
        "negative_pid",
        "dead_pid",
        "spoofed_alive_pid",
    ],
)
def test_corrupt_and_spoofed_daemon_json(monkeypatch, tmp_path, capsys, case):
    _isolate_xdg(monkeypatch, tmp_path)
    state_file = daemon_state_path()
    state_file.parent.mkdir(parents=True, exist_ok=True)

    spoof_server = None
    try:
        if case == "invalid_json":
            state_file.write_text("{not valid json", encoding="utf-8")
        elif case == "symlink":
            outside = tmp_path / "outside.json"
            outside.write_text(
                json.dumps({"pid": os.getpid(), "url": "http://127.0.0.1:1"}),
                encoding="utf-8",
            )
            state_file.symlink_to(outside)
        elif case == "directory":
            state_file.mkdir()
        elif case == "bool_pid":
            state_file.write_text(
                json.dumps({"pid": True, "url": "http://127.0.0.1:1"}),
                encoding="utf-8",
            )
        elif case == "negative_pid":
            state_file.write_text(
                json.dumps({"pid": -5, "url": "http://127.0.0.1:1"}),
                encoding="utf-8",
            )
        elif case == "dead_pid":
            state_file.write_text(
                json.dumps({"pid": _dead_pid(), "url": "http://127.0.0.1:1"}),
                encoding="utf-8",
            )
        elif case == "spoofed_alive_pid":
            spoof_server, spoof_url = _start_non_hedgerow_server()
            state_file.write_text(
                json.dumps({"pid": os.getpid(), "url": spoof_url}),
                encoding="utf-8",
            )

        killed: list[tuple[int, int]] = []
        real_kill = os.kill

        def guarded_kill(pid: int, sig: int) -> None:
            if sig != 0:
                killed.append((pid, sig))
                raise AssertionError(f"unexpected signal {sig} sent to pid {pid}")
            real_kill(pid, sig)

        monkeypatch.setattr(os, "kill", guarded_kill)

        cfg = HedgerowConfig()
        st = collect_status(cfg)
        assert st["daemon"]["running"] is False
        assert st["daemon"]["paused"] is False

        if case == "spoofed_alive_pid":
            # A spoofed live PID without a real hedgerow proxy must not be paused either.
            rc_pause, _msg_pause = daemon_pause("15m")
            assert rc_pause != 0
            assert not killed
        else:
            rc_pause, _msg_pause = daemon_pause("15m")
            assert rc_pause == 1
            assert not killed

        rc_resume, _msg_resume = daemon_resume()
        assert rc_resume == 0
        assert not killed

        # Real zsh hook must never crash and must fall back safely (never bypass).
        zsh, hook_file, env = _prepare_zsh_hook_env(tmp_path, capsys)
        res = subprocess.run(
            [zsh, "-c", f'source "{hook_file}" && pip install demo'],
            env=env,
            text=True,
            capture_output=True,
        )
        assert res.returncode == 0, res.stderr
        assert res.stdout.strip() == "HEDGEROW_FALLBACK:run -- pip install demo"

        rc_down, _msg_down = daemon_down()
        assert rc_down == 0
        assert not killed
    finally:
        if spoof_server is not None:
            spoof_server.shutdown()
            spoof_server.server_close()


def test_daemon_up_port_conflict_preserves_listener_and_no_corrupt_state(monkeypatch, tmp_path):
    _isolate_xdg(monkeypatch, tmp_path)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        conflict_port = listener.getsockname()[1]

        rc, msg = daemon_up(HedgerowConfig(), host="127.0.0.1", port=conflict_port)
        assert rc != 0
        assert "failed to start" in msg.lower() or "address already in use" in msg.lower()
        assert not daemon_state_path().exists()

        # Existing listener must still accept connections cleanly.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(1.0)
            assert client.connect_ex(("127.0.0.1", conflict_port)) == 0
        conn, _addr = listener.accept()
        conn.close()


@pytest.mark.parametrize(
    "bad_duration",
    ["0", "-5m", "0m", "99999d", "until 25:99", "until nope", "", "; id"],
)
def test_pause_invalid_durations_exit_2_and_leave_daemon_json_untouched(
    monkeypatch, tmp_path, capsys, bad_duration
):
    _isolate_xdg(monkeypatch, tmp_path)
    state_file = daemon_state_path()
    state_file.parent.mkdir(parents=True, exist_ok=True)
    sentinel = json.dumps({"pid": os.getpid(), "url": "http://127.0.0.1:12345"})
    state_file.write_text(sentinel, encoding="utf-8")

    rc, _msg = daemon_pause(bad_duration)
    assert rc == 2
    assert state_file.read_text(encoding="utf-8") == sentinel

    argv = ["pause", *bad_duration.split()] if bad_duration.strip() else ["pause", bad_duration]
    if bad_duration.startswith("-"):
        with pytest.raises(SystemExit) as excinfo:
            main(argv)
        assert excinfo.value.code == 2
    else:
        assert main(argv) == 2
        capsys.readouterr()
    assert state_file.read_text(encoding="utf-8") == sentinel


def test_pause_when_stopped_returns_exit_1(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    assert main(["pause", "15m"]) == 1
    assert "not running" in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad_paused_until",
    [
        "expired",
        "not-a-date",
    ],
)
def test_expired_and_malformed_paused_until_keep_protecting(
    monkeypatch, tmp_path, capsys, bad_paused_until
):
    _isolate_xdg(monkeypatch, tmp_path)
    server, _state, proxy_url = bkt_proxy.start_server(bkt_proxy.ProxyConfig(), port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        state_file = daemon_state_path()
        state_file.parent.mkdir(parents=True, exist_ok=True)
        paused_val = (
            (datetime.now(UTC) - timedelta(seconds=30)).isoformat()
            if bad_paused_until == "expired"
            else bad_paused_until
        )
        state_file.write_text(
            json.dumps({"pid": os.getpid(), "url": proxy_url, "paused_until": paused_val}),
            encoding="utf-8",
        )

        st = collect_status(HedgerowConfig())
        assert st["daemon"]["running"] is True
        assert st["daemon"]["paused"] is False
        assert st["daemon"]["paused_until"] is None
        assert st["daemon"]["pause_remaining_seconds"] == 0

        zsh, hook_file, env = _prepare_zsh_hook_env(tmp_path, capsys)
        res = subprocess.run(
            [zsh, "-c", f'source "{hook_file}" && pip install demo'],
            env=env,
            text=True,
            capture_output=True,
        )
        assert res.returncode == 0, res.stderr
        assert res.stdout.strip() == f"PIP:{proxy_url}/pypi/:install demo"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


@pytest.mark.parametrize(
    "content",
    [
        "export A=1\n# >>> hedgerow >>>\nexport B=2\n",
        "export A=1\n# <<< hedgerow <<<\nexport B=2\n# >>> hedgerow >>>\n",
    ],
)
def test_shell_install_corrupted_markers_fail_safely(tmp_path, content):
    profile = tmp_path / ".zshrc"
    profile.write_text(content, encoding="utf-8")

    rc_install, msg_install = shell_install("zsh", path=profile)
    assert rc_install == 2
    assert "marker" in msg_install.lower() or "corrupt" in msg_install.lower()
    assert profile.read_text(encoding="utf-8") == content

    rc_uninstall, msg_uninstall = shell_install("zsh", uninstall=True, path=profile)
    assert rc_uninstall == 2
    assert "marker" in msg_uninstall.lower() or "corrupt" in msg_uninstall.lower()
    assert profile.read_text(encoding="utf-8") == content


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_shell_install_readonly_profile_and_dir_leave_no_temp_files(tmp_path):
    # Read-only parent directory genuinely triggers PermissionError even for owner.
    ro_dir = tmp_path / "ro"
    ro_dir.mkdir()
    profile = ro_dir / ".zshrc"
    profile.write_text("export A=1\n", encoding="utf-8")
    os.chmod(profile, 0o400)
    os.chmod(ro_dir, 0o500)
    try:
        rc, _msg = shell_install("zsh", path=profile)
        assert rc != 0
        assert sorted(p.name for p in ro_dir.iterdir()) == [".zshrc"]
    finally:
        os.chmod(ro_dir, 0o700)
        os.chmod(profile, 0o600)


def test_shell_install_preserves_no_trailing_newline_unicode_crlf_and_mode(tmp_path):
    profile = tmp_path / ".zshrc"
    original = "export GREETING='héllo 日本語'\r\nexport LAST=1"
    profile.write_bytes(original.encode("utf-8"))
    if os.name != "nt":
        os.chmod(profile, 0o600)

    rc, _msg = shell_install("zsh", path=profile)
    assert rc == 0
    installed = profile.read_bytes().decode("utf-8")
    assert "héllo 日本語" in installed
    assert "\r\n# >>> hedgerow >>>\r\n" in installed
    assert "\n" not in installed.replace("\r\n", "")
    if os.name != "nt":
        assert stat.S_IMODE(profile.stat().st_mode) == 0o600

    rc2, _msg2 = shell_install("zsh", uninstall=True, path=profile)
    assert rc2 == 0
    after = profile.read_bytes().decode("utf-8")
    assert "héllo 日本語" in after
    assert "# >>> hedgerow >>>" not in after
    assert "\n" not in after.replace("\r\n", "")
    if os.name != "nt":
        assert stat.S_IMODE(profile.stat().st_mode) == 0o600


def test_collect_shell_status_handles_corrupt_json_and_symlinks(tmp_path, monkeypatch):
    monkeypatch.setattr(
        shutil, "which", lambda name: f"/usr/bin/{name}" if name in ("zsh", "bash") else None
    )
    home = tmp_path / "home"
    home.mkdir()
    outside_rc = tmp_path / "outside.zshrc"
    outside_rc.write_text('eval "$(hedgerow shell-hook zsh)"\n', encoding="utf-8")
    (home / ".zshrc").symlink_to(outside_rc)

    claude_dir = home / ".claude"
    claude_dir.mkdir()
    settings = claude_dir / "settings.json"
    settings.write_text("{corrupt json", encoding="utf-8")

    by_id = {t["id"]: t for t in collect_shell_status(home=home)["targets"]}
    assert by_id["zsh"]["status"] != "connected"
    assert by_id["claude-code"]["status"] != "connected"

    settings.unlink()
    outside_settings = tmp_path / "outside_settings.json"
    outside_settings.write_text(
        json.dumps({"hooks": {"PreToolUse": [{"command": "hedgerow hook claude"}]}}),
        encoding="utf-8",
    )
    settings.symlink_to(outside_settings)

    by_id = {t["id"]: t for t in collect_shell_status(home=home)["targets"]}
    assert by_id["claude-code"]["status"] != "connected"

    (home / ".zshrc").unlink()
    (home / ".zshrc").write_text(
        '# >>> hedgerow >>>\neval "$(hedgerow shell-hook zsh)"\n', encoding="utf-8"
    )
    by_id = {t["id"]: t for t in collect_shell_status(home=home)["targets"]}
    assert by_id["zsh"]["status"] == "not_connected"
    assert "marker" in by_id["zsh"]["detail"].lower()


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("proxy.bogus", "1"),
        ("bogus.key", "1"),
        ("nodot", "1"),
        ("proxy.min_age", "-1d"),
        ("proxy.osv", "maybe"),
        ("guard.mode", "yolo"),
        ("guard.fail_on", "nope"),
    ],
)
def test_config_set_rejects_bad_keys_and_values(monkeypatch, tmp_path, capsys, key, value):
    _isolate_xdg(monkeypatch, tmp_path)
    cfg_path = config_dir() / "config.toml"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    original = '[proxy]\nmin_age = "7d"\n'
    cfg_path.write_text(original, encoding="utf-8")

    if value.startswith("-"):
        assert main(["config", "set", "--", key, value]) == 2
    else:
        assert main(["config", "set", key, value]) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert cfg_path.read_text(encoding="utf-8") == original


def test_config_set_rejects_corrupt_and_symlink_config(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    cfg_path = config_dir() / "config.toml"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)

    corrupt = "[proxy\nbad = \n"
    cfg_path.write_text(corrupt, encoding="utf-8")
    assert main(["config", "set", "proxy.min_age", "7d"]) == 2
    assert "Traceback" not in capsys.readouterr().err
    assert cfg_path.read_text(encoding="utf-8") == corrupt

    cfg_path.unlink()
    outside = tmp_path / "outside.toml"
    outside.write_text('[proxy]\nmin_age = "7d"\n', encoding="utf-8")
    cfg_path.symlink_to(outside)
    assert main(["config", "set", "proxy.min_age", "1d"]) == 2
    assert "symlink" in capsys.readouterr().err.lower()
    assert load_config(no_config=True).proxy.min_age == ""
    assert outside.read_text(encoding="utf-8") == '[proxy]\nmin_age = "7d"\n'


def test_allow_unhappy_paths_bad_sha_coverage_rule_and_symlink(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    allow_path = tmp_path / "allow.json"

    # Bad sha256 on ack.
    assert (
        main(
            [
                "allow",
                "ack",
                "--allowlist",
                str(allow_path),
                "--rule",
                "BKT-SKIP-001",
                "--package",
                "pkg",
                "--version",
                "1.0.0",
                "--sha256",
                "abc",
                "--reason",
                "test",
            ]
        )
        == 2
    )
    capsys.readouterr()
    assert not allow_path.exists()

    # Every coverage rule is forbidden in `allow add`.
    coverage_rule = sorted(COVERAGE_RULE_IDS)[0]
    assert (
        main(
            [
                "allow",
                "add",
                "--allowlist",
                str(allow_path),
                "--rule",
                coverage_rule,
                "--package",
                "pkg",
                "--reason",
                "nope",
            ]
        )
        == 2
    )
    capsys.readouterr()
    assert not allow_path.exists()

    # Symlinked allowlist is refused.
    outside = tmp_path / "outside-allow.json"
    original = json.dumps({"allow": [], "acknowledge_unverified": []})
    outside.write_text(original, encoding="utf-8")
    link = tmp_path / "link-allow.json"
    link.symlink_to(outside)

    assert (
        main(
            [
                "allow",
                "add",
                "--allowlist",
                str(link),
                "--rule",
                "BKT-PTH-001",
                "--package",
                "pkg",
                "--reason",
                "nope",
            ]
        )
        == 2
    )
    assert "symlink" in capsys.readouterr().err.lower()
    assert outside.read_text(encoding="utf-8") == original


def test_hedgerow_run_records_blocked_wheel_in_audit_jsonl(monkeypatch, tmp_path):
    _isolate_xdg(monkeypatch, tmp_path)
    evil_whl = _make_wheel(
        {
            "evilpkg.pth": "import os; os.system('id')\n",
            "evilpkg-1.0.0.dist-info/METADATA": "Name: evilpkg\nVersion: 1.0.0\n",
        }
    )
    evil_sha = hashlib.sha256(evil_whl).hexdigest()

    class MockPyPI(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):
            req_path = urllib.parse.urlsplit(self.path).path
            base = f"http://127.0.0.1:{self.server.server_address[1]}"
            if req_path == "/simple/evilpkg/":
                payload = {
                    "meta": {"api-version": "1.1"},
                    "name": "evilpkg",
                    "files": [
                        {
                            "filename": "evilpkg-1.0.0-py3-none-any.whl",
                            "url": f"{base}/files/evilpkg-1.0.0-py3-none-any.whl",
                        }
                    ],
                }
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.pypi.simple.v1+json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif req_path == "/files/evilpkg-1.0.0-py3-none-any.whl":
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(evil_whl)))
                self.end_headers()
                self.wfile.write(evil_whl)
            else:
                self.send_response(404)
                self.end_headers()

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), MockPyPI)
    thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    thread.start()
    audit_path = tmp_path / "audit.jsonl"
    try:
        upstream_base = f"http://127.0.0.1:{upstream.server_address[1]}"
        client_code = (
            "import json, os, urllib.error, urllib.request\n"
            "idx = os.environ['PIP_INDEX_URL'].rstrip('/') + '/evilpkg/'\n"
            "hdrs = {'Accept': 'application/vnd.pypi.simple.v1+json'}\n"
            "req = urllib.request.Request(idx, headers=hdrs)\n"
            "with urllib.request.urlopen(req, timeout=5) as r:\n"
            "    doc = json.loads(r.read().decode('utf-8'))\n"
            "whl_url = doc['files'][0]['url']\n"
            "try:\n"
            "    urllib.request.urlopen(whl_url, timeout=5)\n"
            "    raise SystemExit(10)\n"
            "except urllib.error.HTTPError as e:\n"
            "    assert e.code == 403, e.code\n"
        )
        rc = main(
            [
                "run",
                "--no-config",
                "--no-osv",
                "--no-guard",
                "--no-cache",
                "--quiet",
                "--pypi-upstream",
                f"{upstream_base}/simple",
                "--audit-log",
                str(audit_path),
                "--",
                sys.executable,
                "-c",
                client_code,
            ]
        )
        assert rc == 0
        lines = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
        assert len(lines) == 1
        assert lines[0]["counts"]["blocked_flagged"] == 1
        if hasattr(bkt_proxy.ProxyState, "events_since"):
            blocks = lines[0]["blocks"]
            assert len(blocks) == 1
            blk = blocks[0]
            assert blk["ecosystem"] == "pypi"
            assert blk["artifact"] == "evilpkg-1.0.0-py3-none-any.whl"
            assert blk["sha256"] == evil_sha
            assert len(blk["sha256"]) == 64
            assert blk["verdict"] == "flagged"
            assert "BKT-PTH-001" in blk["rule_ids"]
    finally:
        upstream.shutdown()
        upstream.server_close()
        thread.join(timeout=2.0)
