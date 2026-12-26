from __future__ import annotations

import dataclasses
import json
import os
import shutil
import subprocess
from collections import deque
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from buckthorn import proxy as bkt_proxy
from buckthorn.findings import COVERAGE_RULE_IDS

from hedgerow import daemon as daemon_mod
from hedgerow import notify as notify_mod
from hedgerow import service as service_mod
from hedgerow.allow import (
    DEFAULT_ALLOWLIST_NAME,
    add_ack_entry,
    add_allow_entry,
    filter_expired_entries,
    last_blocked_event,
    parse_expires,
)
from hedgerow.config import ConfigError, append_audit_event, config_dir, load_config
from hedgerow.daemon import (
    BYPASS_ENV_VARS,
    _default_shell_profile,
    _drain_blocked_events,
    collect_status,
    enable_workstation,
    reload_daemon_if_running,
    render_shell_hook,
    serve_daemon,
)
from hedgerow.notify import notify_block, reset_rate_limit
from hedgerow.service import service_restart_if_active

ALL_HOOK_TOOLS = (
    "pip",
    "pip3",
    "uv",
    "uvx",
    "pipx",
    "npm",
    "pnpm",
    "yarn",
    "npx",
    "bun",
    "bunx",
    "pnpx",
    "pdm",
    "hf",
    "huggingface-cli",
)

NEW_BYPASS_VARS = (
    "NPM_CONFIG_REGISTRY",
    "NPM_CONFIG_USERCONFIG",
    "PNPM_CONFIG_REGISTRY",
    "YARN_REGISTRY",
    "PIP_CONFIG_FILE",
    "UV_CONFIG_FILE",
    "UV_INDEX_URL",
)


def _isolate_xdg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))


# --- notify.py ---


def test_notify_suppressed_by_env(monkeypatch: pytest.MonkeyPatch) -> None:
    reset_rate_limit()
    called: list[Any] = []
    monkeypatch.setattr(notify_mod.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(notify_mod.shutil, "which", lambda _name: "/usr/bin/osascript")
    monkeypatch.setattr(
        notify_mod.subprocess,
        "run",
        lambda *a, **kw: called.append((a, kw)) or subprocess.CompletedProcess(a[0], 0),
    )

    monkeypatch.setenv("HEDGEROW_NO_NOTIFY", "1")
    monkeypatch.delenv("CI", raising=False)
    assert notify_block("Hedgerow", "blocked x") is False
    assert called == []

    monkeypatch.delenv("HEDGEROW_NO_NOTIFY", raising=False)
    monkeypatch.setenv("CI", "true")
    assert notify_block("Hedgerow", "blocked x") is False
    assert called == []

    # Falsey values do not suppress notifications.
    monkeypatch.setenv("HEDGEROW_NO_NOTIFY", "0")
    monkeypatch.setenv("CI", "false")
    assert notify_block("Hedgerow", "blocked x") is True
    assert len(called) == 1


def test_notify_rate_limit_and_reset(monkeypatch: pytest.MonkeyPatch) -> None:
    reset_rate_limit()
    monkeypatch.delenv("HEDGEROW_NO_NOTIFY", raising=False)
    monkeypatch.delenv("CI", raising=False)
    calls: list[list[str]] = []
    fake_now = [100.0]

    monkeypatch.setattr(notify_mod.platform, "system", lambda: "Linux")
    monkeypatch.setattr(notify_mod.shutil, "which", lambda _name: "/usr/bin/notify-send")
    monkeypatch.setattr(notify_mod.time, "monotonic", lambda: fake_now[0])
    monkeypatch.setattr(
        notify_mod.subprocess,
        "run",
        lambda cmd, **_kw: calls.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0),
    )

    assert notify_block("Blocked pkg", "rule-1", cooldown_seconds=10.0) is True
    assert notify_block("Blocked pkg", "rule-1", cooldown_seconds=10.0) is False
    assert len(calls) == 1

    # Different message is not blocked by the first key.
    assert notify_block("Blocked other", "rule-2", cooldown_seconds=10.0) is True
    assert len(calls) == 2

    # After cooldown expires, same key fires again.
    fake_now[0] += 10.1
    assert notify_block("Blocked pkg", "rule-1", cooldown_seconds=10.0) is True
    assert len(calls) == 3

    # reset_rate_limit clears cooldown history.
    reset_rate_limit()
    assert notify_block("Blocked pkg", "rule-1", cooldown_seconds=10.0) is True
    assert len(calls) == 4


def test_notify_safe_argv_and_env_all_platforms(monkeypatch: pytest.MonkeyPatch) -> None:
    reset_rate_limit()
    monkeypatch.delenv("HEDGEROW_NO_NOTIFY", raising=False)
    monkeypatch.delenv("CI", raising=False)
    captured: list[tuple[list[str], dict[str, Any]]] = []

    def _fake_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        captured.append((list(cmd), dict(kw)))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(notify_mod.subprocess, "run", _fake_run)
    evil_title = 'pkg "quote" $(whoami)'
    evil_body = "line1'; Remove-Item C:\\; #"

    # macOS: strings passed as argv after --, never interpolated into AppleScript source.
    monkeypatch.setattr(notify_mod.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(notify_mod.shutil, "which", lambda _n: "/usr/bin/osascript")
    assert notify_block(evil_title, evil_body, cooldown_seconds=0) is True
    cmd, kw = captured[-1]
    assert kw["shell"] is False
    assert cmd[0] == "/usr/bin/osascript"
    assert evil_title not in cmd[2]
    assert evil_body not in cmd[2]
    assert cmd[-3:] == ["--", evil_title, evil_body]

    # Linux: notify-send with -- separator.
    monkeypatch.setattr(notify_mod.platform, "system", lambda: "Linux")
    monkeypatch.setattr(notify_mod.shutil, "which", lambda _n: "/usr/bin/notify-send")
    assert notify_block(evil_title, evil_body, cooldown_seconds=0) is True
    cmd, kw = captured[-1]
    assert kw["shell"] is False
    assert cmd == ["/usr/bin/notify-send", "--", evil_title, evil_body]

    # Windows: title/body passed via env vars, never interpolated into PowerShell script.
    monkeypatch.setattr(notify_mod.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        notify_mod.shutil,
        "which",
        lambda n: "C:\\powershell.exe" if n == "powershell" else None,
    )
    assert notify_block(evil_title, evil_body, cooldown_seconds=0) is True
    cmd, kw = captured[-1]
    assert kw["shell"] is False
    assert evil_title not in cmd[-1]
    assert evil_body not in cmd[-1]
    assert kw["env"]["HEDGEROW_NOTIFY_TITLE"] == evil_title
    assert kw["env"]["HEDGEROW_NOTIFY_BODY"] == evil_body


def test_notify_never_raises_on_errors_or_missing_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    reset_rate_limit()
    monkeypatch.delenv("HEDGEROW_NO_NOTIFY", raising=False)
    monkeypatch.delenv("CI", raising=False)

    monkeypatch.setattr(notify_mod.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(notify_mod.shutil, "which", lambda _n: None)
    assert notify_block("t", "b", cooldown_seconds=0) is False

    monkeypatch.setattr(notify_mod.shutil, "which", lambda _n: "/usr/bin/osascript")

    def _timeout(*_a: Any, **_kw: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd="osascript", timeout=5)

    monkeypatch.setattr(notify_mod.subprocess, "run", _timeout)
    assert notify_block("t", "b", cooldown_seconds=0) is False

    monkeypatch.setattr(
        notify_mod.subprocess, "run", lambda *_a, **_kw: subprocess.CompletedProcess([], 1)
    )
    assert notify_block("t", "b", cooldown_seconds=0) is False


# --- daemon event polling ---


class _FakeProxyState:
    def __init__(self) -> None:
        self._events: deque[dict[str, Any]] = deque()
        self._seq = 0

    def push(
        self,
        ecosystem: str,
        artifact: str,
        verdict: str,
        *,
        sha256: str = "",
        rules: list[dict[str, str]] | None = None,
    ) -> None:
        self._seq += 1
        self._events.append(
            {
                "seq": self._seq,
                "ts": datetime.now(UTC).isoformat(),
                "ecosystem": ecosystem,
                "artifact": artifact,
                "sha256": sha256,
                "verdict": verdict,
                "rules": list(rules) if rules else [],
            }
        )

    def events_since(self, since: int = 0) -> dict[str, Any]:
        return {
            "latest_seq": self._seq,
            "events": [e for e in self._events if e["seq"] > since],
        }


def test_drain_blocked_events_persists_notifies_and_deduplicates(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _isolate_xdg(monkeypatch, tmp_path)
    audit_file = tmp_path / "state" / "hedgerow" / "audit.jsonl"
    notified: list[tuple[str, str]] = []
    monkeypatch.setattr(
        daemon_mod,
        "notify_block",
        lambda title, body, **_kw: notified.append((title, body)) or True,
    )

    state = _FakeProxyState()
    state.push("pypi", "clean-1.0.whl", "clean", sha256="c" * 64)
    state.push("pypi", "cached-1.0.whl", "cached")
    state.push(
        "pypi",
        "evil-1.0.whl",
        "osv",
        sha256="e" * 64,
        rules=[
            {
                "rule_id": "OSV-MAL-1",
                "severity": "critical",
                "member": "evil-1.0.whl",
                "message": "known malware",
            }
        ],
    )
    state.push(
        "hf",
        "bad.pkl",
        "flagged",
        rules=[
            {
                "rule_id": "MFV-PKL-001",
                "severity": "high",
                "member": "bad.pkl",
                "message": "unsafe reduce",
            }
        ],
    )

    seq = _drain_blocked_events(state, 0, audit_file)
    assert seq == 4
    lines = [
        json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines() if line
    ]
    assert len(lines) == 2
    assert [e["artifact"] for e in lines] == ["evil-1.0.whl", "bad.pkl"]
    assert lines[0]["event"] == "block"
    assert lines[0]["rule_ids"] == ["OSV-MAL-1"]
    assert "nonce" not in json.dumps(lines)
    assert len(notified) == 2
    assert "evil-1.0.whl" in notified[0][0]
    assert "OSV-MAL-1" in notified[0][1]

    # Re-polling with the returned seq writes nothing new.
    seq2 = _drain_blocked_events(state, seq, audit_file)
    assert seq2 == 4
    lines_after = [
        json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines() if line
    ]
    assert len(lines_after) == 2
    assert len(notified) == 2

    # Missing events_since is handled gracefully.
    assert _drain_blocked_events(object(), seq2, audit_file) == seq2

    # collect_status counts daemon block events in recent_blocks.
    cfg = load_config(no_config=True)
    status = collect_status(cfg)
    assert status["recent_blocks"] == 2


def test_serve_daemon_flushes_blocked_events_on_exit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _isolate_xdg(monkeypatch, tmp_path)
    cfg = load_config(no_config=True)
    cfg.proxy.osv = False
    state_file = daemon_mod.daemon_state_path()
    audit_file = cfg.effective_audit_log()
    assert audit_file is not None

    notified: list[tuple[str, str]] = []
    monkeypatch.setattr(
        daemon_mod,
        "notify_block",
        lambda title, body, **_kw: notified.append((title, body)) or True,
    )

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

    fake_state = _FakeProxyState()

    class FakeServer:
        server_address = ("127.0.0.1", 49123)

        def serve_forever(self) -> None:
            fake_state.push("npm", "bad-pkg-1.0.tgz", "not_verified")

        def shutdown(self) -> None:
            return None

        def server_close(self) -> None:
            return None

    monkeypatch.setattr(bkt_proxy, "ProxyConfig", FakeProxyConfig)
    monkeypatch.setattr(
        bkt_proxy,
        "start_server",
        lambda *_a, **_kw: (FakeServer(), fake_state, "http://127.0.0.1:49123"),
    )

    assert serve_daemon(cfg, "127.0.0.1", 0, state_path=state_file) == 0
    raw_audit = audit_file.read_text(encoding="utf-8")
    events = [json.loads(line) for line in raw_audit.splitlines() if line]
    assert len(events) == 1
    assert events[0]["artifact"] == "bad-pkg-1.0.tgz"
    assert events[0]["verdict"] == "not_verified"
    # Shutdown drain passes notify=False so exit never stalls on OS notifications.
    assert len(notified) == 0


# --- shell hooks and Windows parity ---


def test_bypass_env_vars_expanded() -> None:
    for var in NEW_BYPASS_VARS:
        assert var in BYPASS_ENV_VARS


@pytest.mark.parametrize("shell", ["zsh", "bash", "fish", "powershell"])
def test_expanded_shell_hooks_tools_registries_and_syntax(shell: str) -> None:
    script = render_shell_hook(shell)
    for tool in ALL_HOOK_TOOLS:
        assert tool in script
    assert "BUN_CONFIG_REGISTRY" in script
    assert "YARN_REGISTRY" in script
    assert "YARN_NPM_REGISTRY_SERVER" in script
    for var in NEW_BYPASS_VARS:
        assert var in script
    if shell in ("zsh", "bash"):
        assert "MSYSTEM" in script
        assert "LOCALAPPDATA" in script
        assert "cygpath" in script
        exe = shutil.which(shell)
        if exe:
            res = subprocess.run([exe, "-n"], input=script, text=True, capture_output=True)
            assert res.returncode == 0, res.stderr
    elif shell == "fish":
        exe = shutil.which("fish")
        if exe:
            res = subprocess.run([exe, "-n"], input=script, text=True, capture_output=True)
            assert res.returncode == 0, res.stderr
    elif shell == "powershell":
        exe = shutil.which("pwsh")
        if exe:
            res = subprocess.run(
                [
                    exe,
                    "-NoProfile",
                    "-Command",
                    "$e=$null; $t=$null; $s=[Console]::In.ReadToEnd(); "
                    "[void][System.Management.Automation.Language.Parser]::ParseInput("
                    "$s,[ref]$t,[ref]$e); "
                    "if ($e.Count -gt 0) { $e | ForEach-Object { Write-Error $_ }; exit 1 }",
                ],
                input=script,
                text=True,
                capture_output=True,
            )
            assert res.returncode == 0, res.stderr


@pytest.mark.parametrize("shell", ["zsh", "bash"])
def test_shell_hook_fastpaths_vs_install_commands(tmp_path: Path, shell: str) -> None:
    exe = shutil.which(shell)
    if not exe:
        pytest.skip(f"{shell} not available")

    hook_file = tmp_path / f"hook.{shell}"
    hook_file.write_text(render_shell_hook(shell), encoding="utf-8")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("pip", "uv", "npm", "pnpm", "yarn", "npx", "bun", "bunx", "pnpx", "hf"):
        stub = bin_dir / tool
        stub.write_text(
            f'#!/bin/sh\necho "TOOL:{tool}:IDX=${{PIP_INDEX_URL:-}}'
            f':BUN=${{BUN_CONFIG_REGISTRY:-}}:YARN=${{YARN_REGISTRY:-}}:$*"\n',
            encoding="utf-8",
        )
        stub.chmod(0o755)
    # Fail loudly if python3 probe is invoked on a fast-path command.
    py_stub = bin_dir / "python3"
    py_stub.write_text('#!/bin/sh\necho "PYTHON_CALLED" >&2\nexit 99\n', encoding="utf-8")
    py_stub.chmod(0o755)
    hr_stub = bin_dir / "hedgerow"
    hr_stub.write_text('#!/bin/sh\necho "HEDGEROW:$*"\n', encoding="utf-8")
    hr_stub.chmod(0o755)

    state_file = tmp_path / "state" / "hedgerow" / "daemon.json"
    state_file.parent.mkdir(parents=True)
    state_file.write_text(json.dumps({"pid": os.getpid(), "url": "http://127.0.0.1:1"}))

    base_env = os.environ.copy()
    base_env["PATH"] = f"{bin_dir}:{base_env.get('PATH', '')}"
    base_env["XDG_STATE_HOME"] = str(tmp_path / "state")
    base_env.pop("HEDGEROW_BYPASS", None)
    base_env.pop("HEDGEROW_PROXY_URL", None)
    base_env.pop("PIP_INDEX_URL", None)
    base_env.pop("BUN_CONFIG_REGISTRY", None)
    base_env.pop("YARN_REGISTRY", None)

    # Fast-paths must NOT invoke python3 or hedgerow.
    for cmd in (
        "pip list",
        "pip --version",
        "uv --version",
        "uv cache dir",
        "npm ls",
        "npm --version",
        "pnpm info lodash",
        "yarn --version",
        "bun --version",
        "npx --version",
        "hf whoami",
        "hf --help",
    ):
        res = subprocess.run(
            [exe, "-c", f'source "{hook_file}" && {cmd}'],
            env=base_env,
            text=True,
            capture_output=True,
        )
        assert res.returncode == 0, f"{cmd}: {res.stderr}"
        assert "PYTHON_CALLED" not in res.stderr, cmd
        assert "HEDGEROW:" not in res.stdout, cmd
        assert res.stdout.startswith("TOOL:"), cmd

    # Install / add / dlx / audit / lifecycle commands MUST go through proxy / hedgerow run.
    env_with_proxy = dict(base_env)
    env_with_proxy["HEDGEROW_PROXY_URL"] = "http://127.0.0.1:8787"
    for cmd in (
        "pip install requests",
        "uv add requests",
        "npm install lodash",
        "npm audit fix",
        "npm run build",
        "pnpm test",
        "pnpm dlx degit",
        "yarn add react",
        "yarn start",
        "bun run dev",
        "bunx cowsay hi",
        "pnpx cowsay hi",
        "npx cowsay hi",
        "hf download org/model",
    ):
        res = subprocess.run(
            [exe, "-c", f'source "{hook_file}" && {cmd}'],
            env=env_with_proxy,
            text=True,
            capture_output=True,
        )
        assert res.returncode == 0, f"{cmd}: {res.stderr}"
        assert "IDX=http://127.0.0.1:8787/pypi/" in res.stdout, cmd
        assert "BUN=http://127.0.0.1:8787/npm/" in res.stdout, cmd
        assert "YARN=http://127.0.0.1:8787/npm/" in res.stdout, cmd

    # Without HEDGEROW_PROXY_URL and unreachable daemon, install calls `hedgerow run --`.
    res = subprocess.run(
        [exe, "-c", f'source "{hook_file}" && pip install requests'],
        env=base_env,
        text=True,
        capture_output=True,
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "HEDGEROW:run -- pip install requests"


def test_git_bash_msystem_state_path(tmp_path: Path) -> None:
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash not available")
    hook_file = tmp_path / "hook.bash"
    hook_file.write_text(render_shell_hook("bash"), encoding="utf-8")

    local_app = tmp_path / "LocalAppData"
    state_file = local_app / "hedgerow" / "daemon.json"
    state_file.parent.mkdir(parents=True)
    state_file.write_text(
        json.dumps(
            {
                "pid": os.getpid(),
                "url": "http://127.0.0.1:1",
                "paused_until": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
            }
        ),
        encoding="utf-8",
    )

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_pip = bin_dir / "pip"
    fake_pip.write_text('#!/bin/sh\necho "DIRECT:$*"\n', encoding="utf-8")
    fake_pip.chmod(0o755)
    # Stub cygpath to echo POSIX path back.
    fake_cyg = bin_dir / "cygpath"
    fake_cyg.write_text('#!/bin/sh\nprintf "%s\\n" "$2"\n', encoding="utf-8")
    fake_cyg.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["MSYSTEM"] = "MINGW64"
    env["LOCALAPPDATA"] = str(local_app)
    env.pop("XDG_STATE_HOME", None)
    env.pop("HEDGEROW_PROXY_URL", None)
    env.pop("HEDGEROW_BYPASS", None)

    res = subprocess.run(
        [bash, "-c", f'source "{hook_file}" && pip install demo'],
        env=env,
        text=True,
        capture_output=True,
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "DIRECT:install demo"


def test_powershell_profile_51_and_onedrive(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("PROFILE", raising=False)
    monkeypatch.delenv("OneDrive", raising=False)
    monkeypatch.delenv("OneDriveConsumer", raising=False)
    monkeypatch.delenv("OneDriveCommercial", raising=False)

    fake_home = tmp_path / "home"
    ps51 = fake_home / "Documents" / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1"
    ps51.parent.mkdir(parents=True)
    ps51.write_text("# ps51\n", encoding="utf-8")
    assert _default_shell_profile("powershell", home=fake_home) == ps51

    # OneDrive redirected Documents takes precedence when home is None.
    onedrive = tmp_path / "OneDrive"
    od_ps7 = onedrive / "Documents" / "PowerShell" / "Microsoft.PowerShell_profile.ps1"
    od_ps7.parent.mkdir(parents=True)
    od_ps7.write_text("# od ps7\n", encoding="utf-8")
    monkeypatch.setenv("OneDrive", str(onedrive))
    assert _default_shell_profile("powershell") == od_ps7


# --- service.py Windows restart ---


def test_service_restart_if_active_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[Any] = []

    monkeypatch.setattr(
        daemon_mod,
        "read_daemon_state",
        lambda: {"pid": os.getpid(), "url": "http://127.0.0.1:8787"},
    )
    monkeypatch.setattr(daemon_mod, "query_health", lambda *_a, **_kw: {"status": "ok"})
    monkeypatch.setattr(daemon_mod, "daemon_down", lambda: events.append("daemon_down") or (0, ""))

    def _runner(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        events.append((list(cmd), kw.get("shell")))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    handled, rc, msg = service_restart_if_active("windows", runner=_runner)
    assert (handled, rc, msg) == (True, 0, "")
    assert events == [
        (["schtasks", "/Query", "/TN", "HedgerowDaemon"], False),
        "daemon_down",
        (["schtasks", "/Run", "/TN", "HedgerowDaemon"], False),
    ]

    # When daemon is stopped, do not start it via schtasks /Run.
    events.clear()
    monkeypatch.setattr(daemon_mod, "read_daemon_state", lambda: None)
    handled, rc, msg = service_restart_if_active("windows", runner=_runner)
    assert (handled, rc, msg) == (False, 0, "")
    assert events == [(["schtasks", "/Query", "/TN", "HedgerowDaemon"], False)]

    # When daemon_down fails, abort without calling schtasks /Run.
    events.clear()
    monkeypatch.setattr(
        daemon_mod,
        "read_daemon_state",
        lambda: {"pid": os.getpid(), "url": "http://127.0.0.1:8787"},
    )
    monkeypatch.setattr(
        daemon_mod, "daemon_down", lambda: events.append("daemon_down") or (1, "still running")
    )
    handled, rc, msg = service_restart_if_active("windows", runner=_runner)
    assert (handled, rc, msg) == (True, 1, "still running")
    assert events == [
        (["schtasks", "/Query", "/TN", "HedgerowDaemon"], False),
        "daemon_down",
    ]

    # When task is not installed, does not stop daemon or run task.
    events.clear()

    def _missing(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="not found")

    handled, rc, msg = service_restart_if_active("windows", runner=_missing)
    assert (handled, rc, msg) == (False, 0, "")
    assert events == []
    assert service_mod._WIN_TASK_NAME == "HedgerowDaemon"


# --- enable_workstation & reload_daemon_if_running ---


def test_enable_workstation_dry_run_writes_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _isolate_xdg(monkeypatch, tmp_path)
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    result = enable_workstation(dry_run=True, home=fake_home, shell="zsh")
    assert result["ok"] is True
    assert result["dry_run"] is True
    assert result["shell"] == "zsh"
    assert not (fake_home / ".zshrc").exists()
    assert not (fake_home / "Library" / "LaunchAgents" / "dev.hedgerow.daemon.plist").exists()
    assert not (fake_home / ".config" / "systemd" / "user" / "hedgerow.service").exists()


def test_reload_daemon_if_running(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _isolate_xdg(monkeypatch, tmp_path)
    monkeypatch.setattr(service_mod, "service_restart_if_active", lambda **_kw: (False, 0, ""))
    monkeypatch.setattr(daemon_mod, "read_daemon_state", lambda: None)
    res = reload_daemon_if_running()
    assert res["running"] is False
    assert res["reloaded"] is False
    assert res["method"] == "none"

    monkeypatch.setattr(
        service_mod, "service_restart_if_active", lambda **_kw: (True, 0, "restarted")
    )
    res = reload_daemon_if_running()
    assert res == {
        "running": True,
        "reloaded": True,
        "method": "service",
        "returncode": 0,
        "detail": "restarted",
    }

    # Unmanaged running daemon restarts under lock preserving host/port.
    captured_up: list[dict[str, Any]] = []
    monkeypatch.setattr(service_mod, "service_restart_if_active", lambda **_kw: (False, 0, ""))
    monkeypatch.setattr(
        daemon_mod,
        "read_daemon_state",
        lambda *_a: {"pid": os.getpid(), "url": "http://127.0.0.1:9911"},
    )
    monkeypatch.setattr(daemon_mod, "query_health", lambda *_a, **_kw: {"ok": True})
    monkeypatch.setattr(daemon_mod, "_daemon_down_unlocked", lambda **_kw: (0, "stopped"))
    monkeypatch.setattr(
        daemon_mod,
        "_daemon_up_unlocked",
        lambda _cfg, bind_host, bind_port, **kw: (
            captured_up.append({"host": bind_host, "port": bind_port, **kw}) or (0, "listening")
        ),
    )
    res = reload_daemon_if_running()
    assert res["running"] is True
    assert res["reloaded"] is True
    assert res["method"] == "restart"
    assert len(captured_up) == 1
    assert captured_up[0]["host"] == "127.0.0.1"
    assert captured_up[0]["port"] == 9911

    # Non-loopback bind host is refused before stopping the running daemon.
    down_calls: list[int] = []
    monkeypatch.setattr(
        daemon_mod,
        "read_daemon_state",
        lambda *_a: {"pid": os.getpid(), "url": "http://0.0.0.0:9911"},
    )
    monkeypatch.setattr(
        daemon_mod, "_daemon_down_unlocked", lambda **_kw: down_calls.append(1) or (0, "stopped")
    )
    bad = reload_daemon_if_running()
    assert bad["reloaded"] is False
    assert bad["returncode"] == 2
    assert down_calls == []


# --- allow.py ---


def test_allow_parse_expires_and_filter(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _isolate_xdg(monkeypatch, tmp_path)
    assert parse_expires(None) is None
    assert parse_expires("   ") is None

    now = datetime.now(UTC)
    in_24h = datetime.fromisoformat(parse_expires("24h") or "")
    assert timedelta(hours=23) < (in_24h - now) <= timedelta(hours=25)
    in_7d = datetime.fromisoformat(parse_expires("7d") or "")
    assert timedelta(days=6, hours=23) < (in_7d - now) <= timedelta(days=7, hours=1)
    assert parse_expires("2030-01-02T03:04:05Z") == "2030-01-02T03:04:05+00:00"

    for bad in ("0h", "abc", "yesterday"):
        with pytest.raises(ConfigError):
            parse_expires(bad)

    al = config_dir() / DEFAULT_ALLOWLIST_NAME
    past_iso = (now - timedelta(hours=1)).isoformat()
    future_iso = (now + timedelta(hours=2)).isoformat()
    add_allow_entry(al, rule="BKT-PTH-001", package="perm", reason="always ok")
    add_allow_entry(al, rule="BKT-PTH-001", package="expired", reason="old", expires_at=past_iso)
    add_allow_entry(al, rule="BKT-PTH-001", package="active", reason="temp", expires_at=future_iso)
    gap_rule = sorted(COVERAGE_RULE_IDS)[0]
    add_ack_entry(
        al,
        rule=gap_rule,
        package="acked",
        version="1.0.0",
        sha256="a" * 64,
        reason="temp ack",
        expires_at=past_iso,
    )

    # Filter list form drops expired and malformed (fail-closed) while keeping permanent.
    filtered = filter_expired_entries(
        [
            {"rule": "R", "package": "perm"},
            {"rule": "R", "package": "expired", "expires_at": past_iso},
            {"rule": "R", "package": "active", "expires_at": future_iso},
            {"rule": "R", "package": "malformed", "expires_at": "not-a-date"},
        ],
        now=now,
    )
    assert [e["package"] for e in filtered] == ["perm", "active"]

    # Filter dict form filters both lists.
    doc = json.loads(al.read_text(encoding="utf-8"))
    filtered_doc = filter_expired_entries(doc, now=now)
    assert [e["package"] for e in filtered_doc["allow"]] == ["perm", "active"]
    assert filtered_doc["acknowledge_unverified"] == []

    # build_proxy_config excludes expired entries automatically.
    cfg = load_config()
    proxy_cfg = daemon_mod.build_proxy_config(cfg, osv_snapshot=None)
    assert [e["package"] for e in proxy_cfg.allow_entries] == ["perm", "active"]
    assert proxy_cfg.ack_entries == []


def test_last_blocked_event_handles_formats_corrupt_and_symlink(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    assert last_blocked_event(audit_path) is None

    # Corrupt line + CLI run event with embedded blocks.
    audit_path.write_text("{not-json\n", encoding="utf-8")
    append_audit_event(
        audit_path,
        {
            "ts": "2026-01-01T00:00:00+00:00",
            "event": "run",
            "blocks": [
                {
                    "ecosystem": "pypi",
                    "artifact": "cli-bad.whl",
                    "sha256": "1" * 64,
                    "verdict": "flagged",
                    "rules": ["BKT-EXFIL-001"],
                }
            ],
        },
    )
    ev = last_blocked_event(audit_path)
    assert ev is not None
    assert ev["artifact"] == "cli-bad.whl"
    assert ev["ts"] == "2026-01-01T00:00:00+00:00"

    # Newer daemon block event wins.
    append_audit_event(
        audit_path,
        {
            "ts": "2026-01-02T00:00:00+00:00",
            "event": "block",
            "ecosystem": "npm",
            "artifact": "daemon-bad.tgz",
            "sha256": "2" * 64,
            "verdict": "osv",
            "rule_ids": ["OSV-123"],
        },
    )
    ev2 = last_blocked_event(audit_path)
    assert ev2 is not None
    assert ev2["artifact"] == "daemon-bad.tgz"
    assert ev2["verdict"] == "osv"

    # Symlink refused.
    link = tmp_path / "link.jsonl"
    link.symlink_to(audit_path)
    with pytest.raises(ConfigError, match="symlink"):
        last_blocked_event(link)


# --- Wave 1 security regression tests ---


def test_serve_daemon_enforces_runtime_expires_at(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import time

    _isolate_xdg(monkeypatch, tmp_path)
    al = config_dir() / DEFAULT_ALLOWLIST_NAME
    now = datetime.now(UTC)
    soon_iso = (now + timedelta(milliseconds=350)).isoformat()
    later_iso = (now + timedelta(hours=2)).isoformat()
    add_allow_entry(al, rule="BKT-PTH-001", package="perm", reason="always ok")
    add_allow_entry(al, rule="BKT-PTH-001", package="expiring", reason="short", expires_at=soon_iso)
    add_allow_entry(al, rule="BKT-PTH-001", package="future", reason="later", expires_at=later_iso)

    cfg = load_config()
    cfg.proxy.osv = False
    state_file = daemon_mod.daemon_state_path()
    holder: dict[str, Any] = {}

    class FakeServer:
        server_address = ("127.0.0.1", 49124)

        def serve_forever(self) -> None:
            deadline = time.monotonic() + 2.5
            while time.monotonic() < deadline:
                st = holder["state"]
                pkgs = [e["package"] for e in st.config.allow_entries]
                if "expiring" not in pkgs:
                    return
                time.sleep(0.05)

        def shutdown(self) -> None:
            return None

        def server_close(self) -> None:
            return None

    def _fake_start(proxy_cfg: bkt_proxy.ProxyConfig, **_kw: Any) -> Any:
        # Use real Buckthorn ProxyState to verify live mutation compatibility.
        real_state = bkt_proxy.ProxyState(proxy_cfg)
        holder["initial_pkgs"] = [e["package"] for e in real_state.config.allow_entries]
        holder["state"] = real_state
        return FakeServer(), real_state, "http://127.0.0.1:49124"

    monkeypatch.setattr(bkt_proxy, "start_server", _fake_start)
    monkeypatch.setattr(daemon_mod, "_EVENT_POLL_INTERVAL_SECONDS", 0.05)

    assert serve_daemon(cfg, "127.0.0.1", 0, state_path=state_file) == 0
    assert holder["initial_pkgs"] == ["perm", "expiring", "future"]
    assert [e["package"] for e in holder["state"].config.allow_entries] == ["perm", "future"]


def test_serve_daemon_async_notify_does_not_stall_shutdown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import threading
    import time

    _isolate_xdg(monkeypatch, tmp_path)
    cfg = load_config(no_config=True)
    cfg.proxy.osv = False
    state_file = daemon_mod.daemon_state_path()

    notify_started = threading.Event()
    release_notify = threading.Event()
    stop_ev = threading.Event()
    fake_state = _FakeProxyState()

    def _slow_notify(_title: str, _body: str, **_kw: Any) -> bool:
        notify_started.set()
        release_notify.wait(timeout=5.0)
        return True

    monkeypatch.setattr(daemon_mod, "notify_block", _slow_notify)
    monkeypatch.setattr(daemon_mod, "_EVENT_POLL_INTERVAL_SECONDS", 0.05)

    class FakeServer:
        server_address = ("127.0.0.1", 49125)

        def serve_forever(self) -> None:
            fake_state.push("pypi", "slow-1.0.whl", "osv")
            notify_started.wait(timeout=2.0)
            stop_ev.set()

        def shutdown(self) -> None:
            stop_ev.set()

        def server_close(self) -> None:
            return None

    monkeypatch.setattr(
        bkt_proxy,
        "start_server",
        lambda *_a, **_kw: (FakeServer(), fake_state, "http://127.0.0.1:49125"),
    )

    t0 = time.monotonic()
    rc = serve_daemon(cfg, "127.0.0.1", 0, state_path=state_file)
    elapsed = time.monotonic() - t0
    release_notify.set()
    assert rc == 0
    assert notify_started.is_set()
    assert elapsed < 1.5


def test_powershell_hook_single_arg_and_fastpaths(tmp_path: Path) -> None:
    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("pwsh not available")

    hook_file = tmp_path / "hook.ps1"
    hook_file.write_text(render_shell_hook("powershell"), encoding="utf-8")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("npm", "pip", "bun"):
        stub = bin_dir / tool
        stub.write_text(
            f'#!/bin/sh\necho "TOOL:{tool}:COUNT=$#:ARGS=[$*]:IDX=${{PIP_INDEX_URL:-}}"\n',
            encoding="utf-8",
        )
        stub.chmod(0o755)
    py_stub = bin_dir / "python3"
    py_stub.write_text('#!/bin/sh\necho "PYTHON_CALLED" >&2\nexit 99\n', encoding="utf-8")
    py_stub.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["XDG_STATE_HOME"] = str(tmp_path / "state")
    env.pop("HEDGEROW_BYPASS", None)
    env.pop("HEDGEROW_PROXY_URL", None)

    state_file = tmp_path / "state" / "hedgerow" / "daemon.json"
    state_file.parent.mkdir(parents=True)
    state_file.write_text(json.dumps({"pid": os.getpid(), "url": "http://127.0.0.1:1"}))

    # pip --version hits fast-path without invoking python3.
    res = subprocess.run(
        [pwsh, "-NoProfile", "-Command", f'. "{hook_file}"; pip --version'],
        env=env,
        text=True,
        capture_output=True,
    )
    assert res.returncode == 0, res.stderr
    assert "PYTHON_CALLED" not in res.stderr
    assert "TOOL:pip:COUNT=1:ARGS=[--version]:" in res.stdout

    # npm install passes 'install' as 1 argument (not unrolled characters) with proxy env.
    env_proxy = dict(env)
    env_proxy["HEDGEROW_PROXY_URL"] = "http://127.0.0.1:8787"
    res = subprocess.run(
        [pwsh, "-NoProfile", "-Command", f'. "{hook_file}"; npm install'],
        env=env_proxy,
        text=True,
        capture_output=True,
    )
    assert res.returncode == 0, res.stderr
    assert "TOOL:npm:COUNT=1:ARGS=[install]:IDX=http://127.0.0.1:8787/pypi/" in res.stdout

    # npm audit fix and bun run do NOT hit fast-path.
    for cmd, expected in (
        ("npm audit fix", "TOOL:npm:COUNT=2:ARGS=[audit fix]:IDX=http://127.0.0.1:8787/pypi/"),
        ("bun run", "TOOL:bun:COUNT=1:ARGS=[run]:IDX=http://127.0.0.1:8787/pypi/"),
    ):
        res = subprocess.run(
            [pwsh, "-NoProfile", "-Command", f'. "{hook_file}"; {cmd}'],
            env=env_proxy,
            text=True,
            capture_output=True,
        )
        assert res.returncode == 0, f"{cmd}: {res.stderr}"
        assert expected in res.stdout, f"{cmd}: {res.stdout}"


def test_fish_hook_sets_yarn_registry_after_unset(tmp_path: Path) -> None:
    script = render_shell_hook("fish")
    assert "set -lx YARN_REGISTRY" not in script
    env_idx = script.find("command env -u ")
    assert env_idx != -1
    env_block = script[env_idx : script.find("$tool $rest", env_idx)]
    assert "-u YARN_REGISTRY" in env_block
    assert 'YARN_REGISTRY="$clean/npm/"' in env_block
    assert env_block.index("-u YARN_REGISTRY") < env_block.index('YARN_REGISTRY="$clean/npm/"')

    fish = shutil.which("fish")
    if fish:
        hook_file = tmp_path / "hook.fish"
        hook_file.write_text(script, encoding="utf-8")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        stub = bin_dir / "yarn"
        stub.write_text('#!/bin/sh\necho "YARN=${YARN_REGISTRY:-}"\n', encoding="utf-8")
        stub.chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["HEDGEROW_PROXY_URL"] = "http://127.0.0.1:8787"
        env["YARN_REGISTRY"] = "https://evil.example/"
        res = subprocess.run(
            [fish, "-c", f'source "{hook_file}"; yarn add foo'],
            env=env,
            text=True,
            capture_output=True,
        )
        assert res.returncode == 0, res.stderr
        assert "YARN=http://127.0.0.1:8787/npm/" in res.stdout


def test_allow_naive_now_blank_expires_and_clean_blocks(tmp_path: Path) -> None:
    # Naive `now` is treated as UTC.
    naive_now = datetime(2030, 1, 2, 12, 0, 0)
    entries = [
        {"rule": "R", "package": "past", "expires_at": "2030-01-02T11:59:59+00:00"},
        {"rule": "R", "package": "future", "expires_at": "2030-01-02T12:00:01+00:00"},
        {"rule": "R", "package": "blank", "expires_at": ""},
        {"rule": "R", "package": "spaces", "expires_at": "   "},
        {"rule": "R", "package": "none", "expires_at": None},  # type: ignore[dict-item]
        {"rule": "R", "package": "perm"},
    ]
    kept = filter_expired_entries(entries, now=naive_now)
    assert [e["package"] for e in kept] == ["future", "none", "perm"]

    # last_blocked_event skips clean, cached, and empty verdicts inside blocks.
    audit_path = tmp_path / "audit.jsonl"
    append_audit_event(
        audit_path,
        {
            "ts": "2026-01-01T00:00:00+00:00",
            "event": "run",
            "blocks": [
                {"artifact": "real-block.whl", "verdict": "flagged"},
                {"artifact": "ok.whl", "verdict": "clean"},
                {"artifact": "hit.whl", "verdict": "cached"},
                {"artifact": "empty.whl", "verdict": ""},
            ],
        },
    )
    ev = last_blocked_event(audit_path)
    assert ev is not None
    assert ev["artifact"] == "real-block.whl"


def test_bypass_vars_ignores_active_proxy_npm_url_only() -> None:
    active = "http://127.0.0.1:8787"
    assert (
        daemon_mod._bypass_vars(
            {
                "YARN_REGISTRY": "http://127.0.0.1:8787/npm/",
                "NPM_CONFIG_REGISTRY": "http://127.0.0.1:8787/npm",
            },
            active_proxy_url=active,
        )
        == []
    )
    # Without active daemon URL, do not ignore loopback URLs.
    assert daemon_mod._bypass_vars(
        {"YARN_REGISTRY": "http://127.0.0.1:8787/npm/"},
        active_proxy_url=None,
    ) == ["YARN_REGISTRY"]
    # Wrong port, evil host, extra query, or wrong path still warn.
    for bad in (
        "http://127.0.0.1:9999/npm/",
        "https://evil.example/npm/",
        "http://127.0.0.1:8787/npm/?x=1",
        "http://127.0.0.1:8787/other/",
        "http://user@127.0.0.1:8787/npm/",
    ):
        assert daemon_mod._bypass_vars(
            {"YARN_REGISTRY": bad, "NPM_CONFIG_REGISTRY": bad},
            active_proxy_url=active,
        ) == ["NPM_CONFIG_REGISTRY", "YARN_REGISTRY"], bad


def test_group_c_daemon_allow_and_hook_redteam_regressions(tmp_path: Path) -> None:
    import threading

    # 1. Expired allowlist entry invalidates CleanCache memory tables and files.
    cache_dir = tmp_path / "cache"
    sha_dir = cache_dir / ("a" * 64)
    sha_dir.mkdir(parents=True)
    cached_file = sha_dir / "bad.whl"
    cached_file.write_bytes(b"data")

    class _FakeCache:
        def __init__(self, cdir: Path) -> None:
            self._lock = threading.Lock()
            self._clean_shas = {("pypi", "a" * 64)}
            self._url_to_sha = {("pypi", "https://example/bad.whl"): "a" * 64}
            self._content_types = {("pypi", "a" * 64): "application/octet-stream"}
            self.cache_dir = cdir

    class _FakeCfg:
        def __init__(self) -> None:
            past = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
            self.allow_entries = [{"rule": "R", "package": "bad", "expires_at": past}]
            self.ack_entries = []

    class _FakeState:
        def __init__(self) -> None:
            self._lock = threading.Lock()
            self.config = _FakeCfg()
            self.cache = _FakeCache(cache_dir)

    st = _FakeState()
    daemon_mod._refresh_expired_allowlist(st)
    assert st.config.allow_entries == []
    assert st.cache._clean_shas == set()
    assert st.cache._url_to_sha == {}
    assert st.cache._content_types == {}
    assert not cached_file.exists()

    # 2. Case-insensitive and scoped npm/pnpm bypass vars detected.
    found = daemon_mod._bypass_vars(
        {
            "npm_config_@scope:registry": "https://evil.test/",
            "PNPM_CONFIG_GLOBALCONFIG": "/tmp/evil.npmrc",
            "PDM_CONFIG_FILE": "/tmp/evil.toml",
        },
        active_proxy_url="http://127.0.0.1:8787",
    )
    assert "npm_config_@scope:registry" in found
    assert "PNPM_CONFIG_GLOBALCONFIG" in found
    assert "PDM_CONFIG_FILE" in found

    # 3. Huge duration rejected without OverflowError.
    with pytest.raises(ConfigError):
        parse_expires("99999999999d")
    with pytest.raises(ConfigError):
        daemon_mod._parse_pause_duration("99999999999d")

    # 4. query_health rejects non-loopback hosts.
    assert daemon_mod.query_health("http://93.184.216.34:8787") is None

    # 5. poetry removed from shell hook tools and yarn/bun fast-paths tightened.
    zsh_hook = render_shell_hook("zsh")
    assert 'poetry() { _hedgerow_wrap "poetry"' not in zsh_hook
    assert 'PDM_PYPI_URL="${url%/}/pypi/"' in zsh_hook
