from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import pickle
import socket
import sys
import threading
import urllib.parse
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from hedgerow import __version__
from hedgerow.cli import main


def _isolate_xdg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))


def _write_malicious_pickle(path: Path) -> Path:
    class Exploit:
        def __reduce__(self):
            return (os.system, ("echo should-never-run",))

    path.write_bytes(pickle.dumps(Exploit()))
    return path


def _write_clean_pickle(path: Path) -> Path:
    path.write_bytes(pickle.dumps({"weights": [1, 2, 3]}))
    return path


def _make_wheel(name: str, version: str, files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    dist_info = f"{name}-{version}.dist-info"
    all_files = {
        f"{dist_info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n",
        f"{dist_info}/WHEEL": "Wheel-Version: 1.0\nTag: py3-none-any\n",
        **files,
    }
    record_lines: list[str] = []
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, body in all_files.items():
            raw = body.encode("utf-8")
            zf.writestr(path, raw)
            digest = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()
            record_lines.append(f"{path},sha256={digest},{len(raw)}")
        record_path = f"{dist_info}/RECORD"
        record_lines.append(f"{record_path},,")
        zf.writestr(record_path, "\n".join(record_lines) + "\n")
    return buf.getvalue()


def _start_mock_pypi():
    clean_whl = _make_wheel("cleanpkg", "1.0.0", {"cleanpkg/__init__.py": "VALUE = 1\n"})
    evil_whl = _make_wheel(
        "evilpkg",
        "1.0.0",
        {"evil.pth": "import os; os.system('echo pwned')\n"},
    )
    clean_name = "cleanpkg-1.0.0-py3-none-any.whl"
    evil_name = "evilpkg-1.0.0-py3-none-any.whl"
    clean_sha = hashlib.sha256(clean_whl).hexdigest()
    evil_sha = hashlib.sha256(evil_whl).hexdigest()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args):  # noqa: A002
            return

        def do_GET(self):
            base = f"http://127.0.0.1:{self.server.server_address[1]}"
            if self.path.startswith("/simple/cleanpkg/"):
                body = (
                    f'<a href="{base}/files/{clean_name}#sha256={clean_sha}">{clean_name}</a>'
                ).encode()
                ctype = "text/html"
            elif self.path.startswith("/simple/evilpkg/"):
                body = (
                    f'<a href="{base}/files/{evil_name}#sha256={evil_sha}">{evil_name}</a>'
                ).encode()
                ctype = "text/html"
            elif self.path == f"/files/{clean_name}":
                body, ctype = clean_whl, "application/octet-stream"
            elif self.path == f"/files/{evil_name}":
                body, ctype = evil_whl, "application/octet-stream"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/simple"
    return server, thread, url


def test_version_shows_all_three_versions(capsys):
    assert main(["--version"]) == 0
    out = capsys.readouterr().out.strip()
    assert f"hedgerow {__version__}" in out
    assert "buckthorn " in out
    assert "hayward " in out


def test_help_and_unknown_command(capsys):
    assert main(["--help"]) == 0
    out = capsys.readouterr().out
    assert "  run         " in out
    assert "  up          " in out
    assert "  doctor      " in out
    assert main([]) == 2
    assert main(["bogus"]) == 2
    assert "unknown command" in capsys.readouterr().err


def test_run_without_command_exits_2(capsys):
    assert main(["run"]) == 2
    assert "missing command after --" in capsys.readouterr().err
    assert main(["run", "--"]) == 2


def test_run_enables_proxy_and_guard_together(monkeypatch, tmp_path):
    _isolate_xdg(monkeypatch, tmp_path)
    bad = _write_malicious_pickle(tmp_path / "bad.pkl")
    out_file = tmp_path / "probe.json"
    code = f"""
import json, os, pickle, urllib.request
from hayward.guard import UnsafeModelError

env_keys = (
    "PIP_INDEX_URL",
    "UV_DEFAULT_INDEX",
    "npm_config_registry",
    "HF_ENDPOINT",
    "HF_HUB_DISABLE_XET",
)
env = {{k: os.environ.get(k) for k in env_keys}}
base = env["HF_ENDPOINT"].removesuffix("/hf")
with urllib.request.urlopen(base + "/healthz", timeout=5) as resp:
    health_status = resp.status
    health_body = json.loads(resp.read().decode())

blocked = False
try:
    with open({str(bad)!r}, "rb") as f:
        pickle.load(f)
except UnsafeModelError:
    blocked = True

with open({str(out_file)!r}, "w") as f:
    json.dump({{
        "env": env,
        "guard": os.environ.get("HAYWARD_GUARD"),
        "vet": os.environ.get("HAYWARD_GUARD_VET_REMOTE_CODE"),
        "health_status": health_status,
        "health_body": health_body,
        "blocked": blocked,
    }}, f)
"""
    assert main(["run", "--", sys.executable, "-c", code]) == 0
    data = json.loads(out_file.read_text())
    assert data["health_status"] == 200
    assert isinstance(data["health_body"], dict)
    assert data["env"]["PIP_INDEX_URL"].endswith("/pypi/")
    assert data["env"]["UV_DEFAULT_INDEX"].endswith("/pypi/")
    assert data["env"]["npm_config_registry"].endswith("/npm/")
    assert data["env"]["HF_ENDPOINT"].endswith("/hf")
    assert data["env"]["HF_HUB_DISABLE_XET"] == "1"
    assert data["guard"] == "on"
    assert data["vet"] == "0"
    assert data["blocked"] is True


def test_run_end_to_end_blocks_evil_wheel_and_pickle_and_logs_sanitized(
    monkeypatch, tmp_path, capsys
):
    _isolate_xdg(monkeypatch, tmp_path)
    server, thread, mock_pypi = _start_mock_pypi()
    bad_pkl = _write_malicious_pickle(tmp_path / "bad.pkl")
    result_file = tmp_path / "result.json"
    fake_secret = "SUPER_SECRET_ARG_DO_NOT_LOG_123"
    code = f"""
import json, os, pickle, re, sys, urllib.error, urllib.request
from hayward.guard import UnsafeModelError

def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

pip_idx = os.environ["PIP_INDEX_URL"]
_, clean_html = fetch(pip_idx + "cleanpkg/")
_, evil_html = fetch(pip_idx + "evilpkg/")
clean_url = re.search(r'href="([^"]+)"', clean_html.decode()).group(1)
evil_url = re.search(r'href="([^"]+)"', evil_html.decode()).group(1)
clean_status, _ = fetch(clean_url)
evil_status, evil_body = fetch(evil_url)

pickle_blocked = False
try:
    with open({str(bad_pkl)!r}, "rb") as f:
        pickle.load(f)
except UnsafeModelError:
    pickle_blocked = True

json.dump({{
    "clean_status": clean_status,
    "evil_status": evil_status,
    "evil_body": evil_body.decode("utf-8", errors="replace"),
    "pickle_blocked": pickle_blocked,
    "pip_no_cache": os.environ.get("PIP_NO_CACHE_DIR"),
    "uv_no_cache": os.environ.get("UV_NO_CACHE"),
    "npm_online": os.environ.get("npm_config_prefer_online"),
    "arg_received": sys.argv[1],
}}, open({str(result_file)!r}, "w"))
"""
    try:
        rc = main(
            [
                "run",
                "--pypi-upstream",
                mock_pypi,
                "--no-osv",
                "--fresh",
                "--",
                sys.executable,
                "-c",
                code,
                fake_secret,
            ]
        )
        assert rc == 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)

    data = json.loads(result_file.read_text())
    assert data["clean_status"] == 200
    assert data["evil_status"] == 403
    assert "Buckthorn proxy" in data["evil_body"]
    assert data["pickle_blocked"] is True
    assert data["pip_no_cache"] == "1"
    assert data["uv_no_cache"] == "1"
    assert data["npm_online"] == "true"
    assert data["arg_received"] == fake_secret

    stderr = capsys.readouterr().err
    assert "hedgerow: 1 scanned, 0 cached, 1 blocked" in stderr

    audit_path = tmp_path / "state" / "hedgerow" / "audit.jsonl"
    raw_audit = audit_path.read_text(encoding="utf-8")
    assert fake_secret not in raw_audit
    assert main(["log", "--json"]) == 0
    events = json.loads(capsys.readouterr().out)
    assert len(events) == 1
    assert events[0]["counts"]["clean_scans"] == 1
    assert events[0]["counts"]["blocked_flagged"] == 1


def test_run_no_proxy_keeps_guard_only(monkeypatch, tmp_path):
    _isolate_xdg(monkeypatch, tmp_path)
    bad = _write_malicious_pickle(tmp_path / "bad.pkl")
    out_file = tmp_path / "probe.json"
    code = f"""
import json, os, pickle
from hayward.guard import UnsafeModelError

blocked = False
try:
    with open({str(bad)!r}, "rb") as f:
        pickle.load(f)
except UnsafeModelError:
    blocked = True

with open({str(out_file)!r}, "w") as f:
    json.dump({{
        "pip_index": os.environ.get("PIP_INDEX_URL"),
        "hf_endpoint": os.environ.get("HF_ENDPOINT"),
        "guard": os.environ.get("HAYWARD_GUARD"),
        "blocked": blocked,
    }}, f)
"""
    assert main(["run", "--no-proxy", "--", sys.executable, "-c", code]) == 0
    data = json.loads(out_file.read_text())
    assert data["pip_index"] is None
    assert data["hf_endpoint"] is None
    assert data["guard"] == "on"
    assert data["blocked"] is True


def test_run_no_guard_keeps_proxy_only(monkeypatch, tmp_path):
    _isolate_xdg(monkeypatch, tmp_path)
    out_file = tmp_path / "probe.json"
    code = f"""
import json, os, urllib.request
base = os.environ["HF_ENDPOINT"].removesuffix("/hf")
with urllib.request.urlopen(base + "/healthz", timeout=5) as resp:
    status = resp.status
with open({str(out_file)!r}, "w") as f:
    json.dump({{
        "status": status,
        "guard": os.environ.get("HAYWARD_GUARD"),
    }}, f)
"""
    assert main(["run", "--no-guard", "--", sys.executable, "-c", code]) == 0
    data = json.loads(out_file.read_text())
    assert data["status"] == 200
    assert data["guard"] == "off"


def test_run_propagates_exit_code_and_shuts_down_proxy(monkeypatch, tmp_path):
    _isolate_xdg(monkeypatch, tmp_path)
    port_file = tmp_path / "port.txt"
    code = f"""
import os, sys, urllib.parse
parsed = urllib.parse.urlparse(os.environ["HF_ENDPOINT"])
open({str(port_file)!r}, "w").write(str(parsed.port))
sys.exit(7)
"""
    assert main(["run", "--", sys.executable, "-c", code]) == 7
    port = int(port_file.read_text())
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(1.0)
        assert sock.connect_ex(("127.0.0.1", port)) != 0


def test_run_refuses_non_loopback_bind(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    assert main(["run", "--host", "0.0.0.0", "--", sys.executable, "-c", "pass"]) == 2
    assert "non-loopback" in capsys.readouterr().err


def test_scan_passthrough(tmp_path):
    clean = _write_clean_pickle(tmp_path / "clean.pkl")
    bad = _write_malicious_pickle(tmp_path / "bad.pkl")
    assert main(["scan", str(clean)]) == 0
    assert main(["scan", str(bad)]) == 1


def test_buckthorn_passthrough(capsys):
    assert main(["proxy", "env", "--url", "http://127.0.0.1:8787"]) == 0
    out = capsys.readouterr().out
    assert "export PIP_INDEX_URL=http://127.0.0.1:8787/pypi/" in out
    assert "export HF_HUB_DISABLE_XET=1" in out
    parsed = urllib.parse.urlparse("http://127.0.0.1:8787/pypi/")
    assert parsed.port == 8787
    for args in (["check", "--help"], ["guard", "--help"], ["osv", "status"]):
        try:
            rc = main(args)
        except SystemExit as exc:
            rc = exc.code
        assert rc in (0, 1)


def test_init_with_lockfile_idempotent_and_claude_hook(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "uv.lock").write_text("version = 1\n", encoding="utf-8")

    # Dry run writes nothing.
    assert main(["init", str(repo), "--dry-run"]) == 0
    assert not (repo / "hedgerow.toml").exists()
    assert not (repo / ".github" / "workflows" / "buckthorn.yml").exists()

    # First run writes hedgerow.toml (0644) and workflow.
    capsys.readouterr()
    assert main(["init", str(repo), "--claude-hook"]) == 0
    cfg_file = repo / "hedgerow.toml"
    assert cfg_file.is_file()
    if os.name != "nt":
        assert (cfg_file.stat().st_mode & 0o777) == 0o644
    assert (repo / ".github" / "workflows" / "buckthorn.yml").is_file()
    assert (repo / ".claude" / "settings.json").is_file()
    out = capsys.readouterr().out
    assert "wrote hedgerow.toml" in out
    assert "shell-hook" in out

    # Second run is idempotent.
    assert main(["init", str(repo), "--claude-hook"]) == 0
    assert "already set up" in capsys.readouterr().out

    # Hand-edited hedgerow.toml returns conflict (1) without --force, succeeds with --force.
    cfg_file.write_text('[proxy]\nmin_age = "1d"\n', encoding="utf-8")
    assert main(["init", str(repo), "--no-config"]) == 0
    assert main(["init", str(repo)]) == 1
    assert main(["init", str(repo), "--force"]) == 0
    assert 'min_age = "7d"' in cfg_file.read_text(encoding="utf-8")


def test_init_without_lockfile_and_symlink_refusal(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["init", str(empty)]) == 0
    assert (empty / "hedgerow.toml").is_file()
    assert "no lockfile found" in capsys.readouterr().out

    linked = tmp_path / "linked"
    linked.mkdir()
    outside = tmp_path / "outside.toml"
    outside.write_text("", encoding="utf-8")
    (linked / "hedgerow.toml").symlink_to(outside)
    assert main(["init", str(linked)]) == 2
    assert "symlink" in capsys.readouterr().err


def test_run_sitecustomize_chains_existing_and_validates_flags(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    existing_dir = tmp_path / "existing_site"
    existing_dir.mkdir()
    marker = tmp_path / "chained.txt"
    (existing_dir / "sitecustomize.py").write_text(
        f"open({str(marker)!r}, 'w').write('ok')\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PYTHONPATH", str(existing_dir))
    assert main(["run", "--no-proxy", "--", sys.executable, "-c", "pass"]) == 0
    assert marker.read_text(encoding="utf-8") == "ok"

    # Reject invalid remote_code and embedded credentials in upstream URLs.
    assert main(["run", "--remote-code", "/", "--", sys.executable, "-c", "pass"]) == 2
    assert main(["run", "--remote-code", "a,b", "--", sys.executable, "-c", "pass"]) == 2
    assert (
        main(
            [
                "run",
                "--pypi-upstream",
                "https://u:p@example.com/simple",
                "--",
                sys.executable,
                "-c",
                "pass",
            ]
        )
        == 2
    )
    # Missing OSV snapshot fails closed when --osv is explicitly passed.
    monkeypatch.setenv("BUCKTHORN_OSV_DIR", str(tmp_path / "no-osv"))
    assert main(["run", "--osv", "--no-guard", "--", sys.executable, "-c", "pass"]) == 2
    capsys.readouterr()


def test_action_yml_and_version_consistency():
    import re
    import tomllib

    root = Path(__file__).parent.parent
    pyproject_ver = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]
    assert pyproject_ver == __version__
    action = (root / "action.yml").read_text(encoding="utf-8")
    for script in re.findall(r"run: \|\n((?:        .*\n|\n)*)", action):
        assert "${{" not in script


def test_config_set_valid_invalid_and_symlink(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    user_cfg = tmp_path / "cfg" / "hedgerow" / "config.toml"

    # Setting creates config.toml with 0600 inside XDG_CONFIG_HOME.
    assert main(["config", "set", "proxy.min_age", "3d"]) == 0
    assert user_cfg.is_file()
    if os.name != "nt":
        assert (user_cfg.stat().st_mode & 0o777) == 0o600
    assert main(["config", "set", "proxy.osv", "true"]) == 0
    assert main(["config", "set", "proxy.cache_enabled", "false"]) == 0
    assert main(["config", "set", "guard.mode", "warn"]) == 0
    assert main(["config", "set", "guard.fail_on", "medium"]) == 0
    assert main(["config", "set", "guard.strict", "true"]) == 0
    assert main(["config", "set", "guard.vet_remote_code", "true"]) == 0
    assert main(["config", "set", "guard.remote_code", "org/a, org/b"]) == 0
    capsys.readouterr()

    assert main(["config", "show", "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["proxy"]["min_age"] == "3d"
    assert shown["proxy"]["osv"] is True
    assert shown["proxy"]["cache_enabled"] is False
    assert shown["guard"]["mode"] == "warn"
    assert shown["guard"]["fail_on"] == "medium"
    assert shown["guard"]["strict"] is True
    assert shown["guard"]["vet_remote_code"] is True
    assert shown["guard"]["remote_code"] == ["org/a", "org/b"]

    # Control char DEL (\x7f) is escaped cleanly and round-trips through TOML.
    assert main(["config", "set", "guard.remote_code", "org/a\x7fb"]) == 0
    capsys.readouterr()
    assert main(["config", "show", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["guard"]["remote_code"] == ["org/a\x7fb"]

    # Empty string clears remote_code list.
    assert main(["config", "set", "guard.remote_code", ""]) == 0
    capsys.readouterr()
    assert main(["config", "show", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["guard"]["remote_code"] == []

    # Invalid updates fail and leave config unchanged.
    before = user_cfg.read_text(encoding="utf-8")
    for key, val in (
        ("unknown.key", "1"),
        ("proxy.osv", "maybe"),
        ("proxy.min_age", "nonsense"),
        ("guard.mode", "allow"),
        ("guard.fail_on", "severe"),
        ("guard.remote_code", "a, ,b"),
    ):
        assert main(["config", "set", key, val]) == 2
        capsys.readouterr()
    assert user_cfg.read_text(encoding="utf-8") == before

    # Explicit --path outside config_dir uses 0644.
    ext_cfg = tmp_path / "external.toml"
    assert main(["config", "set", "guard.mode", "block", "--path", str(ext_cfg)]) == 0
    if os.name != "nt":
        assert (ext_cfg.stat().st_mode & 0o777) == 0o644

    # Symlink target is refused.
    link_cfg = tmp_path / "link.toml"
    link_cfg.symlink_to(ext_cfg)
    assert main(["config", "set", "guard.mode", "warn", "--path", str(link_cfg)]) == 2
    assert "symlink" in capsys.readouterr().err


def test_run_audit_records_blocks_from_events_since(monkeypatch, tmp_path, capsys):
    from buckthorn import proxy as proxy_mod

    _isolate_xdg(monkeypatch, tmp_path)

    class FakeServer:
        def serve_forever(self):
            return None

        def shutdown(self):
            return None

        def server_close(self):
            return None

    class FakeState:
        def health_snapshot(self):
            return {"clean_scans": 1, "blocked_flagged": 1, "blocked_osv": 1}

        def events_since(self, since: int = 0):
            assert since == 0
            return {
                "latest_seq": 4,
                "events": [
                    {
                        "seq": 1,
                        "ecosystem": "pypi",
                        "artifact": "ok-1.0.whl",
                        "sha256": "aaa",
                        "verdict": "clean",
                        "rules": [],
                    },
                    {
                        "seq": 2,
                        "ecosystem": "pypi",
                        "artifact": "cached-1.0.whl",
                        "sha256": "bbb",
                        "verdict": "cached",
                        "rules": [],
                    },
                    {
                        "seq": 3,
                        "ecosystem": "pypi",
                        "artifact": "evil-1.0.whl",
                        "sha256": "ccc",
                        "verdict": "blocked_flagged",
                        "rules": [{"rule_id": "BKT-PTH-001", "detail": "pth exec"}],
                        "extra_secret": "should-not-appear",
                    },
                    {
                        "seq": 4,
                        "ecosystem": "npm",
                        "artifact": "mal-2.0.tgz",
                        "sha256": "ddd",
                        "verdict": "blocked_osv",
                        "rules": [{"rule_id": "OSV-MAL-1"}],
                    },
                ],
            }

    monkeypatch.setattr(
        proxy_mod,
        "start_server",
        lambda *_args, **_kwargs: (FakeServer(), FakeState(), "http://127.0.0.1:9999"),
    )

    assert main(["run", "--no-guard", "--no-osv", "--", sys.executable, "-c", "pass"]) == 0
    capsys.readouterr()

    audit_path = tmp_path / "state" / "hedgerow" / "audit.jsonl"
    events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(events) == 1
    blocks = events[0]["blocks"]
    assert blocks == [
        {
            "ecosystem": "pypi",
            "artifact": "evil-1.0.whl",
            "sha256": "ccc",
            "verdict": "blocked_flagged",
            "rule_ids": ["BKT-PTH-001"],
        },
        {
            "ecosystem": "npm",
            "artifact": "mal-2.0.tgz",
            "sha256": "ddd",
            "verdict": "blocked_osv",
            "rule_ids": ["OSV-MAL-1"],
        },
    ]
    assert "should-not-appear" not in audit_path.read_text(encoding="utf-8")


def test_run_strips_bypass_env_vars_and_warns(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "https://evil.example/simple")
    monkeypatch.setenv("UV_EXTRA_INDEX_URL", "https://evil2.example/simple")
    monkeypatch.setenv("PIP_FIND_LINKS", "/tmp/links")
    monkeypatch.setenv("UV_FIND_LINKS", "/tmp/uv-links")
    monkeypatch.setenv("UV_INDEX", "https://evil3.example/simple")

    out_file = tmp_path / "env.json"
    code = f"""
import json, os
keys = (
    "PIP_EXTRA_INDEX_URL",
    "UV_EXTRA_INDEX_URL",
    "PIP_FIND_LINKS",
    "UV_FIND_LINKS",
    "UV_INDEX",
)
with open({str(out_file)!r}, "w") as f:
    json.dump({{k: os.environ.get(k) for k in keys}}, f)
"""
    assert main(["run", "--no-guard", "--no-osv", "--", sys.executable, "-c", code]) == 0
    stderr = capsys.readouterr().err
    assert "PIP_EXTRA_INDEX_URL" in stderr
    assert "UV_EXTRA_INDEX_URL" in stderr
    assert "stripped" in stderr
    seen = json.loads(out_file.read_text(encoding="utf-8"))
    assert all(v is None for v in seen.values())

    # --quiet suppresses the warning but still strips bypass vars.
    assert main(["run", "--quiet", "--no-guard", "--no-osv", "--", sys.executable, "-c", code]) == 0
    assert capsys.readouterr().err == ""
    seen_quiet = json.loads(out_file.read_text(encoding="utf-8"))
    assert all(v is None for v in seen_quiet.values())


def test_reload_hint_emitted_only_when_daemon_running(monkeypatch, tmp_path, capsys):
    from buckthorn.findings import COVERAGE_RULE_IDS

    _isolate_xdg(monkeypatch, tmp_path)
    hint = "hedgerow: note: daemon is running; run 'hedgerow down && hedgerow up' to apply changes"
    allowlist = tmp_path / "allow.json"
    sha = "a" * 64
    gap_rule = sorted(COVERAGE_RULE_IDS)[0]

    # Daemon stopped: no reload hints on stderr.
    assert (
        main(
            [
                "allow",
                "add",
                "--no-config",
                "--allowlist",
                str(allowlist),
                "--rule",
                "BKT-TEST-1",
                "--package",
                "demo",
                "--reason",
                "test",
            ]
        )
        == 0
    )
    assert capsys.readouterr().err == ""
    assert main(["config", "set", "proxy.min_age", "2d"]) == 0
    assert capsys.readouterr().err == ""

    # Daemon running: reload hints appear on stderr for allow add/ack/remove and config set.
    state_file = tmp_path / "state" / "hedgerow" / "daemon.json"
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(
        json.dumps({"pid": os.getpid(), "url": "http://127.0.0.1:1"}),
        encoding="utf-8",
    )

    assert (
        main(
            [
                "allow",
                "add",
                "--no-config",
                "--allowlist",
                str(allowlist),
                "--rule",
                "BKT-TEST-2",
                "--package",
                "demo2",
                "--reason",
                "test",
            ]
        )
        == 0
    )
    assert hint in capsys.readouterr().err

    assert (
        main(
            [
                "allow",
                "ack",
                "--no-config",
                "--allowlist",
                str(allowlist),
                "--rule",
                gap_rule,
                "--package",
                "demo3",
                "--version",
                "1.0.0",
                "--sha256",
                sha,
                "--reason",
                "reviewed",
            ]
        )
        == 0
    )
    assert hint in capsys.readouterr().err

    assert (
        main(
            [
                "allow",
                "remove",
                "--no-config",
                "--allowlist",
                str(allowlist),
                "--rule",
                "BKT-TEST-2",
                "--package",
                "demo2",
            ]
        )
        == 0
    )
    assert hint in capsys.readouterr().err

    assert main(["config", "set", "proxy.min_age", "3d"]) == 0
    assert hint in capsys.readouterr().err


def test_v02_cli_commands_and_flags(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)

    # enable --dry-run
    assert main(["enable", "--dry-run", "--shell", "zsh"]) == 0
    out = capsys.readouterr().out
    assert "[dry-run]" in out

    # agent status
    assert main(["agent", "status", "--json"]) == 0
    status_data = json.loads(capsys.readouterr().out)
    assert "claude-code" in status_data
    assert "antigravity" in status_data
    assert "opencode" not in status_data

    # allow add --expires + allow last
    allowlist = tmp_path / "allow.json"
    assert (
        main(
            [
                "allow",
                "add",
                "--no-config",
                "--allowlist",
                str(allowlist),
                "--rule",
                "BKT-TEST-9",
                "--package",
                "demo-exp",
                "--reason",
                "temp",
                "--expires",
                "24h",
            ]
        )
        == 0
    )
    capsys.readouterr()
    doc = json.loads(allowlist.read_text(encoding="utf-8"))
    assert doc["allow"][0]["expires_at"]

    audit_file = tmp_path / "state" / "hedgerow" / "audit.jsonl"
    audit_file.parent.mkdir(parents=True, exist_ok=True)
    audit_file.write_text(
        json.dumps(
            {
                "ts": "2026-12-26T00:00:00+00:00",
                "event": "block",
                "ecosystem": "pypi",
                "artifact": "evil-1.0.0.whl",
                "sha256": "b" * 64,
                "verdict": "flagged",
                "rule_ids": ["BKT-PTH-001"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    assert main(["allow", "last", "--no-config"]) == 0
    last_out = capsys.readouterr().out
    assert "evil-1.0.0.whl" in last_out
    assert "suggest: hedgerow allow add" in last_out
    assert "b" * 64 in last_out

    # hedgerow log formats daemon block records cleanly
    assert main(["log", "--no-config", "--path", str(audit_file)]) == 0
    log_out = capsys.readouterr().out
    assert "BLOCK" in log_out
    assert "evil-1.0.0.whl" in log_out
    assert "BKT-PTH-001" in log_out

    # audit --host --fail-on never returns 0 even with findings
    monkeypatch.setattr(
        "hedgerow.host_audit.audit_host",
        lambda **kwargs: {
            "target": str(tmp_path),
            "verdict": "flagged",
            "status": "flagged",
            "counts": {"mcp_configs": 0, "mcp_servers": 0, "agent_files": 1},
            "findings": [
                {
                    "rule_id": "HGR-AGENT-002",
                    "severity": "high",
                    "target": "SKILL.md",
                    "message": "hit",
                    "coverage_gap": False,
                }
            ],
            "skipped": [],
        },
    )
    assert main(["audit", "--host", "--offline", "--fail-on", "never", "--format", "json"]) == 0
    host_json = json.loads(capsys.readouterr().out)
    assert host_json["verdict"] == "flagged"
    assert main(["audit", "--host", "--offline", "--fail-on", "high", "--format", "text"]) == 1
    capsys.readouterr()

    # hook antigravity
    import io

    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO(json.dumps({"tool": "run_command", "arguments": {"command": "echo hi"}})),
    )
    assert main(["hook", "antigravity"]) == 0
    hook_resp = json.loads(capsys.readouterr().out)
    assert hook_resp["decision"] in ("allow", "deny")

    # mcp-policy init + check
    pol_path = tmp_path / "policy.json"
    assert main(["mcp-policy", "init", "--profile", "strict", "--output", str(pol_path)]) == 0
    capsys.readouterr()
    assert main(["mcp-policy", "check", str(pol_path), "--json"]) == 0
    pol_summary = json.loads(capsys.readouterr().out)
    assert pol_summary["ok"] is True
    assert pol_summary["profile"] == "strict"

    # mcp-proxy rejects non-loopback bind host cleanly
    assert (
        main(
            [
                "mcp-proxy",
                "--upstream",
                "https://mcp.example.com/mcp",
                "--host",
                "0.0.0.0",
            ]
        )
        == 2
    )
    capsys.readouterr()


def test_group_c_cli_allow_last_quoting_and_hook_fail_closed(monkeypatch, tmp_path, capsys) -> None:
    import io

    _isolate_xdg(monkeypatch, tmp_path)
    audit_path = tmp_path / "state" / "hedgerow" / "audit.jsonl"
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    # 1. Control chars / ANSI escape in rule_ids: stripped from display and suppress suggest:.
    audit_path.write_text(
        json.dumps(
            {
                "ts": "2026-12-26T00:00:00+00:00",
                "event": "block",
                "artifact": "demo-1.0.whl",
                "ecosystem": "pypi",
                "verdict": "flagged",
                "rule_ids": ["\x1b[31mBKT-TEST-1\x1b[0m"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    assert main(["allow", "last", "--no-config"]) == 0
    out_ctrl = capsys.readouterr().out
    assert "\x1b[" not in out_ctrl
    assert "suggest:" not in out_ctrl

    # 2. Shell metacharacters without control chars: suggest: uses shlex.quote().
    audit_path.write_text(
        json.dumps(
            {
                "ts": "2026-12-26T00:00:00+00:00",
                "event": "block",
                "artifact": "evil;id-1.0.whl",
                "ecosystem": "pypi",
                "verdict": "flagged",
                "rule_ids": ["BKT-TEST-1"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    assert main(["allow", "last", "--no-config"]) == 0
    out = capsys.readouterr().out
    assert "suggest:" in out
    assert "'evil;id'" in out

    # Oversized and empty antigravity hook stdin must deny (fail closed).
    monkeypatch.setattr("sys.stdin", io.StringIO(" " * (1024 * 1024 + 5)))
    assert main(["hook", "antigravity"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "deny"

    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(["hook", "antigravity"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "deny"


def test_run_vet_remote_code_flags_override_default_and_config(monkeypatch, tmp_path):
    _isolate_xdg(monkeypatch, tmp_path)
    out_file = tmp_path / "vet.json"
    code = (
        f"import json, os; json.dump({{'vet': os.environ.get('HAYWARD_GUARD_VET_REMOTE_CODE')}}, "
        f"open({str(out_file)!r}, 'w'))"
    )

    assert main(["run", "--no-proxy", "--vet-remote-code", "--", sys.executable, "-c", code]) == 0
    assert json.loads(out_file.read_text())["vet"] == "1"

    cfg_path = tmp_path / "hedgerow.toml"
    cfg_path.write_text("[guard]\nvet_remote_code = true\n", encoding="utf-8")
    assert (
        main(
            [
                "run",
                "--no-proxy",
                "--config",
                str(cfg_path),
                "--no-vet-remote-code",
                "--",
                sys.executable,
                "-c",
                code,
            ]
        )
        == 0
    )
    assert json.loads(out_file.read_text())["vet"] == "0"
