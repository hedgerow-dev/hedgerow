from __future__ import annotations

import json
import os
import pickle
import socket
import sys
import urllib.parse
from pathlib import Path

from hedgerow import __version__
from hedgerow.cli import main


def _write_malicious_pickle(path: Path) -> Path:
    class Exploit:
        def __reduce__(self):
            return (os.system, ("echo should-never-run",))

    path.write_bytes(pickle.dumps(Exploit()))
    return path


def _write_clean_pickle(path: Path) -> Path:
    path.write_bytes(pickle.dumps({"weights": [1, 2, 3]}))
    return path


def test_version_shows_all_three_versions(capsys):
    assert main(["--version"]) == 0
    out = capsys.readouterr().out.strip()
    assert f"hedgerow {__version__}" in out
    assert "buckthorn " in out
    assert "hayward " in out


def test_help_and_unknown_command(capsys):
    assert main(["--help"]) == 0
    assert "  run      " in capsys.readouterr().out
    assert main([]) == 2
    assert main(["bogus"]) == 2
    assert "unknown command" in capsys.readouterr().err


def test_run_without_command_exits_2(capsys):
    assert main(["run"]) == 2
    assert "missing command after --" in capsys.readouterr().err
    assert main(["run", "--"]) == 2


def test_run_enables_proxy_and_guard_together(tmp_path):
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
    assert data["vet"] == "1"
    assert data["blocked"] is True


def test_run_no_proxy_keeps_guard_only(tmp_path):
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


def test_run_no_guard_keeps_proxy_only(tmp_path):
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
    assert data["guard"] is None


def test_run_propagates_exit_code_and_shuts_down_proxy(tmp_path):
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


def test_run_refuses_non_loopback_bind(capsys):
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
    try:
        rc = main(["check", "--help"])
    except SystemExit as exc:
        rc = exc.code
    assert rc == 0
