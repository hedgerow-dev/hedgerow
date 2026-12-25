"""Security and functional tests for hedgerow ui."""

from __future__ import annotations

import http.client
import io
import json
import os
import pickle
import threading
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest
from buckthorn import proxy as bkt_proxy

from hedgerow.cli import main
from hedgerow.config import HedgerowConfig, write_private_json
from hedgerow.ui_server import create_ui_server, validate_loopback_host


class _EvilPickle:
    def __reduce__(self) -> tuple[Any, tuple[str]]:
        return (os.system, ("echo hedgerow-ui-test",))


def _malicious_pickle_bytes() -> bytes:
    return pickle.dumps(_EvilPickle())


def _malicious_wheel_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "bad-1.0.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: bad\nVersion: 1.0.0\n",
        )
        zf.writestr("bad.pth", 'import os; os.system("echo hi")\n')
    return buf.getvalue()


def _raw_request(
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    host_header: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        hdrs = dict(headers or {})
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host_header if host_header is not None else f"127.0.0.1:{port}")
        if body is not None and "Content-Length" not in hdrs:
            conn.putheader("Content-Length", str(len(body)))
        for key, val in hdrs.items():
            conn.putheader(key, val)
        conn.endheaders()
        if body is not None:
            try:
                conn.send(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


def _start_test_ui(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    bootstrap_ttl: float = 60.0,
    max_upload_bytes: int = 50 * 1024 * 1024,
):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    cfg = HedgerowConfig()
    server, state = create_ui_server(
        cfg,
        host="127.0.0.1",
        port=0,
        no_config=True,
        bootstrap_ttl=bootstrap_ttl,
        max_upload_bytes=max_upload_bytes,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, state, thread


def _auth_session(port: int, token: str) -> tuple[str, str]:
    body = json.dumps({"token": token}).encode("utf-8")
    status, headers, raw = _raw_request(
        port,
        "POST",
        "/api/auth/session",
        body=body,
        headers={
            "Content-Type": "application/json",
            "Origin": f"http://127.0.0.1:{port}",
            "Sec-Fetch-Site": "same-origin",
        },
    )
    assert status == 200
    cookie = headers.get("set-cookie", "")
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    cookie_pair = cookie.split(";", 1)[0]
    payload = json.loads(raw.decode("utf-8"))
    assert payload["ok"] is True
    assert payload["csrf_token"]
    return cookie_pair, str(payload["csrf_token"])


def test_loopback_validation_and_cli_rejects_remote_host(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert validate_loopback_host("127.0.0.1") == "127.0.0.1"
    assert validate_loopback_host("::1") == "::1"
    for bad in ("0.0.0.0", "192.168.1.10", "example.com", "localhost"):
        with pytest.raises(ValueError):
            validate_loopback_host(bad)
    rc = main(["ui", "--host", "0.0.0.0", "--no-open", "--no-config"])
    assert rc == 2
    assert "loopback only" in capsys.readouterr().err


def test_auth_lifecycle_and_security_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server, state, thread = _start_test_ui(tmp_path, monkeypatch)
    try:
        port = server.bound_port

        # Static HTML carries strict CSP and security headers
        status, headers, html_body = _raw_request(port, "GET", "/")
        assert status == 200
        assert b"app.js" in html_body
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["referrer-policy"] == "no-referrer"
        assert headers["x-frame-options"] == "DENY"
        csp = headers["content-security-policy"]
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp

        # Unauthenticated API returns 401 with no-store
        status, headers, _ = _raw_request(port, "GET", "/api/status")
        assert status == 401
        assert headers["cache-control"] == "no-store"
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["referrer-policy"] == "no-referrer"

        # DNS rebinding Host header rejected with 403
        status, _, _ = _raw_request(port, "GET", "/", host_header=f"evil.com:{port}")
        assert status == 403
        status, _, _ = _raw_request(port, "GET", "/api/status", host_header=f"127.0.0.1:{port + 1}")
        assert status == 403
        status, _, _ = _raw_request(port, "GET", "/", host_header=f"user@127.0.0.1:{port}")
        assert status == 403

        # Valid bootstrap exchange works once
        cookie, csrf = _auth_session(port, state.bootstrap_token)

        # Replayed bootstrap token fails with 401
        status, _, _ = _raw_request(
            port,
            "POST",
            "/api/auth/session",
            body=json.dumps({"token": state.bootstrap_token}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert status == 401

        # Authenticated GET succeeds
        status, headers, raw = _raw_request(port, "GET", "/api/status", headers={"Cookie": cookie})
        assert status == 200
        assert headers["cache-control"] == "no-store"
        assert json.loads(raw.decode("utf-8"))["daemon"]["running"] is False

        # POST missing CSRF -> 403
        status, _, _ = _raw_request(
            port,
            "POST",
            "/api/cache/clear",
            body=b"{}",
            headers={"Cookie": cookie, "Content-Type": "application/json"},
        )
        assert status == 403

        # POST wrong CSRF -> 403
        status, _, _ = _raw_request(
            port,
            "POST",
            "/api/cache/clear",
            body=b"{}",
            headers={
                "Cookie": cookie,
                "Content-Type": "application/json",
                "X-CSRF-Token": "wrong-token",
            },
        )
        assert status == 403

        # POST wrong Origin -> 403
        status, _, _ = _raw_request(
            port,
            "POST",
            "/api/cache/clear",
            body=b"{}",
            headers={
                "Cookie": cookie,
                "Content-Type": "application/json",
                "X-CSRF-Token": csrf,
                "Origin": "https://evil.example",
            },
        )
        assert status == 403

        # POST Sec-Fetch-Site: cross-site -> 403
        status, _, _ = _raw_request(
            port,
            "POST",
            "/api/cache/clear",
            body=b"{}",
            headers={
                "Cookie": cookie,
                "Content-Type": "application/json",
                "X-CSRF-Token": csrf,
                "Origin": f"http://127.0.0.1:{port}",
                "Sec-Fetch-Site": "cross-site",
            },
        )
        assert status == 403

        # Valid POST succeeds
        status, _, raw = _raw_request(
            port,
            "POST",
            "/api/cache/clear",
            body=b"{}",
            headers={
                "Cookie": cookie,
                "Content-Type": "application/json",
                "X-CSRF-Token": csrf,
                "Origin": f"http://127.0.0.1:{port}",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        assert status == 200
        assert json.loads(raw.decode("utf-8"))["ok"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_expired_bootstrap_token_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server, state, thread = _start_test_ui(tmp_path, monkeypatch, bootstrap_ttl=0.05)
    try:
        time.sleep(0.1)
        status, _, _ = _raw_request(
            server.bound_port,
            "POST",
            "/api/auth/session",
            body=json.dumps({"token": state.bootstrap_token}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert status == 401
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_scan_uploads_and_size_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server, state, thread = _start_test_ui(tmp_path, monkeypatch, max_upload_bytes=1024 * 1024)
    try:
        port = server.bound_port
        cookie, csrf = _auth_session(port, state.bootstrap_token)
        auth_headers = {
            "Cookie": cookie,
            "X-CSRF-Token": csrf,
            "Origin": f"http://127.0.0.1:{port}",
            "Sec-Fetch-Site": "same-origin",
        }

        # Malicious pickle upload -> flagged MFV-PICKLE-001
        status, _, raw = _raw_request(
            port,
            "POST",
            "/api/scan-upload",
            body=_malicious_pickle_bytes(),
            headers={**auth_headers, "X-Hedgerow-Filename": "../../evil.pkl"},
        )
        assert status == 200
        data = json.loads(raw.decode("utf-8"))
        assert data["filename"] == "evil.pkl"
        assert data["scanner"] == "hayward"
        assert data["verdict"] == "flagged"
        assert "MFV-PICKLE-001" in {r["rule_id"] for r in data["rules"]}

        # Malicious wheel upload -> flagged BKT-PTH-001
        status, _, raw = _raw_request(
            port,
            "POST",
            "/api/scan-upload",
            body=_malicious_wheel_bytes(),
            headers={**auth_headers, "X-Hedgerow-Filename": "bad-1.0.0-py3-none-any.whl"},
        )
        assert status == 200
        data = json.loads(raw.decode("utf-8"))
        assert data["scanner"] == "buckthorn"
        assert data["verdict"] == "flagged"
        assert "BKT-PTH-001" in {r["rule_id"] for r in data["rules"]}

        # Oversized upload -> 413
        status, _, _ = _raw_request(
            port,
            "POST",
            "/api/scan-upload",
            body=b"A" * (1024 * 1024 + 10),
            headers={**auth_headers, "X-Hedgerow-Filename": "huge.pkl"},
        )
        assert status == 413
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_audit_refuses_root_and_ignores_repo_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server, state, thread = _start_test_ui(tmp_path, monkeypatch)
    try:
        port = server.bound_port
        cookie, csrf = _auth_session(port, state.bootstrap_token)
        auth_headers = {
            "Cookie": cookie,
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf,
            "Origin": f"http://127.0.0.1:{port}",
            "Sec-Fetch-Site": "same-origin",
        }

        # Refuse filesystem root
        status, _, _ = _raw_request(
            port,
            "POST",
            "/api/audit",
            body=json.dumps({"path": "/"}).encode("utf-8"),
            headers=auth_headers,
        )
        assert status == 400

        # Rogue repo hedgerow.toml trying to disable guard or poison config is ignored
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "hedgerow.toml").write_text("[guard]\nenabled = false\n", encoding="utf-8")
        (repo / "model.pkl").write_bytes(_malicious_pickle_bytes())

        status, _, raw = _raw_request(
            port,
            "POST",
            "/api/audit",
            body=json.dumps({"path": str(repo)}).encode("utf-8"),
            headers=auth_headers,
        )
        assert status == 200
        report = json.loads(raw.decode("utf-8"))
        assert report["offline"] is True
        assert report["verdict"] == "flagged"
        assert "MFV-PICKLE-001" in {f["rule_id"] for f in report["findings"]}

        # SARIF export works
        status, _, raw = _raw_request(
            port,
            "POST",
            "/api/audit",
            body=json.dumps({"path": str(repo), "format": "sarif"}).encode("utf-8"),
            headers=auth_headers,
        )
        assert status == 200
        sarif = json.loads(raw.decode("utf-8"))
        assert sarif["version"] == "2.1.0"
        assert sarif["runs"][0]["results"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_daemon_nonce_never_exposed_in_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server, state, thread = _start_test_ui(tmp_path, monkeypatch)
    secret_nonce = "super-secret-daemon-nonce-9f8e7d6c5b"
    proxy_server, proxy_state, proxy_url = bkt_proxy.start_server(
        bkt_proxy.ProxyConfig(enable_hayward=True, auth_nonce=secret_nonce),
        host="127.0.0.1",
        port=0,
    )
    proxy_thread = threading.Thread(target=proxy_server.serve_forever, daemon=True)
    proxy_thread.start()
    try:
        proxy_state.record_event("pypi", "demo-1.0.0-py3-none-any.whl", "clean", sha256="a" * 64)
        state_file = tmp_path / "state" / "hedgerow" / "daemon.json"
        write_private_json(
            state_file,
            {
                "pid": os.getpid(),
                "host": "127.0.0.1",
                "port": proxy_server.server_address[1],
                "url": proxy_url,
                "nonce": secret_nonce,
            },
        )
        cookie, _csrf = _auth_session(server.bound_port, state.bootstrap_token)
        status, _, raw = _raw_request(
            server.bound_port,
            "GET",
            "/api/status?since=0",
            headers={"Cookie": cookie},
        )
        assert status == 200
        raw_text = raw.decode("utf-8")
        assert secret_nonce not in raw_text
        data = json.loads(raw_text)
        assert data["daemon"]["running"] is True
        assert data["latest_seq"] >= 1
        assert len(data["events"]) >= 1
    finally:
        proxy_server.shutdown()
        proxy_server.server_close()
        proxy_thread.join(timeout=2.0)
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_app_js_has_no_unsafe_dom_or_eval_calls() -> None:
    app_js = Path(__file__).resolve().parent.parent / "hedgerow" / "ui" / "app.js"
    text = app_js.read_text(encoding="utf-8")
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function"):
        assert forbidden not in text


def test_ui_shells_powershell_preview_and_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ps_profile = tmp_path / "Microsoft.PowerShell_profile.ps1"
    monkeypatch.setenv("PROFILE", str(ps_profile))
    server, state, thread = _start_test_ui(tmp_path, monkeypatch)
    try:
        port = server.bound_port
        cookie, csrf = _auth_session(port, state.bootstrap_token)
        auth_headers = {
            "Cookie": cookie,
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf,
            "Origin": f"http://127.0.0.1:{port}",
            "Sec-Fetch-Site": "same-origin",
        }

        status, _, raw = _raw_request(port, "GET", "/api/shells", headers={"Cookie": cookie})
        assert status == 200
        by_id = {t["id"]: t for t in json.loads(raw.decode("utf-8"))["targets"]}
        assert "powershell" in by_id
        assert by_id["powershell"]["name"] == "PowerShell"

        status, _, raw = _raw_request(
            port,
            "POST",
            "/api/shells/preview",
            body=json.dumps({"shell": "powershell"}).encode("utf-8"),
            headers=auth_headers,
        )
        assert status == 200
        preview = json.loads(raw.decode("utf-8"))
        assert preview["ok"] is True
        assert "Invoke-Expression (hedgerow shell-hook powershell | Out-String)" in preview["diff"]
        assert not ps_profile.exists()

        status, _, raw = _raw_request(
            port,
            "POST",
            "/api/shells/apply",
            body=json.dumps({"shell": "powershell"}).encode("utf-8"),
            headers=auth_headers,
        )
        assert status == 200
        applied = json.loads(raw.decode("utf-8"))
        assert applied["ok"] is True
        assert ps_profile.is_file()
        assert "Invoke-Expression (hedgerow shell-hook powershell | Out-String)" in (
            ps_profile.read_text(encoding="utf-8")
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
