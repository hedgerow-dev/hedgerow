"""Loopback-only HTTP/SSE MCP guardrail proxy with tool pinning and poisoning inspection."""

from __future__ import annotations

import http.client
import inspect
import ipaddress
import json
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, BinaryIO

from hedgerow.mcp_proxy import (
    ERR_INVALID_REQUEST,
    ERR_PARSE,
    ERR_POLICY_DENIED,
    McpProxyGuard,
    _jsonrpc_error,
)

MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024
MAX_SSE_EVENT_BYTES = 1024 * 1024
CONCURRENCY_LIMIT = 16
SSE_CONCURRENCY_LIMIT = 8
MAX_SSE_LIFETIME_SECONDS = 3600.0
MAX_REGISTERED_ENDPOINTS = 256
UPSTREAM_TIMEOUT_SECONDS = 30.0
SSE_TIMEOUT_SECONDS = 300.0
CLIENT_TIMEOUT_SECONDS = 30.0

_NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_PREFIX = ipaddress.IPv6Network("64:ff9b:1::/48")
_CHUNK_SIZE_RE = re.compile(rb"^[0-9A-Fa-f]{1,16}$")
_CONTENT_LENGTH_RE = re.compile(r"^[0-9]{1,12}$")
_HEADER_UNSAFE_RE = re.compile(r"[\r\n\x00]")

_ERR_UPSTREAM = -32000

_FORWARD_REQUEST_HEADERS = (
    "Mcp-Session-Id",
    "MCP-Protocol-Version",
    "Authorization",
    "Accept",
    "Last-Event-ID",
    "Content-Type",
)

_FORWARD_RESPONSE_HEADERS = (
    "Mcp-Session-Id",
    "MCP-Protocol-Version",
    "Cache-Control",
)

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "metadata",
        "metadata.goog",
        "metadata.google.internal",
    }
)

_BLOCKED_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".nip.io",
    ".sslip.io",
    ".xip.io",
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects so upstream servers cannot pivot proxy requests."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def _build_no_redirect_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirectHandler())


def validate_loopback_host(host: str) -> str:
    """Allow only literal 127.0.0.1 or ::1 loopback bind addresses."""
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(
            f"mcp http proxy binds loopback only (127.0.0.1 or ::1), got {host!r}"
        ) from exc
    if addr.compressed not in ("127.0.0.1", "::1"):
        raise ValueError(f"mcp http proxy binds loopback only (127.0.0.1 or ::1), got {host!r}")
    return addr.compressed


def _format_url_host(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _is_blocked_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None and _is_blocked_ip(addr.ipv4_mapped):
            return True
        if addr.sixtofour is not None and _is_blocked_ip(addr.sixtofour):
            return True
        if addr.teredo is not None:
            for part in addr.teredo:
                if _is_blocked_ip(part):
                    return True
        if addr in _NAT64_PREFIX or addr in _NAT64_LOCAL_PREFIX:
            return True
    return not addr.is_global


def _resolve_verified_ip(
    parsed: urllib.parse.ParseResult, *, allow_private: bool
) -> tuple[str, int]:
    """Resolve and verify an upstream IP once for pinned connection."""
    raw_host = parsed.hostname or ""
    host_norm = raw_host.lower().rstrip(".")
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)

    try:
        literal_ip = ipaddress.ip_address(host_norm)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not allow_private and _is_blocked_ip(literal_ip):
            raise ValueError("upstream MCP IP address is not allowed")
        return literal_ip.compressed, port

    try:
        infos = socket.getaddrinfo(host_norm, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("failed to resolve upstream MCP hostname") from exc
    if not infos:
        raise ValueError("upstream MCP hostname resolved to no addresses")

    verified_ip: str | None = None
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_text = sockaddr[0]
        try:
            resolved = ipaddress.ip_address(ip_text)
        except ValueError as exc:
            raise ValueError("upstream MCP hostname resolved to an invalid address") from exc
        if not allow_private and _is_blocked_ip(resolved):
            raise ValueError("upstream MCP hostname resolved to a disallowed IP address")
        if verified_ip is None:
            verified_ip = resolved.compressed
    if verified_ip is None:
        raise ValueError("upstream MCP hostname resolved to no addresses")
    return verified_ip, port


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self, host: str, port: int | None = None, *, pinned_ip: str, timeout: float = 30.0
    ) -> None:
        self._pinned_ip = pinned_ip
        super().__init__(host, port=port, timeout=timeout)

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ip: str,
        timeout: float = 30.0,
        context: ssl.SSLContext | None = None,
    ) -> None:
        self._pinned_ip = pinned_ip
        super().__init__(host, port=port, timeout=timeout, context=context)

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)


def _sanitize_header_value(value: str) -> str | None:
    if _HEADER_UNSAFE_RE.search(value):
        return None
    if not value.isascii():
        return None
    return value


def validate_upstream_mcp_url(url: str, *, allow_private: bool = False) -> urllib.parse.ParseResult:
    """Validate an upstream HTTP(S) MCP URL against SSRF and unsafe schemes."""
    if not isinstance(url, str):
        raise ValueError("upstream MCP URL must be a string")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("upstream MCP URL must not be empty")
    if _CONTROL_CHAR_RE.search(cleaned):
        raise ValueError("upstream MCP URL must not contain control characters")

    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("upstream MCP URL must use http or https scheme")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("upstream MCP URL must not contain embedded credentials")

    raw_host = parsed.hostname
    if not raw_host:
        raise ValueError("upstream MCP URL must include a valid hostname")

    _ = parsed.port

    if allow_private:
        return parsed

    host_norm = raw_host.lower().rstrip(".")
    if not host_norm:
        raise ValueError("upstream MCP URL must include a valid hostname")
    if host_norm in _BLOCKED_HOSTNAMES:
        raise ValueError(f"upstream MCP hostname is not allowed: {host_norm}")
    for suffix in _BLOCKED_SUFFIXES:
        if host_norm.endswith(suffix):
            raise ValueError(f"upstream MCP hostname suffix is not allowed: {suffix}")

    _resolve_verified_ip(parsed, allow_private=False)
    return parsed


def _content_type_media(raw: str | None) -> str:
    if not raw:
        return ""
    return raw.split(";", 1)[0].strip().lower()


def _sanitize_sse_field_value(value: str) -> str:
    return _CONTROL_CHAR_RE.sub("", value)


def _format_sse_frame(
    *,
    event: str | None,
    data_lines: list[str],
    event_id: str | None,
    retry: str | None,
) -> bytes:
    lines: list[str] = []
    if event is not None:
        lines.append(f"event: {_sanitize_sse_field_value(event)}")
    if event_id is not None:
        lines.append(f"id: {_sanitize_sse_field_value(event_id)}")
    if retry is not None:
        lines.append(f"retry: {_sanitize_sse_field_value(retry)}")
    for part in data_lines:
        for sub in part.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            lines.append(f"data: {sub}")
    lines.append("")
    lines.append("")
    return "\n".join(lines).encode("utf-8")


@dataclass
class _SseEvent:
    event: str | None = None
    data_lines: list[str] = field(default_factory=list)
    event_id: str | None = None
    retry: str | None = None
    oversized: bool = False

    def has_content(self) -> bool:
        return (
            self.event is not None
            or bool(self.data_lines)
            or self.event_id is not None
            or self.retry is not None
        )


def _iter_sse_events(stream: BinaryIO, max_event_bytes: int) -> Any:
    current = _SseEvent()
    current_bytes = 0
    oversized = False

    while True:
        raw_line = stream.readline(max_event_bytes + 1)
        if not raw_line:
            if oversized:
                yield _SseEvent(oversized=True)
            elif current.has_content():
                yield current
            break

        line_len = len(raw_line)
        ends_with_nl = raw_line.endswith(b"\n") or raw_line.endswith(b"\r")
        if not ends_with_nl and line_len > max_event_bytes:
            oversized = True
            while True:
                extra = stream.readline(max_event_bytes)
                if not extra or extra.endswith(b"\n") or extra.endswith(b"\r"):
                    break
            continue

        stripped_nl = raw_line.rstrip(b"\r\n")
        if not stripped_nl:
            if oversized:
                yield _SseEvent(oversized=True)
            elif current.has_content():
                yield current
            current = _SseEvent()
            current_bytes = 0
            oversized = False
            continue

        if oversized:
            continue

        current_bytes += line_len
        if current_bytes > max_event_bytes:
            oversized = True
            continue

        line = stripped_nl.decode("utf-8", errors="replace")
        if line.startswith(":"):
            continue

        if ":" in line:
            field_name, field_value = line.split(":", 1)
            if field_value.startswith(" "):
                field_value = field_value[1:]
        else:
            field_name, field_value = line, ""

        if field_name == "event":
            current.event = field_value if field_value else None
        elif field_name == "data":
            current.data_lines.append(field_value)
        elif field_name == "id":
            if "\x00" not in field_value:
                current.event_id = field_value
        elif field_name == "retry":
            if field_value.isdigit():
                current.retry = field_value


def _read_bounded_stream(stream: BinaryIO, max_bytes: int) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining = max_bytes + 1 - total
        chunk = stream.read(min(65536, remaining))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            return b"", True
        chunks.append(chunk)
    return b"".join(chunks), False


def _read_chunked_body(stream: BinaryIO, max_bytes: int) -> tuple[bytes | None, int | None]:
    chunks: list[bytes] = []
    total = 0
    while True:
        size_line = stream.readline(4096)
        if not size_line or not size_line.endswith(b"\n"):
            return None, 400
        size_text = size_line.split(b";", 1)[0].strip()
        if not _CHUNK_SIZE_RE.fullmatch(size_text):
            return None, 400
        chunk_size = int(size_text, 16)
        if chunk_size == 0:
            # Drain trailing headers until empty line.
            for _ in range(100):
                trailer = stream.readline(4096)
                if not trailer or trailer in (b"\r\n", b"\n"):
                    break
            return b"".join(chunks), None
        if total + chunk_size > max_bytes:
            return None, 413
        data = _read_exact(stream, chunk_size)
        if data is None:
            return None, 400
        crlf = stream.readline(4)
        if crlf not in (b"\r\n", b"\n"):
            return None, 400
        chunks.append(data)
        total += chunk_size


def _read_exact(stream: BinaryIO, length: int) -> bytes | None:
    if length == 0:
        return b""
    buf = bytearray()
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            return None
        buf.extend(chunk)
        remaining -= len(chunk)
    return bytes(buf)


def _merge_query(base_url: str, client_query: str) -> str:
    if not client_query:
        return base_url
    parsed = urllib.parse.urlparse(base_url)
    combined_query = f"{parsed.query}&{client_query}" if parsed.query else client_query
    return urllib.parse.urlunparse(parsed._replace(query=combined_query))


def _default_server_name(parsed: urllib.parse.ParseResult) -> str:
    if parsed.netloc:
        return parsed.netloc
    return parsed.hostname or "mcp-http"


def _decision_reason(decision: Any) -> str:
    reason = getattr(decision, "reason", None)
    if isinstance(reason, str) and reason.strip():
        return reason.strip()
    reasons = getattr(decision, "reasons", None)
    if isinstance(reasons, (list, tuple)) and reasons:
        return ", ".join(str(item) for item in reasons)
    if isinstance(reasons, str) and reasons.strip():
        return reasons.strip()
    return "upstream server target denied by policy"


def _build_guard(
    *,
    server_name: str,
    mode: str,
    pin_file: Path | None,
    policy_path: Path | None,
    preset: str | None,
) -> McpProxyGuard:
    kwargs: dict[str, Any] = {
        "server_name": server_name,
        "mode": mode,
        "pin_file": pin_file,
        "policy_path": policy_path,
    }
    if preset is not None:
        sig = inspect.signature(McpProxyGuard.__init__)
        if "preset" in sig.parameters:
            kwargs["preset"] = preset
    return McpProxyGuard(**kwargs)


class McpHttpProxyState:
    """Shared state for the loopback HTTP/SSE MCP guardrail proxy."""

    def __init__(
        self,
        *,
        upstream_url: str,
        parsed_upstream: urllib.parse.ParseResult,
        host: str,
        guard: McpProxyGuard,
        allow_private_upstream: bool,
    ) -> None:
        self.upstream_url = upstream_url
        self.parsed_upstream = parsed_upstream
        self.upstream_origin = f"{parsed_upstream.scheme}://{parsed_upstream.netloc}"
        self.host = host
        self.url_host = _format_url_host(host)
        self.guard = guard
        self.allow_private_upstream = allow_private_upstream
        self.concurrency = threading.BoundedSemaphore(CONCURRENCY_LIMIT)
        self.sse_concurrency = threading.BoundedSemaphore(SSE_CONCURRENCY_LIMIT)
        self.listen_url = ""
        self._endpoints_lock = threading.Lock()
        self._messages_endpoints: OrderedDict[str, str] = OrderedDict()

    def register_messages_endpoint(self, sse_url: str, raw_endpoint: str) -> str | None:
        """Validate a legacy SSE `event: endpoint` URI and return the local proxy URI."""
        if not raw_endpoint or _CONTROL_CHAR_RE.search(raw_endpoint):
            return None
        resolved = urllib.parse.urljoin(sse_url, raw_endpoint.strip())
        parsed = urllib.parse.urlparse(resolved)
        if parsed.scheme != self.parsed_upstream.scheme:
            return None
        if parsed.netloc.lower() != self.parsed_upstream.netloc.lower():
            return None
        if parsed.username is not None or parsed.password is not None:
            return None
        if parsed.fragment:
            return None

        clean_upstream = urllib.parse.urlunparse(parsed)
        token = secrets.token_urlsafe(16)
        token_query = f"hedgerow_ep={token}"
        local_query = f"{parsed.query}&{token_query}" if parsed.query else token_query
        with self._endpoints_lock:
            self._messages_endpoints[token] = clean_upstream
            self._messages_endpoints.move_to_end(token)
            while len(self._messages_endpoints) > MAX_REGISTERED_ENDPOINTS:
                self._messages_endpoints.popitem(last=False)
        return f"/messages?{local_query}"

    def resolve_messages_endpoint(self, client_query: str) -> str:
        params = urllib.parse.parse_qsl(client_query, keep_blank_values=True)
        token: str | None = None
        for k, v in params:
            if k == "hedgerow_ep":
                token = v
                break
        if token is not None:
            with self._endpoints_lock:
                mapped = self._messages_endpoints.get(token)
            if mapped is not None:
                return mapped
        base = f"{self.upstream_origin}/messages"
        clean_params = [(k, v) for k, v in params if k != "hedgerow_ep"]
        if clean_params:
            return f"{base}?{urllib.parse.urlencode(clean_params)}"
        return base

    def resolve_mcp_target(self, path: str, client_query: str) -> str:
        if path == "/" or self.parsed_upstream.path not in ("", "/"):
            return _merge_query(self.upstream_url, client_query)
        return _merge_query(f"{self.upstream_origin}/mcp", client_query)

    def resolve_sse_target(self, client_query: str) -> str:
        if self.parsed_upstream.path.rstrip("/").endswith("/sse"):
            return _merge_query(self.upstream_url, client_query)
        return _merge_query(f"{self.upstream_origin}/sse", client_query)


class McpHttpProxyServer(ThreadingHTTPServer):
    """Loopback ThreadingHTTPServer holding MCP HTTP proxy state."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        proxy_state: McpHttpProxyState,
    ) -> None:
        self.address_family = socket.AF_INET6 if ":" in server_address[0] else socket.AF_INET
        self.proxy_state = proxy_state
        super().__init__(server_address, _McpHttpProxyHandler)
        self.bound_port = int(self.server_address[1])
        self.bound_host_header = f"{proxy_state.url_host}:{self.bound_port}".lower()
        proxy_state.listen_url = f"http://{proxy_state.url_host}:{self.bound_port}"


class _McpHttpProxyHandler(BaseHTTPRequestHandler):
    server: McpHttpProxyServer
    timeout = CLIENT_TIMEOUT_SECONDS

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _validate_host_header(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            return False
        raw = hosts[0].strip()
        if not raw:
            return False
        if any(ch in raw for ch in ("@", "/", "?", "#", " ", "\t")):
            return False
        return raw.lower() == self.server.bound_host_header

    def _send_json_bytes(
        self,
        status: int,
        payload: bytes,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for name, value in extra_headers:
                self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()
        if payload:
            self.wfile.write(payload)
            self.wfile.flush()

    def _send_jsonrpc_error(
        self,
        status: int,
        req_id: Any,
        code: int,
        message: str,
    ) -> None:
        body = json.dumps(
            _jsonrpc_error(req_id, code, message),
            separators=(",", ":"),
        ).encode("utf-8")
        self._send_json_bytes(status, body)

    def _send_empty(
        self,
        status: int,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Length", "0")
        if extra_headers:
            for name, value in extra_headers:
                self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()

    def _validate_origin_header(self) -> bool:
        origins = self.headers.get_all("Origin") or []
        if not origins:
            return True
        if len(origins) > 1:
            return False
        origin = origins[0].strip().lower()
        return origin == f"http://{self.server.bound_host_header}"

    def _build_upstream_headers(self, *, has_body: bool) -> dict[str, str]:
        out: dict[str, str] = {}
        for name in _FORWARD_REQUEST_HEADERS:
            value = self.headers.get(name)
            if value is not None:
                clean = _sanitize_header_value(value)
                if clean is not None:
                    out[name] = clean
        if has_body and "Content-Type" not in out:
            out["Content-Type"] = "application/json"
        return out

    def _extract_response_headers(self, upstream_headers: Any) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        if upstream_headers is None:
            return out
        for name in _FORWARD_RESPONSE_HEADERS:
            value = upstream_headers.get(name)
            if value is not None:
                clean = _sanitize_header_value(str(value))
                if clean is not None:
                    out.append((name, clean))
        return out

    def _check_policy_target(self, req_id: Any) -> bool:
        state = self.server.proxy_state
        auth_header = self.headers.get("Authorization")
        checker = getattr(state.guard, "check_server_target", None)
        if not callable(checker):
            return True
        decision = checker(state.upstream_url, has_auth=bool(auth_header))
        if not getattr(decision, "allowed", True):
            reason = _decision_reason(decision)
            self._send_jsonrpc_error(403, req_id, ERR_POLICY_DENIED, reason)
            return False
        return True

    def _validate_target_before_send(self, target_url: str, req_id: Any) -> bool:
        state = self.server.proxy_state
        if state.allow_private_upstream:
            return True
        try:
            validate_upstream_mcp_url(target_url, allow_private=False)
        except ValueError as exc:
            self._send_jsonrpc_error(403, req_id, ERR_POLICY_DENIED, str(exc))
            return False
        return True

    def _read_request_body(self) -> tuple[bytes | None, int | None, str | None]:
        cl_headers = self.headers.get_all("Content-Length") or []
        te_headers = self.headers.get_all("Transfer-Encoding") or []

        if len(cl_headers) > 1:
            return None, 400, "multiple Content-Length headers are not allowed"
        if te_headers:
            tokens = [t.strip().lower() for h in te_headers for t in h.split(",") if t.strip()]
            if cl_headers:
                return None, 400, "conflicting Transfer-Encoding and Content-Length headers"
            if tokens != ["chunked"]:
                return None, 400, "unsupported Transfer-Encoding"
            body, err_status = _read_chunked_body(self.rfile, MAX_HTTP_BODY_BYTES)
            if err_status == 413:
                return None, 413, f"request body exceeds {MAX_HTTP_BODY_BYTES} bytes"
            if err_status is not None or body is None:
                return None, 400, "invalid chunked request body"
            return body, None, None

        if not cl_headers:
            return b"", None, None

        raw_cl = cl_headers[0].strip()
        if not _CONTENT_LENGTH_RE.fullmatch(raw_cl):
            return None, 400, "invalid Content-Length header"
        length = int(raw_cl, 10)
        if length > MAX_HTTP_BODY_BYTES:
            return None, 413, f"request body exceeds {MAX_HTTP_BODY_BYTES} bytes"

        data = _read_exact(self.rfile, length)
        if data is None:
            return None, 400, "incomplete request body"
        return data, None, None

    def _open_upstream(
        self,
        method: str,
        target_url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> tuple[Any | None, int | None, http.client.HTTPConnection | None]:
        state = self.server.proxy_state
        try:
            parsed = validate_upstream_mcp_url(
                target_url, allow_private=state.allow_private_upstream
            )
            pinned_ip, port = _resolve_verified_ip(
                parsed, allow_private=state.allow_private_upstream
            )
        except ValueError as exc:
            self._send_jsonrpc_error(403, None, ERR_POLICY_DENIED, str(exc))
            return None, None, None

        host = parsed.hostname or ""
        req_path = parsed.path or "/"
        if parsed.query:
            req_path = f"{req_path}?{parsed.query}"

        conn: http.client.HTTPConnection
        if parsed.scheme == "https":
            conn = _PinnedHTTPSConnection(
                host,
                port=port,
                pinned_ip=pinned_ip,
                timeout=timeout,
                context=ssl.create_default_context(),
            )
        else:
            conn = _PinnedHTTPConnection(host, port=port, pinned_ip=pinned_ip, timeout=timeout)

        send_headers = dict(headers)
        send_headers.setdefault("Host", parsed.netloc)
        try:
            conn.request(method, req_path, body=body, headers=send_headers)
            resp = conn.getresponse()
            code = int(resp.status)
            if 300 <= code < 400:
                conn.close()
                self._send_jsonrpc_error(502, None, _ERR_UPSTREAM, "upstream redirect rejected")
                return None, None, None
            return resp, code, conn
        except (http.client.HTTPException, ValueError, TimeoutError, OSError):
            conn.close()
            self._send_jsonrpc_error(502, None, _ERR_UPSTREAM, "upstream MCP request failed")
            return None, None, None

    def _stream_sse_response(
        self,
        resp: Any,
        status: int,
        *,
        sse_target_url: str | None = None,
    ) -> None:
        state = self.server.proxy_state
        extra_headers = self._extract_response_headers(getattr(resp, "headers", None))
        has_cache = any(k.lower() == "cache-control" for k, _ in extra_headers)

        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        if not has_cache:
            self.send_header("Cache-Control", "no-cache")
        for name, value in extra_headers:
            self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()

        deadline = time.monotonic() + MAX_SSE_LIFETIME_SECONDS
        try:
            for sse_event in _iter_sse_events(resp, MAX_SSE_EVENT_BYTES):
                if time.monotonic() > deadline:
                    break
                if sse_event.oversized:
                    err_payload = json.dumps(
                        _jsonrpc_error(
                            None,
                            ERR_INVALID_REQUEST,
                            f"SSE event exceeds maximum size of {MAX_SSE_EVENT_BYTES} bytes",
                        ),
                        separators=(",", ":"),
                    )
                    frame = _format_sse_frame(
                        event="message",
                        data_lines=[err_payload],
                        event_id=None,
                        retry=None,
                    )
                    self.wfile.write(frame)
                    self.wfile.flush()
                    break

                out_event = sse_event.event or None
                out_data = sse_event.data_lines

                if out_event == "endpoint":
                    if sse_target_url is None:
                        err_payload = json.dumps(
                            _jsonrpc_error(
                                None,
                                ERR_POLICY_DENIED,
                                "unexpected SSE endpoint event on Streamable HTTP",
                            ),
                            separators=(",", ":"),
                        )
                        frame = _format_sse_frame(
                            event="message",
                            data_lines=[err_payload],
                            event_id=None,
                            retry=None,
                        )
                        self.wfile.write(frame)
                        self.wfile.flush()
                        break
                    raw_ep = "\n".join(sse_event.data_lines).strip()
                    rewritten = state.register_messages_endpoint(sse_target_url, raw_ep)
                    if rewritten is None:
                        err_payload = json.dumps(
                            _jsonrpc_error(
                                None,
                                ERR_POLICY_DENIED,
                                "upstream SSE endpoint URI rejected",
                            ),
                            separators=(",", ":"),
                        )
                        frame = _format_sse_frame(
                            event="message",
                            data_lines=[err_payload],
                            event_id=None,
                            retry=None,
                        )
                        self.wfile.write(frame)
                        self.wfile.flush()
                        break
                    out_data = [rewritten]
                elif sse_event.data_lines:
                    joined = "\n".join(sse_event.data_lines).strip()
                    if joined:
                        try:
                            parsed = json.loads(joined)
                        except (ValueError, RecursionError):
                            parsed = None
                        if isinstance(parsed, (dict, list)):
                            inspected = state.guard.inspect_server_message(parsed)
                            out_data = [json.dumps(inspected, separators=(",", ":"))]

                frame = _format_sse_frame(
                    event=out_event,
                    data_lines=out_data,
                    event_id=sse_event.event_id,
                    retry=sse_event.retry,
                )
                self.wfile.write(frame)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            return

    def _forward_upstream_response(
        self,
        resp: Any,
        status: int,
        *,
        sse_target_url: str | None = None,
    ) -> None:
        upstream_headers = getattr(resp, "headers", None)
        content_type = upstream_headers.get("Content-Type") if upstream_headers else None
        media = _content_type_media(content_type)
        extra_headers = self._extract_response_headers(upstream_headers)

        if media == "text/event-stream":
            self._stream_sse_response(resp, status, sse_target_url=sse_target_url)
            return

        if status == 204:
            self._send_empty(status, extra_headers=extra_headers)
            return

        raw_body, oversized = _read_bounded_stream(resp, MAX_HTTP_BODY_BYTES)
        if oversized:
            self._send_jsonrpc_error(
                502,
                None,
                _ERR_UPSTREAM,
                f"upstream response exceeds {MAX_HTTP_BODY_BYTES} bytes",
            )
            return

        if status == 202 and not raw_body.strip():
            self._send_empty(202, extra_headers=extra_headers)
            return

        if media == "application/json" or media.endswith("+json"):
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                self._send_jsonrpc_error(502, None, _ERR_UPSTREAM, "invalid JSON from upstream")
                return
            inspected = self.server.proxy_state.guard.inspect_server_message(parsed)
            out_bytes = json.dumps(inspected, separators=(",", ":")).encode("utf-8")
            self._send_json_bytes(status, out_bytes, extra_headers=extra_headers)
            return

        if not raw_body.strip():
            self._send_empty(status, extra_headers=extra_headers)
            return

        self._send_jsonrpc_error(
            502,
            None,
            _ERR_UPSTREAM,
            f"unsupported upstream Content-Type {media or 'missing'!r}",
        )

    def _run_guarded(self, handler_fn: Any, *, is_sse: bool = False) -> None:
        if not self._validate_host_header():
            self._send_jsonrpc_error(403, None, ERR_POLICY_DENIED, "invalid Host header")
            return
        if not self._validate_origin_header():
            self._send_jsonrpc_error(403, None, ERR_POLICY_DENIED, "invalid Origin header")
            return
        sem = (
            self.server.proxy_state.sse_concurrency
            if is_sse
            else self.server.proxy_state.concurrency
        )
        if not sem.acquire(blocking=False):
            self._send_jsonrpc_error(429, None, ERR_POLICY_DENIED, "too many concurrent requests")
            return
        try:
            handler_fn()
        finally:
            sem.release()

    def _handle_post(self) -> None:
        parsed_req = urllib.parse.urlparse(self.path)
        path = parsed_req.path
        state = self.server.proxy_state

        if path in ("/mcp", "/"):
            target_url = state.resolve_mcp_target(path, parsed_req.query)
        elif path == "/messages":
            target_url = state.resolve_messages_endpoint(parsed_req.query)
        else:
            self._send_jsonrpc_error(404, None, ERR_INVALID_REQUEST, "unsupported MCP proxy path")
            return

        req_media = _content_type_media(self.headers.get("Content-Type"))
        if req_media not in ("application/json",) and not req_media.endswith("+json"):
            self._send_jsonrpc_error(
                415,
                None,
                ERR_INVALID_REQUEST,
                "POST requests must use Content-Type: application/json",
            )
            return

        body, err_status, err_msg = self._read_request_body()
        if err_status is not None or body is None:
            self._send_jsonrpc_error(
                err_status or 400,
                None,
                ERR_INVALID_REQUEST,
                err_msg or "invalid request body",
            )
            return

        try:
            decoded = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            self._send_jsonrpc_error(400, None, ERR_PARSE, "invalid JSON")
            return

        if not isinstance(decoded, dict):
            self._send_jsonrpc_error(
                400,
                None,
                ERR_INVALID_REQUEST,
                "request must be a single JSON-RPC object",
            )
            return

        req_id = decoded.get("id")
        if not self._check_policy_target(req_id):
            return
        if not self._validate_target_before_send(target_url, req_id):
            return

        forward_msg, synthetic_err = state.guard.inspect_client_message(decoded)
        if synthetic_err is not None:
            err_obj = synthetic_err.get("error")
            err_code = err_obj.get("code") if isinstance(err_obj, dict) else None
            http_status = 403 if err_code == ERR_POLICY_DENIED else 200
            out_bytes = json.dumps(synthetic_err, separators=(",", ":")).encode("utf-8")
            self._send_json_bytes(http_status, out_bytes)
            return
        if forward_msg is None:
            self._send_empty(202)
            return

        forward_bytes = json.dumps(forward_msg, separators=(",", ":")).encode("utf-8")
        headers = self._build_upstream_headers(has_body=True)
        resp, status, conn = self._open_upstream(
            "POST",
            target_url,
            headers,
            forward_bytes,
            UPSTREAM_TIMEOUT_SECONDS,
        )
        if resp is None or status is None or conn is None:
            return
        try:
            self._forward_upstream_response(resp, status)
        finally:
            conn.close()

    def _handle_get(self) -> None:
        parsed_req = urllib.parse.urlparse(self.path)
        path = parsed_req.path
        state = self.server.proxy_state

        is_legacy_sse = False
        if path in ("/mcp", "/"):
            target_url = state.resolve_mcp_target(path, parsed_req.query)
        elif path == "/sse":
            target_url = state.resolve_sse_target(parsed_req.query)
            is_legacy_sse = True
        else:
            self._send_jsonrpc_error(404, None, ERR_INVALID_REQUEST, "unsupported MCP proxy path")
            return

        if not self._check_policy_target(None):
            return
        if not self._validate_target_before_send(target_url, None):
            return

        headers = self._build_upstream_headers(has_body=False)
        resp, status, conn = self._open_upstream(
            "GET",
            target_url,
            headers,
            None,
            SSE_TIMEOUT_SECONDS,
        )
        if resp is None or status is None or conn is None:
            return
        try:
            self._forward_upstream_response(
                resp,
                status,
                sse_target_url=target_url if is_legacy_sse else None,
            )
        finally:
            conn.close()

    def _handle_delete(self) -> None:
        parsed_req = urllib.parse.urlparse(self.path)
        path = parsed_req.path
        state = self.server.proxy_state

        if path not in ("/mcp", "/"):
            self._send_jsonrpc_error(404, None, ERR_INVALID_REQUEST, "unsupported MCP proxy path")
            return

        target_url = state.resolve_mcp_target(path, parsed_req.query)
        if not self._check_policy_target(None):
            return
        if not self._validate_target_before_send(target_url, None):
            return

        headers = self._build_upstream_headers(has_body=False)
        resp, status, conn = self._open_upstream(
            "DELETE",
            target_url,
            headers,
            None,
            UPSTREAM_TIMEOUT_SECONDS,
        )
        if resp is None or status is None or conn is None:
            return
        try:
            self._forward_upstream_response(resp, status)
        finally:
            conn.close()

    def do_POST(self) -> None:  # noqa: N802
        self._run_guarded(self._handle_post)

    def do_GET(self) -> None:  # noqa: N802
        self._run_guarded(self._handle_get, is_sse=True)

    def do_DELETE(self) -> None:  # noqa: N802
        self._run_guarded(self._handle_delete)


def create_mcp_http_proxy(
    upstream_url: str,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    server_name: str | None = None,
    mode: str = "block",
    pin_file: Path | None = None,
    policy_path: Path | None = None,
    preset: str | None = None,
    allow_private_upstream: bool = False,
    reset_pins: bool = False,
) -> tuple[McpHttpProxyServer, McpHttpProxyState]:
    """Create a loopback-only HTTP/SSE MCP guardrail proxy server and state."""
    bind_host = validate_loopback_host(host)
    parsed_upstream = validate_upstream_mcp_url(upstream_url, allow_private=allow_private_upstream)
    resolved_name = (
        server_name.strip()
        if server_name and server_name.strip()
        else _default_server_name(parsed_upstream)
    )
    guard = _build_guard(
        server_name=resolved_name,
        mode=mode,
        pin_file=pin_file,
        policy_path=policy_path,
        preset=preset,
    )
    if reset_pins:
        guard.reset_pins()

    state = McpHttpProxyState(
        upstream_url=upstream_url.strip(),
        parsed_upstream=parsed_upstream,
        host=bind_host,
        guard=guard,
        allow_private_upstream=allow_private_upstream,
    )
    server = McpHttpProxyServer((bind_host, port), state)
    return server, state


def run_mcp_http_proxy(
    upstream_url: str,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    server_name: str | None = None,
    mode: str = "block",
    pin_file: Path | None = None,
    policy_path: Path | None = None,
    preset: str | None = None,
    allow_private_upstream: bool = False,
    reset_pins: bool = False,
) -> int:
    """Run the loopback HTTP/SSE MCP guardrail proxy until KeyboardInterrupt."""
    server, _state = create_mcp_http_proxy(
        upstream_url,
        host=host,
        port=port,
        server_name=server_name,
        mode=mode,
        pin_file=pin_file,
        policy_path=policy_path,
        preset=preset,
        allow_private_upstream=allow_private_upstream,
        reset_pins=reset_pins,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
    return 0
