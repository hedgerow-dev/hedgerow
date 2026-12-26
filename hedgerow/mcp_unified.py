"""Unified pure-stdlib JSON-RPC 2.0 stdio MCP server for Hedgerow.

Exposes Buckthorn's 5 package/config tools, Hayward's model scanning tools
(`scan_model_path` and `check_weight_values`), and `hedgerow_audit` without
requiring the optional `mcp` SDK.
"""

from __future__ import annotations

import io
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, BinaryIO, TextIO

from buckthorn import mcp_server as bkt_mcp_server
from hayward import mcp_server as hayward_mcp_server

from hedgerow import __version__
from hedgerow.audit import AuditError, audit_repo
from hedgerow.config import FAIL_ON_CHOICES, ConfigError, load_config

MAX_LINE_BYTES = 1024 * 1024
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
_SUPPORTED_PROTOCOL_VERSIONS = frozenset({"2024-11-05", "2025-03-26", "2025-06-18"})

ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_INTERNAL = -32603

_READ_ONLY_LOCAL = {"readOnlyHint": True, "openWorldHint": False}
_READ_ONLY_NETWORK = {"readOnlyHint": True, "openWorldHint": True}

_UNIFIED_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "scan_path",
        "description": (
            "Check a package file (.whl, .tar.gz, .tgz, .nupkg, .vsix), folder of them, "
            "or a Hugging Face model folder without installing or running it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Local file or folder path to scan.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_LOCAL,
    },
    {
        "name": "check_release",
        "description": (
            "Check a PyPI, npm, or NuGet release before installing it. Fetches from the "
            "official registry, checks hashes where available, and scans without installing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Package name."},
                "version": {"type": "string", "description": "Release version."},
                "ecosystem": {
                    "type": "string",
                    "enum": ["pypi", "npm", "nuget"],
                    "default": "pypi",
                    "description": "Package ecosystem (pypi, npm, or nuget).",
                },
            },
            "required": ["name", "version"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_NETWORK,
    },
    {
        "name": "diff_releases",
        "description": (
            "Report only new findings added between two artifacts or package specs "
            "(name==version, npm:name@version, nuget:Id==version)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "old": {"type": "string", "description": "Baseline artifact or package spec."},
                "new": {"type": "string", "description": "Target artifact or package spec."},
            },
            "required": ["old", "new"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_NETWORK,
    },
    {
        "name": "check_hf_repo",
        "description": (
            "Fetch and scan the remote Python code a Hugging Face model repo runs at load "
            "with trust_remote_code=True (org/name or org/name@commit)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {
                    "type": "string",
                    "description": "Hugging Face repo id (org/name or org/name@commit).",
                },
            },
            "required": ["repo"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_NETWORK,
    },
    {
        "name": "check_mcp_config",
        "description": (
            "Check an MCP config (file text of .mcp.json, mcp.json, or "
            "claude_desktop_config.json) before an agent loads it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "contents": {
                    "type": "string",
                    "description": "Raw JSON text of the MCP config file.",
                },
            },
            "required": ["contents"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_NETWORK,
    },
    {
        "name": "scan_model_path",
        "description": (
            "Scan a model file or directory for unsafe content without loading it. "
            "Set check_weight_values to also scan SafeTensors weights for MFV-ST-007."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Model file or directory path to scan.",
                },
                "fail_on": {
                    "type": "string",
                    "enum": list(FAIL_ON_CHOICES),
                    "default": "high",
                    "description": "Severity threshold for blocked verdict.",
                },
                "check_weight_values": {
                    "type": "boolean",
                    "default": False,
                    "description": "Also scan BF16/F32 SafeTensors weights (slower).",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_LOCAL,
    },
    {
        "name": "check_weight_values",
        "description": (
            "Scan a SafeTensors model file or directory including full BF16/F32 weight "
            "value inspection (MFV-ST-007) without loading the model."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Model file or directory path to inspect.",
                },
                "fail_on": {
                    "type": "string",
                    "enum": list(FAIL_ON_CHOICES),
                    "default": "high",
                    "description": "Severity threshold for blocked verdict.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_LOCAL,
    },
    {
        "name": "hedgerow_audit",
        "description": (
            "Run a unified Hedgerow repository audit combining Hayward model scans "
            "with Buckthorn lockfile and MCP config checks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Repository directory path to audit.",
                },
                "offline": {
                    "type": "boolean",
                    "default": False,
                    "description": "Skip network checks for lockfiles and MCP configs.",
                },
                "no_config": {
                    "type": "boolean",
                    "default": False,
                    "description": "Ignore user XDG hedgerow config and default allowlist.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_NETWORK,
    },
)


def list_unified_tools() -> list[dict[str, Any]]:
    """Return deep copies of the MCP tool definitions exposed by Hedgerow."""
    return json.loads(json.dumps(list(_UNIFIED_TOOLS)))


def _check_allowed_keys(arguments: dict[str, Any], allowed: frozenset[str]) -> None:
    extra = sorted(set(arguments) - allowed)
    if extra:
        raise ValueError(f"unexpected argument(s): {', '.join(extra)}")


def _require_str(arguments: dict[str, Any], key: str, *, allow_empty: bool = False) -> str:
    if key not in arguments:
        raise ValueError(f"missing required argument: {key}")
    val = arguments[key]
    if not isinstance(val, str):
        raise ValueError(f"argument {key!r} must be a string")
    if "\x00" in val:
        raise ValueError(f"argument {key!r} must not contain NUL bytes")
    if not allow_empty and not val.strip():
        raise ValueError(f"argument {key!r} must not be empty")
    return val


def _require_safe_path_str(arguments: dict[str, Any], key: str, *, root: Path | None = None) -> str:
    raw = _require_str(arguments, key)
    target = Path(raw).expanduser()
    if target.is_symlink():
        raise ValueError(f"refusing symlink path for argument {key!r}")
    abs_target = Path(os.path.abspath(str(target)))
    mac_aliases = frozenset({Path("/var"), Path("/tmp"), Path("/etc")})  # noqa: S108
    for parent in abs_target.parents:
        if parent in mac_aliases:
            continue
        if parent.is_symlink():
            raise ValueError(f"refusing symlink ancestor for argument {key!r}")
    if root is not None:
        resolved_root = Path(os.path.realpath(str(root)))
        resolved_target = Path(os.path.realpath(str(abs_target)))
        try:
            resolved_target.relative_to(resolved_root)
        except ValueError as exc:
            raise ValueError(f"path for argument {key!r} is outside allowed root") from exc
    return raw


def _optional_str(arguments: dict[str, Any], key: str, default: str) -> str:
    if key not in arguments:
        return default
    val = arguments[key]
    if not isinstance(val, str):
        raise ValueError(f"argument {key!r} must be a string")
    if "\x00" in val:
        raise ValueError(f"argument {key!r} must not contain NUL bytes")
    return val


def _optional_bool(arguments: dict[str, Any], key: str, default: bool) -> bool:
    if key not in arguments:
        return default
    val = arguments[key]
    if not isinstance(val, bool):
        raise ValueError(f"argument {key!r} must be a boolean")
    return val


def _call_scan_path(arguments: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(arguments, frozenset({"path"}))
    return bkt_mcp_server.scan_path(_require_safe_path_str(arguments, "path"))


def _call_check_release(arguments: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(arguments, frozenset({"name", "version", "ecosystem"}))
    return bkt_mcp_server.check_release(
        _require_str(arguments, "name"),
        _require_str(arguments, "version"),
        ecosystem=_optional_str(arguments, "ecosystem", "pypi"),
    )


def _call_diff_releases(arguments: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(arguments, frozenset({"old", "new"}))
    old_val = _require_str(arguments, "old")
    new_val = _require_str(arguments, "new")
    for label, candidate in (("old", old_val), ("new", new_val)):
        p = Path(candidate).expanduser()
        if p.is_symlink():
            raise ValueError(f"refusing symlink path for argument {label!r}")
    return bkt_mcp_server.diff_releases(old_val, new_val)


def _call_check_hf_repo(arguments: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(arguments, frozenset({"repo"}))
    return bkt_mcp_server.check_hf_repo(_require_str(arguments, "repo"))


def _call_check_mcp_config(arguments: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(arguments, frozenset({"contents"}))
    return bkt_mcp_server.check_mcp_config(_require_str(arguments, "contents", allow_empty=True))


def _call_scan_model_path(arguments: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(arguments, frozenset({"path", "fail_on", "check_weight_values"}))
    return hayward_mcp_server.scan_path(
        _require_safe_path_str(arguments, "path"),
        fail_on=_optional_str(arguments, "fail_on", "high"),
        check_weight_values=_optional_bool(arguments, "check_weight_values", False),
    )


def _call_check_weight_values(arguments: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(arguments, frozenset({"path", "fail_on"}))
    return hayward_mcp_server.scan_path(
        _require_safe_path_str(arguments, "path"),
        fail_on=_optional_str(arguments, "fail_on", "high"),
        check_weight_values=True,
    )


def _call_hedgerow_audit(arguments: dict[str, Any]) -> dict[str, Any]:
    _check_allowed_keys(arguments, frozenset({"path", "offline", "no_config"}))
    target = Path(_require_safe_path_str(arguments, "path"))
    offline = _optional_bool(arguments, "offline", False)
    if _optional_bool(arguments, "no_config", False):
        raise ValueError("no_config override is not permitted over MCP")
    cfg = load_config(no_config=False)
    exit_code, report = audit_repo(target, cfg, offline=offline)
    return {"exit_code": exit_code, "report": report}


_TOOL_HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "scan_path": _call_scan_path,
    "check_release": _call_check_release,
    "diff_releases": _call_diff_releases,
    "check_hf_repo": _call_check_hf_repo,
    "check_mcp_config": _call_check_mcp_config,
    "scan_model_path": _call_scan_model_path,
    "check_weight_values": _call_check_weight_values,
    "hedgerow_audit": _call_hedgerow_audit,
}


def dispatch_tool_call(
    name: str, arguments: dict[str, Any], *, root: Path | None = None
) -> dict[str, Any]:
    """Execute one unified MCP tool call and return an MCP CallToolResult dict.

    Raises KeyError if `name` is not a registered tool. Validation and runtime
    errors are returned with `isError: True`.
    """
    handler = _TOOL_HANDLERS.get(name)
    if handler is None:
        raise KeyError(name)
    if not isinstance(arguments, dict):
        return {
            "content": [{"type": "text", "text": "tool arguments must be an object"}],
            "isError": True,
        }
    try:
        if root is not None and name in (
            "scan_path",
            "scan_model_path",
            "check_weight_values",
            "hedgerow_audit",
        ):
            _require_safe_path_str(arguments, "path", root=root)
        payload = handler(arguments)
    except (AuditError, ConfigError, OSError, ValueError) as exc:
        return {
            "content": [{"type": "text", "text": str(exc)}],
            "isError": True,
        }
    except Exception as exc:
        return {
            "content": [{"type": "text", "text": f"internal error: {type(exc).__name__}"}],
            "isError": True,
        }
    serialized = json.dumps(payload)
    if len(serialized.encode("utf-8")) > MAX_LINE_BYTES:
        return {
            "content": [
                {
                    "type": "text",
                    "text": f"tool response exceeds maximum size of {MAX_LINE_BYTES} bytes",
                }
            ],
            "isError": True,
        }
    return {
        "content": [{"type": "text", "text": serialized}],
        "isError": False,
    }


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": result,
    }


def _valid_id(raw: Any) -> bool:
    return isinstance(raw, (str, int)) and not isinstance(raw, bool)


def _handle_request(msg: Any, *, root: Path | None = None) -> dict[str, Any] | None:
    if not isinstance(msg, dict):
        return _jsonrpc_error(None, ERR_INVALID_REQUEST, "request must be a JSON object")

    has_id = "id" in msg
    req_id = msg.get("id")
    if has_id and not _valid_id(req_id):
        return _jsonrpc_error(None, ERR_INVALID_REQUEST, "invalid request id")

    if msg.get("jsonrpc") != "2.0":
        return (
            _jsonrpc_error(req_id, ERR_INVALID_REQUEST, "jsonrpc must be '2.0'") if has_id else None
        )

    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return (
            _jsonrpc_error(req_id, ERR_INVALID_REQUEST, "method must be a non-empty string")
            if has_id
            else None
        )

    params = msg.get("params")
    if params is not None and not isinstance(params, dict):
        return (
            _jsonrpc_error(req_id, ERR_INVALID_PARAMS, "params must be an object")
            if has_id
            else None
        )
    params_obj: dict[str, Any] = params if isinstance(params, dict) else {}

    # Notifications have no id and never receive a response.
    if not has_id:
        return None

    if method == "initialize":
        requested = params_obj.get("protocolVersion")
        proto = (
            requested
            if isinstance(requested, str) and requested in _SUPPORTED_PROTOCOL_VERSIONS
            else DEFAULT_PROTOCOL_VERSION
        )
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "hedgerow", "version": __version__},
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": list_unified_tools()})

    if method == "tools/call":
        name = params_obj.get("name")
        if not isinstance(name, str) or not name:
            return _jsonrpc_error(
                req_id, ERR_INVALID_PARAMS, "tools/call requires a non-empty tool name"
            )
        raw_args = params_obj.get("arguments", {})
        if not isinstance(raw_args, dict):
            return _jsonrpc_error(
                req_id, ERR_INVALID_PARAMS, "tools/call arguments must be an object"
            )
        try:
            result = dispatch_tool_call(name, raw_args, root=root)
        except KeyError:
            return _jsonrpc_error(req_id, ERR_INVALID_PARAMS, f"unknown tool: {name}")
        return _jsonrpc_result(req_id, result)

    return _jsonrpc_error(req_id, ERR_METHOD_NOT_FOUND, f"method not found: {method}")


def _read_bounded_line(stream: BinaryIO | TextIO, max_bytes: int) -> tuple[bytes | None, bool]:
    """Read one newline-terminated line up to `max_bytes` UTF-8 payload bytes.

    Returns `(line_bytes, oversized)`. Returns `(None, False)` on clean EOF.
    If the line exceeds `max_bytes`, drains through the next newline without
    buffering the full oversized line in memory.
    """
    is_text = isinstance(stream, io.TextIOBase)
    if not is_text:
        chunk = stream.readline(max_bytes + 1)
        if not chunk:
            return None, False
        if not chunk.endswith(b"\n"):
            if len(chunk) > max_bytes:
                while True:
                    extra = stream.readline(max_bytes)
                    if not extra or extra.endswith(b"\n"):
                        break
                return b"", True
            return chunk, False
        payload = chunk.rstrip(b"\r\n")
        if len(payload) > max_bytes:
            return b"", True
        return payload, False

    parts: list[bytes] = []
    total_bytes = 0
    saw_any = False
    while True:
        remaining = max_bytes - total_bytes
        read_limit = min(4096, max(1, remaining + 1))
        text_chunk = stream.readline(read_limit)
        if not text_chunk:
            break
        saw_any = True
        encoded = text_chunk.encode("utf-8")
        if encoded.endswith(b"\n"):
            payload = encoded.rstrip(b"\r\n")
            if total_bytes + len(payload) > max_bytes:
                return b"", True
            parts.append(payload)
            return b"".join(parts), False
        total_bytes += len(encoded)
        if total_bytes > max_bytes:
            while True:
                extra = stream.readline(4096)
                if not extra or extra.endswith("\n"):
                    break
            return b"", True
        parts.append(encoded)
    if not saw_any:
        return None, False
    return b"".join(parts), False


def _write_message(stream: BinaryIO | TextIO, payload: dict[str, Any]) -> None:
    line = json.dumps(payload, separators=(",", ":")) + "\n"
    if isinstance(stream, io.TextIOBase):
        stream.write(line)
    else:
        stream.write(line.encode("utf-8"))
    stream.flush()


def serve_unified_mcp(
    stdin: BinaryIO | TextIO | None = None,
    stdout: BinaryIO | TextIO | None = None,
    *,
    root: Path | None = None,
) -> int:
    """Run the unified Hedgerow MCP server over stdio JSON-RPC 2.0."""
    in_stream: BinaryIO | TextIO = stdin if stdin is not None else sys.stdin.buffer
    out_stream: BinaryIO | TextIO = stdout if stdout is not None else sys.stdout.buffer

    while True:
        raw, oversized = _read_bounded_line(in_stream, MAX_LINE_BYTES)
        if raw is None:
            return 0
        if oversized:
            _write_message(
                out_stream,
                _jsonrpc_error(
                    None,
                    ERR_INVALID_REQUEST,
                    f"message exceeds maximum size of {MAX_LINE_BYTES} bytes",
                ),
            )
            continue

        stripped = raw.strip()
        if not stripped:
            continue

        try:
            msg = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            _write_message(out_stream, _jsonrpc_error(None, ERR_PARSE, "invalid JSON"))
            continue

        try:
            response = _handle_request(msg) if root is None else _handle_request(msg, root=root)
        except Exception as exc:
            raw_id = msg.get("id") if isinstance(msg, dict) else None
            err_id = raw_id if _valid_id(raw_id) else None
            response = _jsonrpc_error(
                err_id,
                ERR_INTERNAL,
                f"internal error: {type(exc).__name__}",
            )
        if response is not None:
            _write_message(out_stream, response)
