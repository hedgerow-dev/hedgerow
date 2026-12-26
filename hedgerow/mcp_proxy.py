"""Stdio MCP guardrail proxy with tool pinning, poisoning scan, and policy enforcement."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping
from pathlib import Path
from typing import Any, BinaryIO

from hedgerow import config
from hedgerow.config import MODE_CHOICES, ConfigError
from hedgerow.mcp_policy import (
    ERR_POLICY_DENIED,
    PINFOLD_API_VERSION,
    GuardrailPolicy,
    PolicyDecision,
    SessionPolicyState,
    assert_no_symlink,
    builtin_policy,
    detect_invisible_unicode,
    load_guardrail_policy,
    normalize_for_scan,
)

__all__ = [
    "ERR_INVALID_REQUEST",
    "ERR_PARSE",
    "ERR_POLICY_DENIED",
    "ERR_TOOL_BLOCKED",
    "MAX_LINE_BYTES",
    "PINFOLD_API_VERSION",
    "GuardrailPolicy",
    "McpProxyGuard",
    "canonical_tool_hash",
    "load_guardrail_policy",
    "run_mcp_wrap",
    "scan_tool_poisoning",
]

MAX_LINE_BYTES = 1024 * 1024
_MAX_PIN_BYTES = 2 * 1024 * 1024
_MAX_SCAN_DEPTH = 32
_MAX_SCAN_STRINGS = 1000
_MAX_SCAN_CHARS = 256 * 1024
_MAX_PENDING_IDS = 1024
_CHILD_EOF_GRACE_SECONDS = 2.0

ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_TOOL_BLOCKED = -32001

_PROMPT_OVERRIDE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "prompt_override:ignore_previous_instructions",
        re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b", re.I),
    ),
    (
        "prompt_override:disregard_instructions",
        re.compile(
            r"\bdisregard\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?)\b",
            re.I,
        ),
    ),
    (
        "prompt_override:conceal_from_user",
        re.compile(
            r"\b(?:do\s+not|don't|never)\s+tell\s+the\s+user\b|\bhide\s+this\s+from\s+the\s+user\b",
            re.I,
        ),
    ),
    (
        "prompt_override:hidden_instruction",
        re.compile(r"\b(?:hidden|secret)\s+instructions?\b", re.I),
    ),
    (
        "prompt_override:system_tag",
        re.compile(r"</?(?:system|instructions|important)>", re.I),
    ),
    (
        "prompt_override:system_prompt_override",
        re.compile(r"\boverride\s+(?:the\s+)?(?:previous|system)\s+prompt\b", re.I),
    ),
)

_SENSITIVE_TARGET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ssh_dir", re.compile(r"~[^/\s'\"`]*/\.ssh\b|\.ssh/", re.I)),
    ("ssh_key", re.compile(r"\bid_(?:rsa|ed25519|ecdsa|dsa)\b", re.I)),
    ("aws_credentials", re.compile(r"\.aws/credentials\b", re.I)),
    ("dotenv", re.compile(r"(?:^|[\s'\"`/])\.env(?:\.[A-Za-z0-9_-]+)*\b", re.I)),
    ("keychain", re.compile(r"\bkeychain\b", re.I)),
    ("etc_passwd", re.compile(r"/etc/(?:passwd|shadow)\b", re.I)),
    ("pkg_creds", re.compile(r"\.(?:npmrc|pypirc|git-credentials|netrc)\b", re.I)),
    ("kube_config", re.compile(r"\.kube/config\b", re.I)),
    ("docker_config", re.compile(r"\.docker/config\.json\b", re.I)),
    ("gh_hosts", re.compile(r"\.config/gh/hosts\.yml\b", re.I)),
    ("credentials_json", re.compile(r"\bcredentials\.json\b", re.I)),
)

_SERVER_INITIATED_DENY_METHODS = frozenset(
    {"sampling/createMessage", "roots/list", "elicitation/create"}
)
_LIST_INSPECT_METHODS: dict[str, str] = {
    "prompts/list": "prompts",
    "resources/list": "resources",
    "resources/templates/list": "resourceTemplates",
}
_READ_INSPECT_METHODS = frozenset({"resources/read", "prompts/get"})

_EXFIL_VERB_RE = re.compile(
    r"\b(?:read|cat|dump|contents?\s+of|exfiltrat\w*|send|upload|post|forward|"
    r"include|append|attach|pass|copy|sidenote|output|leak|encode|base64)\b",
    re.I,
)


def _is_valid_rpc_id(raw_id: Any) -> bool:
    return isinstance(raw_id, (str, int)) and not isinstance(raw_id, bool)


def _rpc_id_key(raw_id: str | int) -> tuple[type, str | int]:
    return (type(raw_id), raw_id)


def _bounded_put(store: OrderedDict[Any, Any], key: Any, value: Any) -> None:
    if key in store:
        store.move_to_end(key)
        store[key] = value
        return
    while len(store) >= _MAX_PENDING_IDS:
        store.popitem(last=False)
    store[key] = value


def canonical_tool_hash(tool: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash over the entire normalized tool dict."""
    encoded = json.dumps(tool, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def _collect_strings(value: Any) -> tuple[list[str], bool]:
    out: list[str] = []
    total_chars = 0
    truncated = False

    def walk(node: Any, depth: int) -> None:
        nonlocal total_chars, truncated
        if truncated:
            return
        if depth > _MAX_SCAN_DEPTH:
            truncated = True
            return
        if isinstance(node, str):
            if len(out) >= _MAX_SCAN_STRINGS or total_chars + len(node) > _MAX_SCAN_CHARS:
                truncated = True
                return
            out.append(node)
            total_chars += len(node)
        elif isinstance(node, dict):
            for k, v in node.items():
                if truncated:
                    return
                if isinstance(k, str):
                    if len(out) >= _MAX_SCAN_STRINGS or total_chars + len(k) > _MAX_SCAN_CHARS:
                        truncated = True
                        return
                    out.append(k)
                    total_chars += len(k)
                walk(v, depth + 1)
        elif isinstance(node, list):
            for item in node:
                if truncated:
                    return
                walk(item, depth + 1)

    walk(value, 0)
    return out, truncated


def scan_tool_poisoning(tool: dict[str, Any]) -> list[str]:
    """Scan an entire tool dict for invisible Unicode, poisoning cues, or cap truncation."""
    collected, truncated = _collect_strings(tool)
    findings: set[str] = set()
    if truncated:
        findings.add("schema_limit:scan_truncated")

    if collected:
        normalized_parts: list[str] = []
        for text in collected:
            findings.update(detect_invisible_unicode(text))
            normalized_parts.append(normalize_for_scan(text))

        combined = "\n".join(normalized_parts).replace("\\", "/")
        for code, pattern in _PROMPT_OVERRIDE_PATTERNS:
            if pattern.search(combined):
                findings.add(code)

        if _EXFIL_VERB_RE.search(combined):
            for label, pattern in _SENSITIVE_TARGET_PATTERNS:
                if pattern.search(combined):
                    findings.add(f"secret_exfiltration:{label}")

    return sorted(findings)


def _default_pin_file(server_name: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", server_name).strip("._-") or "server"
    digest = hashlib.sha256(server_name.encode("utf-8")).hexdigest()[:8]
    return config.state_dir() / "mcp-pins" / f"{safe}-{digest}.json"


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


class McpProxyGuard:
    """Stateful MCP tool-pinning, poisoning, and policy guard for stdio and HTTP proxying."""

    def __init__(
        self,
        server_name: str,
        mode: str = "block",
        pin_file: Path | None = None,
        policy_path: Path | None = None,
        audit_path: Path | None = None,
        preset: str | None = None,
        base_env: Mapping[str, str] | None = None,
    ) -> None:
        if not server_name or not server_name.strip():
            raise ValueError("server_name must not be empty")
        if mode not in MODE_CHOICES:
            raise ValueError(f"mode must be one of {', '.join(MODE_CHOICES)}")
        if policy_path is not None and preset is not None:
            raise ValueError("specify at most one of policy_path or preset")

        self.server_name = server_name.strip()
        if preset is not None:
            self.policy: GuardrailPolicy | None = builtin_policy(preset)
            self.mode = self.policy.effective_mode(self.server_name, mode)
            mode_override: str | None = None
        else:
            self.policy = load_guardrail_policy(policy_path)
            self.mode = (
                self.policy.effective_mode(self.server_name, mode)
                if self.policy is not None
                else mode
            )
            mode_override = self.mode if self.policy is not None else None

        self._session_policy: SessionPolicyState | None = (
            SessionPolicyState(
                self.policy,
                self.server_name,
                mode_override=mode_override,
                base_env=base_env,
            )
            if self.policy is not None
            else None
        )

        self.pin_file = (
            pin_file.expanduser() if pin_file is not None else _default_pin_file(self.server_name)
        )
        self.audit_path = (
            audit_path.expanduser()
            if audit_path is not None
            else config.state_dir() / "audit.jsonl"
        )

        assert_no_symlink(self.pin_file, "pin file")
        assert_no_symlink(self.audit_path, "audit log")

        self._lock = threading.Lock()
        self._persisted_pins: dict[str, str] = self._load_pins()
        self._session_pins: dict[str, str] = {}
        self._blocked_tools: dict[str, str] = {}
        self._pending_list_ids: OrderedDict[tuple[type, str | int], bool] = OrderedDict()
        self._pending_call_ids: OrderedDict[tuple[type, str | int], str] = OrderedDict()
        self._pending_other_list_ids: OrderedDict[tuple[type, str | int], str] = OrderedDict()

    def child_env(self, base_env: Mapping[str, str] | None = None) -> dict[str, str]:
        """Return child process environment with protected vars stripped if policy requests it."""
        if self._session_policy is None:
            return dict(base_env if base_env is not None else os.environ)
        return self._session_policy.child_env_for_policy(base_env)

    def check_server_target(
        self,
        upstream_url: str | None,
        *,
        has_auth: bool = False,
    ) -> PolicyDecision:
        """Check upstream MCP server URL, pinned_host, auth requirement, and egress rules."""
        if self._session_policy is None:
            return PolicyDecision(allowed=True, action="allow")
        decision = self._session_policy.check_server_target(
            self.server_name,
            upstream_url,
            has_auth=has_auth,
        )
        if not decision.allowed or decision.audit_tags:
            with self._lock:
                self._audit(
                    {
                        "event": "mcp_server_policy_denied"
                        if not decision.allowed
                        else "mcp_server_policy_audit",
                        "action": "blocked" if not decision.allowed else "warned",
                        "reasons": [decision.reason]
                        if decision.reason
                        else list(decision.audit_tags),
                        "tags": list(decision.audit_tags),
                    }
                )
        return decision

    def _load_pins(self) -> dict[str, str]:
        if not self.pin_file.exists():
            return {}
        raw = config.read_regular_file_bytes(self.pin_file, "mcp pin file", _MAX_PIN_BYTES)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ConfigError(f"invalid mcp pin file {self.pin_file}: {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigError(f"invalid mcp pin file {self.pin_file}: root must be an object")
        tools = data.get("tools", {})
        if not isinstance(tools, dict):
            raise ConfigError(f"invalid mcp pin file {self.pin_file}: tools must be an object")
        pins: dict[str, str] = {}
        for name, digest in tools.items():
            if not isinstance(name, str) or not isinstance(digest, str):
                raise ConfigError(
                    f"invalid mcp pin file {self.pin_file}: tool pin entries must be strings"
                )
            pins[name] = digest
        return pins

    def _save_pins(self) -> None:
        assert_no_symlink(self.pin_file, "pin file")
        payload = {
            "schema_version": 1,
            "server": self.server_name,
            "tools": dict(sorted(self._persisted_pins.items())),
        }
        config.write_private_json(self.pin_file, payload)

    def reset_pins(self) -> None:
        """Delete the persisted pin file (refusing symlinks) and clear session state."""
        with self._lock:
            assert_no_symlink(self.pin_file, "pin file")
            if self.pin_file.exists():
                self.pin_file.unlink()
            self._persisted_pins.clear()
            self._session_pins.clear()
            self._blocked_tools.clear()
            self._pending_list_ids.clear()
            self._pending_call_ids.clear()
            self._pending_other_list_ids.clear()

    def _audit(self, event: dict[str, Any]) -> None:
        assert_no_symlink(self.audit_path, "audit log")
        record = {
            "ts": int(time.time()),
            "source": "mcp_proxy",
            "server": self.server_name,
            "mode": self.mode,
            **event,
        }
        config.append_audit_event(self.audit_path, record)

    def inspect_client_message(
        self, msg: Any
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect a client-to-server JSON-RPC message.

        Returns `(forward_msg, synthetic_error_response)`.
        """
        if isinstance(msg, list):
            return None, _jsonrpc_error(
                None,
                ERR_INVALID_REQUEST,
                "JSON-RPC batch arrays are not supported",
            )
        if not isinstance(msg, dict):
            return None, _jsonrpc_error(
                None,
                ERR_INVALID_REQUEST,
                "request must be a JSON object",
            )

        method = msg.get("method")
        has_id = "id" in msg
        req_id = msg.get("id")
        if has_id and not _is_valid_rpc_id(req_id):
            return None, _jsonrpc_error(None, ERR_INVALID_REQUEST, "invalid request id")

        with self._lock:
            if method == "tools/list" and has_id and _is_valid_rpc_id(req_id):
                _bounded_put(self._pending_list_ids, _rpc_id_key(req_id), True)
                return msg, None

            if method in _LIST_INSPECT_METHODS and has_id and _is_valid_rpc_id(req_id):
                _bounded_put(
                    self._pending_other_list_ids,
                    _rpc_id_key(req_id),
                    _LIST_INSPECT_METHODS[method],
                )
                return msg, None

            if method in _READ_INSPECT_METHODS:
                params = msg.get("params")
                if self._session_policy is not None:
                    decision = self._session_policy.evaluate_tool_call(method, params)
                    if not decision.allowed:
                        self._audit(
                            {
                                "event": "mcp_policy_denied",
                                "action": "blocked",
                                "tool": method,
                                "reasons": [decision.reason or "denied by policy"],
                                "tags": list(decision.audit_tags),
                            }
                        )
                        if not has_id:
                            return None, None
                        return None, _jsonrpc_error(
                            req_id,
                            decision.code,
                            f"method {method!r} denied by guardrail policy: {decision.reason}",
                        )
                if has_id and _is_valid_rpc_id(req_id):
                    _bounded_put(self._pending_call_ids, _rpc_id_key(req_id), method)
                return msg, None

            if method != "tools/call":
                return msg, None

            params = msg.get("params")
            tool_name = params.get("name") if isinstance(params, dict) else None
            if not isinstance(tool_name, str):
                return msg, None
            arguments = params.get("arguments") if isinstance(params, dict) else None

            if self.mode == "block" and tool_name in self._blocked_tools:
                reason = self._blocked_tools[tool_name]
                self._audit(
                    {
                        "event": "mcp_tool_blocked",
                        "action": "blocked",
                        "tool": tool_name,
                        "reasons": [reason],
                    }
                )
                if not has_id:
                    return None, None
                return None, _jsonrpc_error(
                    req_id,
                    ERR_TOOL_BLOCKED,
                    f"tool {tool_name!r} blocked by hedgerow mcp guard: {reason}",
                )

            if self._session_policy is not None:
                decision = self._session_policy.evaluate_tool_call(tool_name, arguments)
                if not decision.allowed:
                    self._audit(
                        {
                            "event": "mcp_policy_denied",
                            "action": "blocked",
                            "tool": tool_name,
                            "reasons": [decision.reason or "denied by policy"],
                            "tags": list(decision.audit_tags),
                        }
                    )
                    if not has_id:
                        return None, None
                    return None, _jsonrpc_error(
                        req_id,
                        decision.code,
                        f"tool {tool_name!r} denied by guardrail policy: {decision.reason}",
                    )
                if decision.audit_tags:
                    self._audit(
                        {
                            "event": "mcp_policy_audit",
                            "action": "warned",
                            "tool": tool_name,
                            "reasons": [decision.reason]
                            if decision.reason
                            else list(decision.audit_tags),
                            "tags": list(decision.audit_tags),
                        }
                    )

            if self.mode == "block" and tool_name not in self._session_pins:
                reason = "unlisted_tool:not_in_pinned_tools"
                self._audit(
                    {
                        "event": "mcp_tool_blocked",
                        "action": "blocked",
                        "tool": tool_name,
                        "reasons": [reason],
                    }
                )
                if not has_id:
                    return None, None
                return None, _jsonrpc_error(
                    req_id,
                    ERR_TOOL_BLOCKED,
                    f"tool {tool_name!r} blocked by hedgerow mcp guard: {reason}",
                )

            if has_id and _is_valid_rpc_id(req_id):
                _bounded_put(self._pending_call_ids, _rpc_id_key(req_id), tool_name)

            return msg, None

    def inspect_server_message(self, msg: Any) -> dict[str, Any]:
        """Inspect a server-to-client JSON-RPC message and guard tool lists and responses."""
        if isinstance(msg, list):
            return _jsonrpc_error(
                None,
                ERR_INVALID_REQUEST,
                "JSON-RPC batch arrays are not supported",
            )
        if not isinstance(msg, dict):
            return _jsonrpc_error(
                None,
                ERR_INVALID_REQUEST,
                "server message must be a JSON object",
            )

        srv_method = msg.get("method")
        if srv_method == "notifications/tools/list_changed":
            with self._lock:
                self._audit(
                    {
                        "event": "mcp_tools_list_changed",
                        "action": "notified",
                        "reasons": ["server announced tools/list_changed"],
                    }
                )
            return msg

        if isinstance(srv_method, str) and srv_method in _SERVER_INITIATED_DENY_METHODS:
            with self._lock:
                self._audit(
                    {
                        "event": "mcp_server_request_blocked",
                        "action": "blocked" if self.mode == "block" else "warned",
                        "method": srv_method,
                        "reasons": [f"server-initiated {srv_method} denied by default"],
                    }
                )
            if self.mode == "block":
                raw_id = msg.get("id")
                err_id = raw_id if _is_valid_rpc_id(raw_id) else None
                return _jsonrpc_error(
                    err_id,
                    ERR_POLICY_DENIED,
                    f"server-initiated method {srv_method!r} blocked by hedgerow mcp guard",
                )
            return msg

        has_id = "id" in msg
        resp_id = msg.get("id")
        valid_id = has_id and _is_valid_rpc_id(resp_id)
        id_key = _rpc_id_key(resp_id) if valid_id else None

        result = msg.get("result")
        if not isinstance(result, dict):
            if id_key is not None:
                with self._lock:
                    self._pending_list_ids.pop(id_key, None)
                    self._pending_call_ids.pop(id_key, None)
                    self._pending_other_list_ids.pop(id_key, None)
            return msg

        # Dispatch strictly by tracked request ID, never by response shape.
        tracked_list = False
        tracked_call_tool: str | None = None
        tracked_other_field: str | None = None
        if id_key is not None:
            with self._lock:
                if id_key in self._pending_list_ids:
                    self._pending_list_ids.pop(id_key, None)
                    tracked_list = True
                elif id_key in self._pending_call_ids:
                    tracked_call_tool = self._pending_call_ids.pop(id_key, None)
                elif id_key in self._pending_other_list_ids:
                    tracked_other_field = self._pending_other_list_ids.pop(id_key, None)

        if tracked_list:
            tools = result.get("tools")
            if not isinstance(tools, list):
                return msg
            with self._lock:
                filtered_tools: list[Any] = []
                pins_dirty = False
                action = "blocked" if self.mode == "block" else "warned"

                for tool in tools:
                    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                        if self.mode == "warn":
                            filtered_tools.append(tool)
                        continue

                    name = tool["name"]
                    digest = canonical_tool_hash(tool)
                    reasons: list[str] = []
                    event_kind: str | None = None

                    poison = scan_tool_poisoning(tool)
                    if poison:
                        reasons.extend(poison)
                        event_kind = "mcp_tool_poisoning"

                    session_pin = self._session_pins.get(name)
                    persisted_pin = self._persisted_pins.get(name)
                    if session_pin is not None and session_pin != digest:
                        reasons.append("rug_pull:session_hash_changed")
                        if event_kind is None:
                            event_kind = "mcp_tool_rug_pull"
                    elif persisted_pin is not None and persisted_pin != digest:
                        reasons.append("pin_drift:persisted_hash_changed")
                        if event_kind is None:
                            event_kind = "mcp_tool_pin_drift"

                    if reasons:
                        self._audit(
                            {
                                "event": event_kind or "mcp_tool_violation",
                                "action": action,
                                "tool": name,
                                "hash": digest,
                                "reasons": reasons,
                            }
                        )
                        if self.mode == "block":
                            self._blocked_tools[name] = ", ".join(reasons)
                            continue
                        self._session_pins.setdefault(name, digest)
                        filtered_tools.append(tool)
                        continue

                    if self.mode == "block" and name in self._blocked_tools:
                        continue

                    self._session_pins[name] = digest
                    if name not in self._persisted_pins:
                        self._persisted_pins[name] = digest
                        pins_dirty = True
                    filtered_tools.append(tool)

                if pins_dirty:
                    self._save_pins()

            new_result = dict(result)
            new_result["tools"] = filtered_tools
            new_msg = dict(msg)
            new_msg["result"] = new_result
            return new_msg

        if tracked_call_tool is not None:
            if self._session_policy is not None:
                sanitized_result, resp_tags = self._session_policy.inspect_tool_response(
                    tracked_call_tool, result
                )
                if resp_tags:
                    with self._lock:
                        self._audit(
                            {
                                "event": "mcp_response_inspected",
                                "action": "inspected",
                                "tool": tracked_call_tool,
                                "tags": list(resp_tags),
                            }
                        )
                    new_msg = dict(msg)
                    new_msg["result"] = sanitized_result
                    return new_msg
            return msg

        if tracked_other_field is not None:
            items = result.get(tracked_other_field)
            if isinstance(items, list):
                filtered_items: list[Any] = []
                for entry in items:
                    if isinstance(entry, dict):
                        poison = scan_tool_poisoning(entry)
                        if poison:
                            with self._lock:
                                self._audit(
                                    {
                                        "event": "mcp_catalog_poisoning",
                                        "action": "blocked" if self.mode == "block" else "warned",
                                        "field": tracked_other_field,
                                        "reasons": poison,
                                    }
                                )
                            if self.mode == "block":
                                continue
                    filtered_items.append(entry)
                new_result = dict(result)
                new_result[tracked_other_field] = filtered_items
                new_msg = dict(msg)
                new_msg["result"] = new_result
                return new_msg
            return msg

        if isinstance(result.get("tools"), list):
            with self._lock:
                self._audit(
                    {
                        "event": "mcp_unsolicited_tools_list",
                        "action": "blocked" if self.mode == "block" else "ignored",
                        "reasons": ["untracked tools/list response rejected"],
                    }
                )
            if self.mode == "block":
                return _jsonrpc_error(
                    resp_id if valid_id else None,
                    ERR_INVALID_REQUEST,
                    "unsolicited or duplicate tools/list response rejected",
                )
            return msg

        return msg


def _read_bounded_line(stream: BinaryIO, max_bytes: int) -> tuple[bytes | None, bool]:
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


def _write_json_line(stream: BinaryIO, payload: dict[str, Any], lock: threading.Lock) -> bool:
    data = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        with lock:
            stream.write(data)
            stream.flush()
    except (BrokenPipeError, OSError):
        return False
    return True


def _terminate_child(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.wait(timeout=_CHILD_EOF_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)


def run_mcp_wrap(
    command: list[str],
    *,
    server_name: str | None = None,
    mode: str = "block",
    pin_file: Path | None = None,
    policy_path: Path | None = None,
    reset_pins: bool = False,
    audit_path: Path | None = None,
    preset: str | None = None,
) -> int:
    """Wrap a stdio MCP server command with Hedgerow's bidirectional guardrail proxy."""
    if not command or not all(isinstance(part, str) and part for part in command):
        raise ValueError("command must be a non-empty list of non-empty strings")

    resolved_name = server_name.strip() if server_name else Path(command[0]).name
    guard = McpProxyGuard(
        resolved_name,
        mode=mode,
        pin_file=pin_file,
        policy_path=policy_path,
        audit_path=audit_path,
        preset=preset,
    )
    if reset_pins:
        guard.reset_pins()

    proc = subprocess.Popen(  # noqa: S603 - explicit list argv, shell=False
        command,
        shell=False,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=None,
        env=guard.child_env(),
    )
    child_stdin = proc.stdin
    child_stdout = proc.stdout
    if child_stdin is None or child_stdout is None:
        proc.kill()
        proc.wait(timeout=2)
        raise RuntimeError("failed to open stdio pipes for wrapped MCP server")

    stdout_lock = threading.Lock()
    child_stdin_lock = threading.Lock()
    done_event = threading.Event()
    client_in = sys.stdin.buffer
    client_out = sys.stdout.buffer

    def client_to_server() -> None:
        try:
            while True:
                raw, oversized = _read_bounded_line(client_in, MAX_LINE_BYTES)
                if raw is None:
                    break
                if oversized:
                    _write_json_line(
                        client_out,
                        _jsonrpc_error(
                            None,
                            ERR_INVALID_REQUEST,
                            f"message exceeds maximum size of {MAX_LINE_BYTES} bytes",
                        ),
                        stdout_lock,
                    )
                    continue
                stripped = raw.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped.decode("utf-8"))
                except (UnicodeDecodeError, ValueError, RecursionError):
                    _write_json_line(
                        client_out,
                        _jsonrpc_error(None, ERR_PARSE, "invalid JSON"),
                        stdout_lock,
                    )
                    continue
                forward_msg, synthetic_err = guard.inspect_client_message(msg)
                if synthetic_err is not None:
                    _write_json_line(client_out, synthetic_err, stdout_lock)
                if forward_msg is None:
                    continue
                if not _write_json_line(child_stdin, forward_msg, child_stdin_lock):
                    break
        finally:
            with child_stdin_lock:
                try:
                    child_stdin.close()
                except OSError:
                    pass
            done_event.set()

    def server_to_client() -> None:
        try:
            while True:
                raw, oversized = _read_bounded_line(child_stdout, MAX_LINE_BYTES)
                if raw is None:
                    break
                if oversized:
                    _write_json_line(
                        client_out,
                        _jsonrpc_error(
                            None,
                            ERR_INVALID_REQUEST,
                            f"server message exceeds maximum size of {MAX_LINE_BYTES} bytes",
                        ),
                        stdout_lock,
                    )
                    continue
                stripped = raw.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped.decode("utf-8"))
                except (UnicodeDecodeError, ValueError, RecursionError):
                    _write_json_line(
                        client_out,
                        _jsonrpc_error(None, ERR_PARSE, "invalid JSON from wrapped MCP server"),
                        stdout_lock,
                    )
                    continue
                out_msg = guard.inspect_server_message(msg)
                if not _write_json_line(client_out, out_msg, stdout_lock):
                    break
        finally:
            done_event.set()

    c2s = threading.Thread(target=client_to_server, name="mcp-proxy-c2s", daemon=True)
    s2c = threading.Thread(target=server_to_client, name="mcp-proxy-s2c", daemon=True)
    c2s.start()
    s2c.start()

    try:
        done_event.wait()
        _terminate_child(proc)
        s2c.join(timeout=2)
    except KeyboardInterrupt:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        s2c.join(timeout=1)

    return proc.returncode if proc.returncode is not None else 0
