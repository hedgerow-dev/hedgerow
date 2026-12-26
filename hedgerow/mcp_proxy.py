"""Stdio MCP guardrail proxy with tool pinning, poisoning scan, and policy enforcement."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from hedgerow import config
from hedgerow.config import MODE_CHOICES, ConfigError

MAX_LINE_BYTES = 1024 * 1024
_MAX_POLICY_BYTES = 256 * 1024
_MAX_PIN_BYTES = 2 * 1024 * 1024
_MAX_SCAN_DEPTH = 32
_MAX_SCAN_STRINGS = 1000
_MAX_PENDING_LIST_IDS = 1024

PINFOLD_API_VERSION = "pinfold.dev/mcp-guardrails/v1"

ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_TOOL_BLOCKED = -32001
ERR_POLICY_DENIED = -32002

_ZERO_WIDTH_RUN_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]{2,}")
_ZERO_WIDTH_STRIP_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]+")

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
    ("ssh_dir", re.compile(r"~/\.ssh\b|\.ssh/", re.I)),
    ("ssh_key", re.compile(r"\bid_(?:rsa|ed25519|ecdsa|dsa)\b", re.I)),
    ("aws_credentials", re.compile(r"\.aws/credentials\b", re.I)),
    ("dotenv", re.compile(r"(?:^|[\s'\"`/])\.env\b", re.I)),
    ("keychain", re.compile(r"\bkeychain\b", re.I)),
    ("etc_passwd", re.compile(r"/etc/(?:passwd|shadow)\b", re.I)),
    ("pkg_creds", re.compile(r"\.(?:npmrc|pypirc|git-credentials)\b", re.I)),
    ("credentials_json", re.compile(r"\bcredentials\.json\b", re.I)),
)

_EXFIL_VERB_RE = re.compile(
    r"\b(?:read|cat|dump|contents?\s+of|exfiltrat\w*|send|upload|post|forward|"
    r"include|append|attach|pass|copy|sidenote|output|leak|encode|base64)\b",
    re.I,
)

_TOP_POLICY_KEYS = frozenset({"apiVersion", "kind", "metadata", "spec"})
_SPEC_KEYS = frozenset({"mode", "allowTools", "allow_tools", "denyTools", "deny_tools", "servers"})


def canonical_tool_hash(tool: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash of a tool's name, description, and inputSchema."""
    payload = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _collect_strings(value: Any, out: list[str], depth: int) -> None:
    if depth > _MAX_SCAN_DEPTH or len(out) >= _MAX_SCAN_STRINGS:
        return
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for k, v in value.items():
            if len(out) >= _MAX_SCAN_STRINGS:
                return
            if isinstance(k, str):
                out.append(k)
            _collect_strings(v, out, depth + 1)
    elif isinstance(value, list):
        for item in value:
            if len(out) >= _MAX_SCAN_STRINGS:
                return
            _collect_strings(item, out, depth + 1)


def _has_invisible_unicode(text: str) -> list[str]:
    reasons: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            reasons.append("invisible_unicode:tag_block")
            break
    for ch in text:
        cp = ord(ch)
        if (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069):
            reasons.append("invisible_unicode:bidi_control")
            break
    if _ZERO_WIDTH_RUN_RE.search(text):
        reasons.append("invisible_unicode:zero_width_run")
    return reasons


def scan_tool_poisoning(tool: dict[str, Any]) -> list[str]:
    """Scan a tool's description and inputSchema strings for poisoning cues."""
    collected: list[str] = []
    description = tool.get("description")
    if isinstance(description, str):
        collected.append(description)
    if "inputSchema" in tool:
        _collect_strings(tool["inputSchema"], collected, 0)

    if not collected:
        return []

    findings: set[str] = set()
    normalized_parts: list[str] = []
    for text in collected:
        findings.update(_has_invisible_unicode(text))
        normalized_parts.append(_ZERO_WIDTH_STRIP_RE.sub("", text))

    combined = "\n".join(normalized_parts)
    for code, pattern in _PROMPT_OVERRIDE_PATTERNS:
        if pattern.search(combined):
            findings.add(code)

    if _EXFIL_VERB_RE.search(combined):
        for label, pattern in _SENSITIVE_TARGET_PATTERNS:
            if pattern.search(combined):
                findings.add(f"secret_exfiltration:{label}")

    return sorted(findings)


@dataclass(frozen=True)
class ServerPolicyRule:
    mode: str | None = None
    allow_tools: frozenset[str] | None = None
    deny_tools: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class GuardrailPolicy:
    api_version: str
    mode: str | None = None
    allow_tools: frozenset[str] | None = None
    deny_tools: frozenset[str] = field(default_factory=frozenset)
    servers: dict[str, ServerPolicyRule] = field(default_factory=dict)

    def effective_mode(self, server_name: str, default_mode: str) -> str:
        srv = self.servers.get(server_name)
        if srv is not None and srv.mode is not None:
            return srv.mode
        if self.mode is not None:
            return self.mode
        return default_mode

    def is_tool_allowed(self, server_name: str, tool_name: str) -> tuple[bool, str | None]:
        srv = self.servers.get(server_name)
        if srv is not None:
            if tool_name in srv.deny_tools:
                return False, f"denied for server {server_name!r}"
            if srv.allow_tools is not None and tool_name not in srv.allow_tools:
                return False, f"not in allowlist for server {server_name!r}"
        if tool_name in self.deny_tools:
            return False, "denied by global policy"
        if self.allow_tools is not None and tool_name not in self.allow_tools:
            return False, "not in global allowlist"
        return True, None


def _parse_yaml_scalar(raw: str) -> Any:
    text = raw.strip()
    if not text or text in ("null", "Null", "NULL", "~"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if (text.startswith('"') and text.endswith('"')) or (
        text.startswith("'") and text.endswith("'")
    ):
        if len(text) < 2:
            raise ValueError(f"invalid quoted scalar: {text!r}")
        if text[0] == '"':
            return json.loads(text)
        return text[1:-1].replace("''", "'")
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    return text


def _strip_yaml_comment(line: str) -> str:
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_quote == '"' and ch == "\\":
            escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx]
    return line


def _parse_yaml_subset(text: str) -> dict[str, Any]:
    """Minimal strict YAML mapping/list parser for Pinfold policies when PyYAML is absent."""
    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip())]:
            raise ValueError("tabs are not allowed in policy YAML indentation")
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        if cleaned.strip() in ("---", "..."):
            raise ValueError("multi-document YAML is not supported")
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.strip()))

    if not tokens:
        raise ValueError("empty policy file")

    def parse_block(index: int, expected_indent: int) -> tuple[Any, int]:
        if tokens[index][1].startswith("- "):
            items: list[Any] = []
            while index < len(tokens):
                ind, content = tokens[index]
                if ind < expected_indent:
                    break
                if ind != expected_indent or not content.startswith("- "):
                    raise ValueError(f"invalid YAML list indentation at: {content!r}")
                items.append(_parse_yaml_scalar(content[2:]))
                index += 1
            return items, index

        mapping: dict[str, Any] = {}
        while index < len(tokens):
            ind, content = tokens[index]
            if ind < expected_indent:
                break
            if ind != expected_indent:
                raise ValueError(f"invalid YAML mapping indentation at: {content!r}")
            if ":" not in content:
                raise ValueError(f"expected key: value line, got: {content!r}")
            key, rest = content.split(":", 1)
            key = key.strip()
            if not key:
                raise ValueError(f"empty YAML key at: {content!r}")
            rest = rest.strip()
            index += 1
            if rest:
                mapping[key] = _parse_yaml_scalar(rest)
            elif index < len(tokens) and tokens[index][0] > ind:
                nested, index = parse_block(index, tokens[index][0])
                mapping[key] = nested
            else:
                mapping[key] = None
        return mapping, index

    data, next_index = parse_block(0, tokens[0][0])
    if next_index != len(tokens):
        raise ValueError("unexpected trailing YAML content")
    if not isinstance(data, dict):
        raise ValueError("policy root must be a mapping")
    return data


def _load_policy_mapping(path: Path, raw_text: str) -> dict[str, Any]:
    stripped = raw_text.lstrip()
    if path.suffix.lower() == ".json" or stripped.startswith("{"):
        parsed = json.loads(raw_text)
    else:
        try:
            import yaml  # type: ignore[import-untyped]
        except ModuleNotFoundError:
            parsed = _parse_yaml_subset(raw_text)
        else:
            parsed = yaml.safe_load(raw_text)
    if not isinstance(parsed, dict):
        raise ValueError("policy file must decode to a mapping object")
    return parsed


def _parse_tool_list(raw: Any, label: str) -> frozenset[str]:
    if not isinstance(raw, list):
        raise ValueError(f"{label} must be a list of tool names")
    out: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{label} entries must be non-empty strings")
        out.add(item.strip())
    return frozenset(out)


def _parse_rule_table(raw: dict[str, Any], label: str) -> ServerPolicyRule:
    unknown = sorted(set(raw) - (_SPEC_KEYS - {"servers"}))
    if unknown:
        raise ValueError(f"unknown key(s) in {label}: {', '.join(unknown)}")

    mode: str | None = None
    if "mode" in raw and raw["mode"] is not None:
        raw_mode = raw["mode"]
        if not isinstance(raw_mode, str) or raw_mode not in MODE_CHOICES:
            raise ValueError(f"{label}.mode must be one of {', '.join(MODE_CHOICES)}")
        mode = raw_mode

    allow_tools: frozenset[str] | None = None
    has_allow_camel = "allowTools" in raw
    has_allow_snake = "allow_tools" in raw
    if has_allow_camel and has_allow_snake:
        raise ValueError(f"{label} must not define both allowTools and allow_tools")
    if has_allow_camel or has_allow_snake:
        key = "allowTools" if has_allow_camel else "allow_tools"
        if raw[key] is not None:
            allow_tools = _parse_tool_list(raw[key], f"{label}.{key}")

    deny_tools: frozenset[str] = frozenset()
    has_deny_camel = "denyTools" in raw
    has_deny_snake = "deny_tools" in raw
    if has_deny_camel and has_deny_snake:
        raise ValueError(f"{label} must not define both denyTools and deny_tools")
    if has_deny_camel or has_deny_snake:
        key = "denyTools" if has_deny_camel else "deny_tools"
        if raw[key] is not None:
            deny_tools = _parse_tool_list(raw[key], f"{label}.{key}")

    return ServerPolicyRule(mode=mode, allow_tools=allow_tools, deny_tools=deny_tools)


def load_guardrail_policy(path: Path | None) -> GuardrailPolicy | None:
    """Load and validate a `pinfold.dev/mcp-guardrails/v1` JSON or YAML policy file."""
    if path is None:
        return None
    target = path.expanduser()
    raw_bytes = config.read_regular_file_bytes(target, "mcp guardrail policy", _MAX_POLICY_BYTES)
    try:
        text = raw_bytes.decode("utf-8")
        data = _load_policy_mapping(target, text)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ConfigError(f"invalid mcp guardrail policy {target}: {exc}") from exc

    unknown_top = sorted(set(data) - _TOP_POLICY_KEYS)
    if unknown_top:
        raise ConfigError(
            f"invalid mcp guardrail policy {target}: unknown key(s): {', '.join(unknown_top)}"
        )

    api_version = data.get("apiVersion")
    if api_version != PINFOLD_API_VERSION:
        raise ConfigError(
            f"invalid mcp guardrail policy {target}: apiVersion must be {PINFOLD_API_VERSION!r}"
        )

    kind = data.get("kind")
    if kind is not None and (not isinstance(kind, str) or not kind.strip()):
        raise ConfigError(f"invalid mcp guardrail policy {target}: kind must be a string")

    spec = data.get("spec")
    if spec is None:
        return GuardrailPolicy(api_version=PINFOLD_API_VERSION)
    if not isinstance(spec, dict):
        raise ConfigError(f"invalid mcp guardrail policy {target}: spec must be a mapping")

    unknown_spec = sorted(set(spec) - _SPEC_KEYS)
    if unknown_spec:
        raise ConfigError(
            f"invalid mcp guardrail policy {target}: unknown spec key(s): {', '.join(unknown_spec)}"
        )

    global_raw = {k: v for k, v in spec.items() if k != "servers"}
    try:
        global_rule = _parse_rule_table(global_raw, "spec")
    except ValueError as exc:
        raise ConfigError(f"invalid mcp guardrail policy {target}: {exc}") from exc

    servers: dict[str, ServerPolicyRule] = {}
    if "servers" in spec and spec["servers"] is not None:
        raw_servers = spec["servers"]
        if not isinstance(raw_servers, dict):
            raise ConfigError(
                f"invalid mcp guardrail policy {target}: spec.servers must be a mapping"
            )
        for srv_name, srv_cfg in raw_servers.items():
            if not isinstance(srv_name, str) or not srv_name.strip():
                raise ConfigError(
                    f"invalid mcp guardrail policy {target}: spec.servers keys must be strings"
                )
            if not isinstance(srv_cfg, dict):
                raise ConfigError(
                    f"invalid mcp guardrail policy {target}: "
                    f"spec.servers[{srv_name!r}] must be a mapping"
                )
            try:
                servers[srv_name] = _parse_rule_table(srv_cfg, f"spec.servers.{srv_name}")
            except ValueError as exc:
                raise ConfigError(f"invalid mcp guardrail policy {target}: {exc}") from exc

    return GuardrailPolicy(
        api_version=PINFOLD_API_VERSION,
        mode=global_rule.mode,
        allow_tools=global_rule.allow_tools,
        deny_tools=global_rule.deny_tools,
        servers=servers,
    )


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
    """Stateful MCP tool-pinning, poisoning, and policy guard for stdio proxying."""

    def __init__(
        self,
        server_name: str,
        mode: str = "block",
        pin_file: Path | None = None,
        policy_path: Path | None = None,
        audit_path: Path | None = None,
    ) -> None:
        if not server_name or not server_name.strip():
            raise ValueError("server_name must not be empty")
        if mode not in MODE_CHOICES:
            raise ValueError(f"mode must be one of {', '.join(MODE_CHOICES)}")

        self.server_name = server_name.strip()
        self.policy = load_guardrail_policy(policy_path)
        self.mode = (
            self.policy.effective_mode(self.server_name, mode) if self.policy is not None else mode
        )
        self.pin_file = (
            pin_file.expanduser() if pin_file is not None else _default_pin_file(self.server_name)
        )
        self.audit_path = (
            audit_path.expanduser()
            if audit_path is not None
            else config.state_dir() / "audit.jsonl"
        )

        if self.pin_file.is_symlink():
            raise ConfigError(f"refusing symlink pin file: {self.pin_file}")
        if self.audit_path.is_symlink():
            raise ConfigError(f"refusing symlink audit log: {self.audit_path}")

        self._lock = threading.Lock()
        self._persisted_pins: dict[str, str] = self._load_pins()
        self._session_pins: dict[str, str] = {}
        self._blocked_tools: dict[str, str] = {}
        self._pending_list_ids: set[str | int] = set()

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
        payload = {
            "schema_version": 1,
            "server": self.server_name,
            "tools": dict(sorted(self._persisted_pins.items())),
        }
        config.write_private_json(self.pin_file, payload)

    def reset_pins(self) -> None:
        """Delete the persisted pin file (refusing symlinks) and clear session state."""
        with self._lock:
            if self.pin_file.is_symlink():
                raise ConfigError(f"refusing symlink pin file: {self.pin_file}")
            if self.pin_file.exists():
                self.pin_file.unlink()
            self._persisted_pins.clear()
            self._session_pins.clear()
            self._blocked_tools.clear()

    def _audit(self, event: dict[str, Any]) -> None:
        record = {
            "ts": int(time.time()),
            "source": "mcp_proxy",
            "server": self.server_name,
            "mode": self.mode,
            **event,
        }
        config.append_audit_event(self.audit_path, record)

    def inspect_client_message(
        self, msg: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect a client-to-server JSON-RPC message.

        Returns `(forward_msg, synthetic_error_response)`.
        """
        if not isinstance(msg, dict):
            return msg, None

        method = msg.get("method")
        has_id = "id" in msg
        req_id = msg.get("id")

        with self._lock:
            if method == "tools/list" and has_id and isinstance(req_id, (str, int)):
                if len(self._pending_list_ids) >= _MAX_PENDING_LIST_IDS:
                    self._pending_list_ids.clear()
                self._pending_list_ids.add(req_id)
                return msg, None

            if method != "tools/call":
                return msg, None

            params = msg.get("params")
            tool_name = params.get("name") if isinstance(params, dict) else None
            if not isinstance(tool_name, str):
                return msg, None

            if self.policy is not None:
                allowed, reason = self.policy.is_tool_allowed(self.server_name, tool_name)
                if not allowed:
                    self._audit(
                        {
                            "event": "mcp_policy_denied",
                            "action": "blocked",
                            "tool": tool_name,
                            "reasons": [reason or "denied by policy"],
                        }
                    )
                    if not has_id:
                        return None, None
                    return None, _jsonrpc_error(
                        req_id,
                        ERR_POLICY_DENIED,
                        f"tool {tool_name!r} denied by guardrail policy: {reason}",
                    )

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

            return msg, None

    def inspect_server_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Inspect a server-to-client JSON-RPC message and guard `tools/list` responses."""
        if not isinstance(msg, dict):
            return msg

        result = msg.get("result")
        if not isinstance(result, dict):
            return msg
        tools = result.get("tools")
        if not isinstance(tools, list):
            return msg

        resp_id = msg.get("id")
        with self._lock:
            is_tracked = isinstance(resp_id, (str, int)) and resp_id in self._pending_list_ids
            if is_tracked:
                self._pending_list_ids.discard(resp_id)
            elif not all(isinstance(t, dict) and isinstance(t.get("name"), str) for t in tools):
                return msg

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


def run_mcp_wrap(
    command: list[str],
    *,
    server_name: str | None = None,
    mode: str = "block",
    pin_file: Path | None = None,
    policy_path: Path | None = None,
    reset_pins: bool = False,
    audit_path: Path | None = None,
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
    )
    if reset_pins:
        guard.reset_pins()

    proc = subprocess.Popen(  # noqa: S603 - explicit list argv, shell=False
        command,
        shell=False,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=None,
    )
    child_stdin = proc.stdin
    child_stdout = proc.stdout
    if child_stdin is None or child_stdout is None:
        proc.kill()
        proc.wait(timeout=2)
        raise RuntimeError("failed to open stdio pipes for wrapped MCP server")

    stdout_lock = threading.Lock()
    child_stdin_lock = threading.Lock()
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
                except (UnicodeDecodeError, ValueError):
                    _write_json_line(
                        client_out,
                        _jsonrpc_error(None, ERR_PARSE, "invalid JSON"),
                        stdout_lock,
                    )
                    continue
                if isinstance(msg, dict):
                    forward_msg, synthetic_err = guard.inspect_client_message(msg)
                    if synthetic_err is not None:
                        _write_json_line(client_out, synthetic_err, stdout_lock)
                    if forward_msg is None:
                        continue
                    if not _write_json_line(child_stdin, forward_msg, child_stdin_lock):
                        break
                else:
                    _write_json_line(
                        client_out,
                        _jsonrpc_error(None, ERR_INVALID_REQUEST, "request must be a JSON object"),
                        stdout_lock,
                    )
        finally:
            with child_stdin_lock:
                try:
                    child_stdin.close()
                except OSError:
                    pass

    def server_to_client() -> None:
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
            except (UnicodeDecodeError, ValueError):
                _write_json_line(
                    client_out,
                    _jsonrpc_error(None, ERR_PARSE, "invalid JSON from wrapped MCP server"),
                    stdout_lock,
                )
                continue
            if isinstance(msg, dict):
                out_msg = guard.inspect_server_message(msg)
                if not _write_json_line(client_out, out_msg, stdout_lock):
                    break

    c2s = threading.Thread(target=client_to_server, name="mcp-proxy-c2s", daemon=True)
    s2c = threading.Thread(target=server_to_client, name="mcp-proxy-s2c", daemon=True)
    c2s.start()
    s2c.start()

    try:
        s2c.join()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
    except KeyboardInterrupt:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)

    return proc.returncode if proc.returncode is not None else 0
