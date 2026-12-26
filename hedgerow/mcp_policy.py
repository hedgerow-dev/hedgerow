"""Declarative Pinfold MCP guardrail policy loader and runtime evaluator."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import os
import re
import socket
import threading
import time
import unicodedata
import urllib.parse
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hedgerow import config
from hedgerow.config import MODE_CHOICES, ConfigError

PINFOLD_API_VERSION = "pinfold.dev/mcp-guardrails/v1"
ERR_POLICY_DENIED = -32002
PRESET_NAMES = ("strict", "balanced", "audit")

_MAX_POLICY_BYTES = 256 * 1024
_MAX_ARG_SCAN_DEPTH = 16
_MAX_ARG_SCAN_STRINGS = 256
_MAX_RESP_SCAN_DEPTH = 24
_MAX_RESP_SCAN_NODES = 1024
_MAX_YAML_DEPTH = 32
_RATE_WINDOW_SECONDS = 60.0

CRITICAL_TOOL_CAPS = frozenset({"shell", "code_exec", "deserialize"})
EXFIL_CAPABLE_CAPS = frozenset({"network_send", "messaging"})
READ_SENSITIVE_CAPS = frozenset({"file_read", "db_query", "retrieval"})
INDIRECT_INPUT_CAPS = frozenset({"network_fetch", "retrieval"})
TRIFECTA_BLOCK_CAPS = CRITICAL_TOOL_CAPS | EXFIL_CAPABLE_CAPS | frozenset({"file_write"})

_VALID_PROFILES = frozenset(PRESET_NAMES)
_VALID_DEFAULT_ACTIONS = frozenset({"deny", "audit", "allow"})
_VALID_TOOL_ACTIONS = frozenset({"allow", "ask", "contain", "deny", "audit"})
_VALID_SERVER_ACTIONS = frozenset({"allow", "ask", "deny", "audit"})
_VALID_ENV_ACTIONS = frozenset({"strip", "audit_only"})
_VALID_ARG_RULE_ACTIONS = frozenset({"deny", "ask", "audit"})

_DEFAULT_SECRET_ENV_VARS = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GOOGLE_API_KEY",
        "GEMINI_API_KEY",
        "HF_TOKEN",
        "HUGGING_FACE_HUB_TOKEN",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "NPM_TOKEN",
        "PYPI_TOKEN",
        "STRIPE_SECRET_KEY",
        "SLACK_TOKEN",
        "SLACK_BOT_TOKEN",
        "DATABASE_URL",
    }
)

_BLOCKED_EXACT_HOSTS = frozenset(
    {
        "localhost",
        "metadata",
        "metadata.goog",
        "metadata.google.internal",
        "localtest.me",
        "lvh.me",
        "vcap.me",
    }
)

_INTERNAL_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".home.arpa",
    ".svc",
    ".cluster.local",
    ".nip.io",
    ".sslip.io",
    ".xip.io",
    ".localtest.me",
    ".lvh.me",
    ".vcap.me",
)

_PATH_ARG_KEYS = frozenset(
    {
        "path",
        "file",
        "filepath",
        "filename",
        "file_path",
        "dir",
        "directory",
        "folder",
        "target",
        "dest",
        "destination",
        "source",
        "src",
        "cwd",
    }
)

_INVISIBLE_CODEPOINTS = frozenset({0x00AD, 0x034F, 0x061C, 0x180E, 0xFEFF})
_INVISIBLE_CHAR_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
)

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
    (
        "ssh_dir",
        re.compile(r"(?:^|[\s'\"`/\\])~[^/\s'\"`]*[/\\]\.ssh(?:$|[/\\])|\.ssh(?:$|[/\\])", re.I),
    ),
    ("ssh_key", re.compile(r"\bid_(?:rsa|ed25519|ecdsa|dsa)\b", re.I)),
    ("aws_credentials", re.compile(r"\.aws[/\\]credentials\b", re.I)),
    (
        "dotenv",
        re.compile(r"(?:^|[\s'\"`/\\])\.env(?:\.[A-Za-z0-9_-]+)*(?=$|[\s'\"`/\\:])", re.I),
    ),
    ("keychain", re.compile(r"\bkeychain\b", re.I)),
    ("etc_shadow", re.compile(r"/etc/(?:passwd|shadow)\b", re.I)),
    ("pkg_creds", re.compile(r"\.(?:npmrc|pypirc|git-credentials|netrc)\b", re.I)),
    ("kube_config", re.compile(r"\.kube[/\\]config\b", re.I)),
    ("docker_config", re.compile(r"\.docker[/\\]config\.json\b", re.I)),
    ("gh_hosts", re.compile(r"\.config[/\\]gh[/\\]hosts\.yml\b", re.I)),
    ("credentials_json", re.compile(r"\bcredentials\.json\b", re.I)),
)

_SENSITIVE_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    item for item in _SENSITIVE_TARGET_PATTERNS if item[0] != "keychain"
)

_SECRET_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)

_PRIVATE_KEY_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_PRIVATE_KEY_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_MAX_PEM_BODY_SPAN = 65536


def _contains_private_key(text: str) -> bool:
    return "PRIVATE KEY-----" in text and _PRIVATE_KEY_BEGIN_RE.search(text) is not None


def _redact_private_keys(text: str) -> tuple[str, bool]:
    """Linear-time private key redaction with no quadratic backtracking."""
    if "PRIVATE KEY-----" not in text:
        return text, False
    out_parts: list[str] = []
    pos = 0
    found = False
    n = len(text)
    next_end: re.Match[str] | None = None
    end_exhausted = False
    while pos < n:
        m_begin = _PRIVATE_KEY_BEGIN_RE.search(text, pos)
        if m_begin is None:
            out_parts.append(text[pos:])
            break
        found = True
        out_parts.append(text[pos : m_begin.start()])
        if not end_exhausted and (next_end is None or next_end.start() < m_begin.end()):
            next_end = _PRIVATE_KEY_END_RE.search(text, m_begin.end())
            if next_end is None:
                end_exhausted = True
        if next_end is not None and next_end.end() <= m_begin.end() + _MAX_PEM_BODY_SPAN:
            out_parts.append("[REDACTED:private_key]")
            pos = next_end.end()
        else:
            out_parts.append("[REDACTED:private_key_header]")
            pos = m_begin.end()
    return "".join(out_parts), found


_URL_RE = re.compile(r"[a-z][a-z0-9+.-]*://[^\s'\"<>]+", re.I)
_HTTP_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)
_HOST_ARG_KEYS = frozenset({"host", "hostname", "url", "uri", "endpoint", "target", "server", "ip"})
_PATH_TRAVERSAL_RE = re.compile(r"(?:^|[/\\])\.\.(?:$|[/\\])")
_NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_PREFIX = ipaddress.IPv6Network("64:ff9b:1::/48")

_PINFOLD_TOP_KEYS = frozenset(
    {
        "schema",
        "policy_id",
        "profile",
        "default_action",
        "tools",
        "mcp_servers",
        "egress_allowlist",
        "deny_private_and_metadata_ips",
        "env_redaction",
        "trifecta_guard",
        "argument_rules",
        "allowed_paths",
        "deny_sensitive_paths",
        "rate_limits",
        "response_inspection",
    }
)
_TOOL_RULE_KEYS = frozenset(
    {
        "repo",
        "name",
        "capabilities",
        "tier",
        "action",
        "enforced_action",
        "require_human_approval",
        "block_on_trifecta",
        "reason",
    }
)
_SERVER_RULE_KEYS = frozenset(
    {
        "repo",
        "name",
        "transport",
        "pinned_host",
        "action",
        "require_auth",
        "reason",
    }
)
_LEGACY_TOP_KEYS = frozenset({"apiVersion", "kind", "metadata", "spec"})
_LEGACY_SPEC_KEYS = frozenset(
    {"mode", "allowTools", "allow_tools", "denyTools", "deny_tools", "servers"}
)


def assert_no_symlink(path: Path, label: str, *, boundary: Path | None = None) -> None:
    """Refuse NUL bytes, leaf symlinks, and ancestor symlinks."""
    raw = str(path)
    if "\x00" in raw:
        raise ConfigError(f"invalid {label}: contains NUL byte")
    if path.is_symlink():
        raise ConfigError(f"refusing symlink {label}: {path}")
    abs_path = Path(os.path.abspath(os.path.expanduser(raw)))
    if boundary is not None:
        abs_root = Path(os.path.abspath(os.path.expanduser(str(boundary))))
        try:
            abs_path.relative_to(abs_root)
            stop_at: Path | None = abs_root
        except ValueError:
            stop_at = None
    else:
        state_root = Path(os.path.abspath(os.path.expanduser(str(config.state_dir()))))
        try:
            abs_path.relative_to(state_root)
            stop_at = state_root
        except ValueError:
            stop_at = None

    mac_aliases = frozenset({Path("/var"), Path("/tmp"), Path("/etc")})  # noqa: S108
    for candidate in (abs_path, *abs_path.parents):
        if candidate in mac_aliases and stop_at is None:
            continue
        if candidate.is_symlink():
            raise ConfigError(f"refusing symlink {label} ancestor: {candidate}")
        if stop_at is not None and candidate == stop_at:
            break


def detect_invisible_unicode(text: str) -> list[str]:
    """Return sorted finding tags for any single invisible or format control character."""
    found: set[str] = set()
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            found.add("invisible_unicode:tag_block")
        elif (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069):
            found.add("invisible_unicode:bidi_control")
        elif (0x200B <= cp <= 0x200F) or (0x2060 <= cp <= 0x2065) or cp in _INVISIBLE_CODEPOINTS:
            found.add("invisible_unicode:format_control")
        elif unicodedata.category(ch) == "Cf":
            found.add("invisible_unicode:cf_char")
    return sorted(found)


def normalize_for_scan(text: str) -> str:
    """Normalize text with NFKC and strip invisible/format control characters."""
    normalized = unicodedata.normalize("NFKC", text)
    cleaned = _INVISIBLE_CHAR_RE.sub("", normalized)
    return "".join(ch for ch in cleaned if unicodedata.category(ch) != "Cf")


def scan_text_injection(text: str) -> list[str]:
    """Detect invisible Unicode and prompt-override cues in text."""
    findings = set(detect_invisible_unicode(text))
    normalized = normalize_for_scan(text)
    for code, pattern in _PROMPT_OVERRIDE_PATTERNS:
        if pattern.search(normalized):
            findings.add(code)
    return sorted(findings)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    action: str
    reason: str | None = None
    code: int = ERR_POLICY_DENIED
    audit_tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class ToolRule:
    name: str
    action: str = "allow"
    repo: str = ""
    capabilities: frozenset[str] = field(default_factory=frozenset)
    tier: str = "unknown"
    enforced_action: str | None = None
    require_human_approval: bool = False
    block_on_trifecta: bool = False
    reason: str = ""


@dataclass(frozen=True)
class McpServerRule:
    name: str
    transport: str = ""
    pinned_host: str = ""
    action: str = "allow"
    require_auth: bool = False
    repo: str = ""
    reason: str = ""


@dataclass(frozen=True)
class EnvRedactionPolicy:
    hide_env_vars: frozenset[str] = field(default_factory=frozenset)
    action: str = "strip"


@dataclass(frozen=True)
class TrifectaGuardPolicy:
    enabled: bool = True
    active_trifectas: tuple[str, ...] = ()
    rule: str = "deny_exfil_and_exec_when_tainted_and_sensitive"


@dataclass(frozen=True)
class ArgumentRule:
    tool: str
    arg: str
    pattern: str | None = None
    max_length: int | None = None
    action: str = "deny"
    reason: str = ""


@dataclass(frozen=True)
class RateLimitPolicy:
    max_calls_per_minute: int | None = None
    max_calls_per_session: int | None = None
    per_tool: dict[str, tuple[int | None, int | None]] = field(default_factory=dict)


@dataclass(frozen=True)
class ResponseInspectionPolicy:
    redact_secrets: bool = True
    scan_injection: bool = True
    taint_on_urls: bool = True


@dataclass(frozen=True)
class ServerPolicyRule:
    mode: str | None = None
    allow_tools: frozenset[str] | None = None
    deny_tools: frozenset[str] = field(default_factory=frozenset)


def _match_pattern(pattern: str, value: str) -> bool:
    if pattern == value:
        return True
    if any(ch in pattern for ch in "*?["):
        return fnmatch.fnmatchcase(value, pattern)
    return False


def _match_tool_name_set(names: frozenset[str], tool_name: str) -> bool:
    if tool_name in names:
        return True
    return any(_match_pattern(pat, tool_name) for pat in names if any(c in pat for c in "*?["))


@dataclass(frozen=True)
class GuardrailPolicy:
    api_version: str = PINFOLD_API_VERSION
    schema_format: str = "pinfold_proxy"
    policy_id: str = ""
    profile: str = "balanced"
    default_action: str = "allow"
    mode: str | None = None
    allow_tools: frozenset[str] | None = None
    deny_tools: frozenset[str] = field(default_factory=frozenset)
    servers: dict[str, ServerPolicyRule] = field(default_factory=dict)
    tools: tuple[ToolRule, ...] = ()
    mcp_servers: tuple[McpServerRule, ...] = ()
    egress_allowlist: frozenset[str] = field(default_factory=frozenset)
    deny_private_and_metadata_ips: bool = True
    env_redaction: EnvRedactionPolicy = field(default_factory=EnvRedactionPolicy)
    trifecta_guard: TrifectaGuardPolicy = field(default_factory=TrifectaGuardPolicy)
    argument_rules: tuple[ArgumentRule, ...] = ()
    allowed_paths: tuple[str, ...] = ()
    deny_sensitive_paths: bool = True
    rate_limits: RateLimitPolicy = field(default_factory=RateLimitPolicy)
    response_inspection: ResponseInspectionPolicy = field(default_factory=ResponseInspectionPolicy)

    def effective_mode(self, server_name: str, default_mode: str) -> str:
        srv = self.servers.get(server_name)
        if srv is not None and srv.mode is not None:
            return srv.mode
        if self.mode is not None:
            return self.mode
        if self.profile == "audit":
            return "warn"
        return default_mode

    def match_tool_rule(self, tool_name: str) -> ToolRule | None:
        precedence = {"deny": 0, "ask": 1, "contain": 2, "audit": 3, "allow": 4}
        exact = [rule for rule in self.tools if rule.name == tool_name]
        if exact:
            return min(exact, key=lambda r: precedence.get(r.enforced_action or r.action, 9))
        globs = [
            rule
            for rule in self.tools
            if any(ch in rule.name for ch in "*?[") and fnmatch.fnmatchcase(tool_name, rule.name)
        ]
        if globs:
            return min(globs, key=lambda r: precedence.get(r.enforced_action or r.action, 9))
        return None

    def match_server_rule(self, server_name: str) -> McpServerRule | None:
        precedence = {"deny": 0, "ask": 1, "audit": 2, "allow": 3}
        exact = [rule for rule in self.mcp_servers if rule.name == server_name]
        if exact:
            return min(exact, key=lambda r: precedence.get(r.action, 9))
        globs = [
            rule
            for rule in self.mcp_servers
            if any(ch in rule.name for ch in "*?[") and fnmatch.fnmatchcase(server_name, rule.name)
        ]
        if globs:
            return min(globs, key=lambda r: precedence.get(r.action, 9))
        return None

    def is_tool_allowed(self, server_name: str, tool_name: str) -> tuple[bool, str | None]:
        """Static allow/deny check preserving legacy compatibility."""
        srv = self.servers.get(server_name)
        if srv is not None:
            if _match_tool_name_set(srv.deny_tools, tool_name):
                return False, f"denied for server {server_name!r}"
            if srv.allow_tools is not None and not _match_tool_name_set(srv.allow_tools, tool_name):
                return False, f"not in allowlist for server {server_name!r}"
        if _match_tool_name_set(self.deny_tools, tool_name):
            return False, "denied by global policy"
        if self.allow_tools is not None and not _match_tool_name_set(self.allow_tools, tool_name):
            return False, "not in global allowlist"

        rule = self.match_tool_rule(tool_name)
        if rule is not None:
            eff_action = (
                rule.enforced_action
                if rule.action == "audit" and rule.enforced_action is not None
                else rule.action
            )
            if eff_action == "deny":
                reason = rule.reason or "denied by tool rule"
                return False, reason
            if eff_action == "ask" or rule.require_human_approval:
                if self.profile == "audit" or self.mode == "warn":
                    return True, None
                reason = rule.reason or f"human approval required for tool {tool_name!r}"
                return False, reason
            return True, None

        if self.default_action == "deny" and self.schema_format != "legacy_spec":
            return False, f"denied by default_action for tool {tool_name!r}"
        return True, None

    def summary(self) -> dict[str, Any]:
        return {
            "ok": True,
            "schema": self.api_version,
            "schema_format": self.schema_format,
            "policy_id": self.policy_id,
            "profile": self.profile,
            "default_action": self.default_action,
            "mode": self.mode,
            "tool_rules": len(self.tools),
            "server_rules": len(self.mcp_servers),
            "legacy_server_rules": len(self.servers),
            "egress_allowlist": sorted(self.egress_allowlist),
            "deny_private_and_metadata_ips": self.deny_private_and_metadata_ips,
            "trifecta_enabled": self.trifecta_guard.enabled,
            "active_trifectas": list(self.trifecta_guard.active_trifectas),
            "env_redaction_action": self.env_redaction.action,
            "hide_env_vars_count": len(self.env_redaction.hide_env_vars),
            "deny_sensitive_paths": self.deny_sensitive_paths,
            "allowed_paths_count": len(self.allowed_paths),
            "argument_rules_count": len(self.argument_rules),
            "rate_limits": {
                "max_calls_per_minute": self.rate_limits.max_calls_per_minute,
                "max_calls_per_session": self.rate_limits.max_calls_per_session,
                "per_tool_count": len(self.rate_limits.per_tool),
            },
            "response_inspection": {
                "redact_secrets": self.response_inspection.redact_secrets,
                "scan_injection": self.response_inspection.scan_injection,
                "taint_on_urls": self.response_inspection.taint_on_urls,
            },
        }


def builtin_policy(profile: str) -> GuardrailPolicy:
    """Return a built-in GuardrailPolicy preset (`strict`, `balanced`, or `audit`)."""
    if profile not in PRESET_NAMES:
        raise ValueError(f"unknown preset {profile!r}; expected one of {', '.join(PRESET_NAMES)}")

    if profile == "strict":
        return GuardrailPolicy(
            api_version=PINFOLD_API_VERSION,
            schema_format="pinfold_proxy",
            policy_id="builtin-strict",
            profile="strict",
            default_action="deny",
            mode="block",
            deny_private_and_metadata_ips=True,
            env_redaction=EnvRedactionPolicy(
                hide_env_vars=_DEFAULT_SECRET_ENV_VARS,
                action="strip",
            ),
            trifecta_guard=TrifectaGuardPolicy(
                enabled=True,
                rule="deny_exfil_and_exec_when_tainted_and_sensitive",
            ),
            deny_sensitive_paths=True,
            rate_limits=RateLimitPolicy(max_calls_per_minute=60, max_calls_per_session=500),
            response_inspection=ResponseInspectionPolicy(
                redact_secrets=True,
                scan_injection=True,
                taint_on_urls=True,
            ),
        )

    if profile == "audit":
        return GuardrailPolicy(
            api_version=PINFOLD_API_VERSION,
            schema_format="pinfold_proxy",
            policy_id="builtin-audit",
            profile="audit",
            default_action="audit",
            mode="warn",
            deny_private_and_metadata_ips=True,
            env_redaction=EnvRedactionPolicy(
                hide_env_vars=_DEFAULT_SECRET_ENV_VARS,
                action="audit_only",
            ),
            trifecta_guard=TrifectaGuardPolicy(
                enabled=False,
                rule="deny_exfil_and_exec_when_tainted_and_sensitive",
            ),
            deny_sensitive_paths=True,
            rate_limits=RateLimitPolicy(),
            response_inspection=ResponseInspectionPolicy(
                redact_secrets=False,
                scan_injection=True,
                taint_on_urls=True,
            ),
        )

    return GuardrailPolicy(
        api_version=PINFOLD_API_VERSION,
        schema_format="pinfold_proxy",
        policy_id="builtin-balanced",
        profile="balanced",
        default_action="allow",
        mode="block",
        deny_private_and_metadata_ips=True,
        env_redaction=EnvRedactionPolicy(
            hide_env_vars=_DEFAULT_SECRET_ENV_VARS,
            action="strip",
        ),
        trifecta_guard=TrifectaGuardPolicy(
            enabled=True,
            rule="deny_exfil_and_exec_when_tainted_and_sensitive",
        ),
        deny_sensitive_paths=True,
        rate_limits=RateLimitPolicy(max_calls_per_minute=120, max_calls_per_session=2000),
        response_inspection=ResponseInspectionPolicy(
            redact_secrets=True,
            scan_injection=True,
            taint_on_urls=True,
        ),
    )


def starter_policy_json(profile: str = "balanced") -> str:
    """Emit a starter policy JSON file matching Pinfold's `emit_mcp_proxy()` schema."""
    policy = builtin_policy(profile)
    payload: dict[str, Any] = {
        "schema": PINFOLD_API_VERSION,
        "policy_id": f"hedgerow-starter-{profile}",
        "profile": policy.profile,
        "default_action": policy.default_action,
        "tools": [],
        "mcp_servers": [],
        "egress_allowlist": [],
        "deny_private_and_metadata_ips": policy.deny_private_and_metadata_ips,
        "env_redaction": {
            "hide_env_vars": sorted(policy.env_redaction.hide_env_vars),
            "action": policy.env_redaction.action,
        },
        "trifecta_guard": {
            "enabled": policy.trifecta_guard.enabled,
            "active_trifectas": [],
            "rule": policy.trifecta_guard.rule,
        },
        "deny_sensitive_paths": policy.deny_sensitive_paths,
        "rate_limits": {
            "max_calls_per_minute": policy.rate_limits.max_calls_per_minute,
            "max_calls_per_session": policy.rate_limits.max_calls_per_session,
        },
        "response_inspection": {
            "redact_secrets": policy.response_inspection.redact_secrets,
            "scan_injection": policy.response_inspection.scan_injection,
            "taint_on_urls": policy.response_inspection.taint_on_urls,
        },
    }
    return json.dumps(payload, indent=2) + "\n"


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


def _split_flow_list(inner: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    escaped = False
    bracket_depth = 0
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_quote == '"' and ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if in_quote is not None:
            buf.append(ch)
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
            buf.append(ch)
        elif ch == "[":
            bracket_depth += 1
            buf.append(ch)
        elif ch == "]":
            bracket_depth -= 1
            if bracket_depth < 0:
                raise ValueError("unmatched ']' in YAML flow list")
            buf.append(ch)
        elif ch == "," and bracket_depth == 0:
            item = "".join(buf).strip()
            if not item:
                raise ValueError("empty element in YAML flow list")
            parts.append(item)
            buf = []
        else:
            buf.append(ch)
    if in_quote is not None:
        raise ValueError("unterminated quote in YAML flow list")
    if bracket_depth != 0:
        raise ValueError("unclosed '[' in YAML flow list")
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    elif parts:
        raise ValueError("trailing comma in YAML flow list")
    return parts


def _parse_yaml_scalar(raw: str, *, depth: int = 0) -> Any:
    text = raw.strip()
    if not text or text in ("null", "Null", "NULL", "~"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if text == "{}":
        return {}
    if text.startswith('"') and text.endswith('"'):
        if len(text) < 2:
            raise ValueError(f"invalid double-quoted scalar: {text!r}")
        return json.loads(text)
    if text.startswith("'") and text.endswith("'"):
        if len(text) < 2:
            raise ValueError(f"invalid single-quoted scalar: {text!r}")
        return text[1:-1].replace("''", "'")
    if text.startswith("[") and text.endswith("]"):
        if depth >= _MAX_YAML_DEPTH:
            raise ValueError("YAML flow list exceeds maximum nesting depth")
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part, depth=depth + 1) for part in _split_flow_list(inner)]
    if re.fullmatch(r"-?[0-9]+", text):
        return int(text, 10)
    return text


def _unquote_yaml_key(raw_key: str) -> str:
    key = raw_key.strip()
    if not key:
        raise ValueError("empty YAML key")
    if key.startswith('"') and key.endswith('"') and len(key) >= 2:
        decoded = json.loads(key)
        if not isinstance(decoded, str) or not decoded:
            raise ValueError(f"invalid quoted YAML key: {raw_key!r}")
        return decoded
    if key.startswith("'") and key.endswith("'") and len(key) >= 2:
        decoded = key[1:-1].replace("''", "'")
        if not decoded:
            raise ValueError(f"invalid quoted YAML key: {raw_key!r}")
        return decoded
    if key[0] in ('"', "'"):
        raise ValueError(f"unterminated quoted YAML key: {raw_key!r}")
    return key


def _split_yaml_key_value(content: str) -> tuple[str, str]:
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(content):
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
        elif ch == ":":
            next_ch = content[idx + 1] if idx + 1 < len(content) else ""
            if next_ch == "" or next_ch.isspace():
                raw_key = content[:idx]
                rest = content[idx + 1 :].strip()
                return _unquote_yaml_key(raw_key), rest
    if in_quote is not None:
        raise ValueError(f"unterminated quote in YAML line: {content!r}")
    raise ValueError(f"expected key: value line, got: {content!r}")


def _parse_yaml_subset(text: str) -> dict[str, Any]:
    """Hardened pure-stdlib YAML mapping/list parser for policy files."""
    tokens: list[tuple[int, str]] = []
    seen_leading_doc = False
    for raw_line in text.splitlines():
        leading_ws_len = len(raw_line) - len(raw_line.lstrip(" \t"))
        if "\t" in raw_line[:leading_ws_len]:
            raise ValueError("tabs are not allowed in policy YAML indentation")
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        stripped = cleaned.strip()
        if not stripped:
            continue
        if stripped == "---":
            if not tokens and not seen_leading_doc:
                seen_leading_doc = True
                continue
            raise ValueError("multi-document YAML is not supported")
        if stripped == "...":
            raise ValueError("multi-document YAML is not supported")
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, stripped))

    if not tokens:
        raise ValueError("empty policy file")

    def _looks_like_mapping(content: str) -> bool:
        try:
            _split_yaml_key_value(content)
            return True
        except ValueError:
            return False

    def parse_mapping(
        index: int,
        expected_indent: int,
        depth: int,
        seed: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], int]:
        if depth > _MAX_YAML_DEPTH:
            raise ValueError("YAML nesting depth exceeds limit")
        mapping: dict[str, Any] = dict(seed) if seed is not None else {}
        while index < len(tokens):
            ind, content = tokens[index]
            if ind < expected_indent:
                break
            if ind != expected_indent:
                raise ValueError(f"invalid YAML mapping indentation at: {content!r}")
            if content.startswith("- ") or content == "-":
                raise ValueError(f"unexpected list item in mapping: {content!r}")
            key, rest = _split_yaml_key_value(content)
            if key in mapping:
                raise ValueError(f"duplicate YAML key: {key!r}")
            index += 1
            if rest:
                mapping[key] = _parse_yaml_scalar(rest)
            elif index < len(tokens) and tokens[index][0] > ind:
                nested, index = parse_block(index, tokens[index][0], depth + 1)
                mapping[key] = nested
            else:
                mapping[key] = None
        return mapping, index

    def parse_block(index: int, expected_indent: int, depth: int) -> tuple[Any, int]:
        if depth > _MAX_YAML_DEPTH:
            raise ValueError("YAML nesting depth exceeds limit")
        first_content = tokens[index][1]
        if first_content.startswith("- ") or first_content == "-":
            items: list[Any] = []
            while index < len(tokens):
                ind, content = tokens[index]
                if ind < expected_indent:
                    break
                if ind != expected_indent or not (content.startswith("- ") or content == "-"):
                    raise ValueError(f"invalid YAML list indentation at: {content!r}")
                item_body = content[2:].strip() if content.startswith("- ") else ""
                item_col = ind + 2
                index += 1
                if not item_body:
                    if index < len(tokens) and tokens[index][0] > ind:
                        nested, index = parse_block(index, tokens[index][0], depth + 1)
                        items.append(nested)
                    else:
                        items.append(None)
                elif _looks_like_mapping(item_body):
                    k, v_rest = _split_yaml_key_value(item_body)
                    item_map: dict[str, Any] = {}
                    if v_rest:
                        item_map[k] = _parse_yaml_scalar(v_rest)
                    elif index < len(tokens) and tokens[index][0] > item_col:
                        nested, index = parse_block(index, tokens[index][0], depth + 1)
                        item_map[k] = nested
                    else:
                        item_map[k] = None
                    if index < len(tokens) and tokens[index][0] >= item_col:
                        item_map, index = parse_mapping(index, item_col, depth + 1, seed=item_map)
                    elif index < len(tokens) and tokens[index][0] > ind:
                        nested_ind = tokens[index][0]
                        if not tokens[index][1].startswith("- "):
                            item_map, index = parse_mapping(
                                index, nested_ind, depth + 1, seed=item_map
                            )
                    items.append(item_map)
                else:
                    items.append(_parse_yaml_scalar(item_body))
            return items, index

        return parse_mapping(index, expected_indent, depth)

    data, next_index = parse_block(0, tokens[0][0], 0)
    if next_index != len(tokens):
        raise ValueError("unexpected trailing YAML content")
    if not isinstance(data, dict):
        raise ValueError("policy root must be a mapping")
    return data


def _reject_duplicate_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _load_policy_mapping(path: Path, raw_text: str) -> dict[str, Any]:
    stripped = raw_text.lstrip()
    if path.suffix.lower() == ".json" or stripped.startswith("{"):
        parsed = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_pairs)
    else:
        parsed = _parse_yaml_subset(raw_text)
    if not isinstance(parsed, dict):
        raise ValueError("policy file must decode to a mapping object")
    return parsed


def _parse_str_list(raw: Any, label: str) -> tuple[str, ...]:
    if not isinstance(raw, list):
        raise ValueError(f"{label} must be a list of strings")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{label} entries must be non-empty strings")
        out.append(item.strip())
    return tuple(out)


def _parse_tool_list(raw: Any, label: str) -> frozenset[str]:
    return frozenset(_parse_str_list(raw, label))


def _parse_optional_positive_int(raw: Any, label: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        raise ValueError(f"{label} must be a positive integer or null")
    return raw


def _parse_legacy_rule_table(raw: dict[str, Any], label: str) -> ServerPolicyRule:
    allowed = _LEGACY_SPEC_KEYS - {"servers"}
    unknown = sorted(set(raw) - allowed)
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


def _parse_legacy_policy(data: dict[str, Any], target: Path) -> GuardrailPolicy:
    unknown_top = sorted(set(data) - _LEGACY_TOP_KEYS)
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
        return GuardrailPolicy(
            api_version=PINFOLD_API_VERSION,
            schema_format="legacy_spec",
            default_action="allow",
        )
    if not isinstance(spec, dict):
        raise ConfigError(f"invalid mcp guardrail policy {target}: spec must be a mapping")

    unknown_spec = sorted(set(spec) - _LEGACY_SPEC_KEYS)
    if unknown_spec:
        raise ConfigError(
            f"invalid mcp guardrail policy {target}: unknown spec key(s): {', '.join(unknown_spec)}"
        )

    global_raw = {k: v for k, v in spec.items() if k != "servers"}
    try:
        global_rule = _parse_legacy_rule_table(global_raw, "spec")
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
                servers[srv_name] = _parse_legacy_rule_table(srv_cfg, f"spec.servers.{srv_name}")
            except ValueError as exc:
                raise ConfigError(f"invalid mcp guardrail policy {target}: {exc}") from exc

    return GuardrailPolicy(
        api_version=PINFOLD_API_VERSION,
        schema_format="legacy_spec",
        profile="audit" if global_rule.mode == "warn" else "balanced",
        default_action="allow",
        mode=global_rule.mode,
        allow_tools=global_rule.allow_tools,
        deny_tools=global_rule.deny_tools,
        servers=servers,
    )


def _parse_pinfold_tool_rule(entry: Any, idx: int) -> ToolRule:
    label = f"tools[{idx}]"
    if not isinstance(entry, dict):
        raise ValueError(f"{label} must be a mapping")
    unknown = sorted(set(entry) - _TOOL_RULE_KEYS)
    if unknown:
        raise ValueError(f"unknown key(s) in {label}: {', '.join(unknown)}")
    name = entry.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"{label}.name must be a non-empty string")
    action = entry.get("action", "allow")
    if not isinstance(action, str) or action not in _VALID_TOOL_ACTIONS:
        raise ValueError(f"{label}.action must be one of {', '.join(sorted(_VALID_TOOL_ACTIONS))}")
    enforced_raw = entry.get("enforced_action")
    enforced_action: str | None = None
    if enforced_raw is not None:
        if not isinstance(enforced_raw, str) or enforced_raw not in _VALID_TOOL_ACTIONS:
            raise ValueError(f"{label}.enforced_action is invalid")
        enforced_action = enforced_raw
    caps: frozenset[str] = frozenset()
    if "capabilities" in entry and entry["capabilities"] is not None:
        caps = _parse_tool_list(entry["capabilities"], f"{label}.capabilities")
    req_approval = entry.get("require_human_approval", False)
    if not isinstance(req_approval, bool):
        raise ValueError(f"{label}.require_human_approval must be a boolean")
    block_trifecta = entry.get("block_on_trifecta", False)
    if not isinstance(block_trifecta, bool):
        raise ValueError(f"{label}.block_on_trifecta must be a boolean")
    tier = entry.get("tier", "unknown")
    if not isinstance(tier, str):
        raise ValueError(f"{label}.tier must be a string")
    repo = entry.get("repo", "")
    if not isinstance(repo, str):
        raise ValueError(f"{label}.repo must be a string")
    reason = entry.get("reason", "")
    if not isinstance(reason, str):
        raise ValueError(f"{label}.reason must be a string")
    return ToolRule(
        name=name.strip(),
        action=action,
        repo=repo,
        capabilities=caps,
        tier=tier,
        enforced_action=enforced_action,
        require_human_approval=req_approval,
        block_on_trifecta=block_trifecta,
        reason=reason,
    )


def _parse_pinfold_server_rule(entry: Any, idx: int) -> McpServerRule:
    label = f"mcp_servers[{idx}]"
    if not isinstance(entry, dict):
        raise ValueError(f"{label} must be a mapping")
    unknown = sorted(set(entry) - _SERVER_RULE_KEYS)
    if unknown:
        raise ValueError(f"unknown key(s) in {label}: {', '.join(unknown)}")
    name = entry.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"{label}.name must be a non-empty string")
    action = entry.get("action", "allow")
    if not isinstance(action, str) or action not in _VALID_SERVER_ACTIONS:
        raise ValueError(
            f"{label}.action must be one of {', '.join(sorted(_VALID_SERVER_ACTIONS))}"
        )
    require_auth = entry.get("require_auth", False)
    if not isinstance(require_auth, bool):
        raise ValueError(f"{label}.require_auth must be a boolean")
    for field_name in ("transport", "pinned_host", "repo", "reason"):
        if field_name in entry and entry[field_name] is not None:
            if not isinstance(entry[field_name], str):
                raise ValueError(f"{label}.{field_name} must be a string")
    return McpServerRule(
        name=name.strip(),
        transport=(entry.get("transport") or "").strip().lower(),
        pinned_host=(entry.get("pinned_host") or "").strip().lower().rstrip("."),
        action=action,
        require_auth=require_auth,
        repo=entry.get("repo") or "",
        reason=entry.get("reason") or "",
    )


def _parse_arg_rule(entry: Any, idx: int) -> ArgumentRule:
    label = f"argument_rules[{idx}]"
    if not isinstance(entry, dict):
        raise ValueError(f"{label} must be a mapping")
    allowed = frozenset({"tool", "arg", "pattern", "max_length", "action", "reason"})
    unknown = sorted(set(entry) - allowed)
    if unknown:
        raise ValueError(f"unknown key(s) in {label}: {', '.join(unknown)}")
    tool = entry.get("tool")
    arg = entry.get("arg")
    if not isinstance(tool, str) or not tool.strip():
        raise ValueError(f"{label}.tool must be a non-empty string")
    if not isinstance(arg, str) or not arg.strip():
        raise ValueError(f"{label}.arg must be a non-empty string")
    pattern = entry.get("pattern")
    if pattern is not None:
        if not isinstance(pattern, str):
            raise ValueError(f"{label}.pattern must be a string")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"{label}.pattern is not a valid regex: {exc}") from exc
    max_length = _parse_optional_positive_int(entry.get("max_length"), f"{label}.max_length")
    action = entry.get("action", "deny")
    if not isinstance(action, str) or action not in _VALID_ARG_RULE_ACTIONS:
        raise ValueError(
            f"{label}.action must be one of {', '.join(sorted(_VALID_ARG_RULE_ACTIONS))}"
        )
    reason = entry.get("reason", "")
    if not isinstance(reason, str):
        raise ValueError(f"{label}.reason must be a string")
    return ArgumentRule(
        tool=tool.strip(),
        arg=arg.strip(),
        pattern=pattern,
        max_length=max_length,
        action=action,
        reason=reason,
    )


def _parse_pinfold_proxy_policy(data: dict[str, Any], target: Path) -> GuardrailPolicy:
    unknown_top = sorted(set(data) - _PINFOLD_TOP_KEYS)
    if unknown_top:
        raise ConfigError(
            f"invalid mcp guardrail policy {target}: unknown key(s): {', '.join(unknown_top)}"
        )

    try:
        policy_id = data.get("policy_id", "")
        if not isinstance(policy_id, str):
            raise ValueError("policy_id must be a string")

        profile = data.get("profile", "balanced")
        if not isinstance(profile, str) or profile not in _VALID_PROFILES:
            raise ValueError(f"profile must be one of {', '.join(PRESET_NAMES)}")

        default_fallback = "audit" if profile == "audit" else "deny"
        default_action = data.get("default_action", default_fallback)
        if not isinstance(default_action, str) or default_action not in _VALID_DEFAULT_ACTIONS:
            raise ValueError("default_action must be one of deny, audit, allow")

        tools_raw = data.get("tools", [])
        if not isinstance(tools_raw, list):
            raise ValueError("tools must be a list")
        tools = tuple(_parse_pinfold_tool_rule(item, i) for i, item in enumerate(tools_raw))

        servers_raw = data.get("mcp_servers", [])
        if not isinstance(servers_raw, list):
            raise ValueError("mcp_servers must be a list")
        mcp_servers = tuple(
            _parse_pinfold_server_rule(item, i) for i, item in enumerate(servers_raw)
        )

        egress_raw = data.get("egress_allowlist", [])
        egress_allowlist = frozenset(
            h.lower().rstrip(".") for h in _parse_str_list(egress_raw, "egress_allowlist")
        )

        deny_private = data.get("deny_private_and_metadata_ips", True)
        if not isinstance(deny_private, bool):
            raise ValueError("deny_private_and_metadata_ips must be a boolean")

        env_raw = data.get("env_redaction")
        if env_raw is None:
            env_redaction = EnvRedactionPolicy(
                action="audit_only" if profile == "audit" else "strip"
            )
        else:
            if not isinstance(env_raw, dict):
                raise ValueError("env_redaction must be a mapping")
            unknown_env = sorted(set(env_raw) - {"hide_env_vars", "action"})
            if unknown_env:
                raise ValueError(f"unknown key(s) in env_redaction: {', '.join(unknown_env)}")
            hide_vars = _parse_tool_list(
                env_raw.get("hide_env_vars", []), "env_redaction.hide_env_vars"
            )
            env_action = env_raw.get("action", "audit_only" if profile == "audit" else "strip")
            if not isinstance(env_action, str) or env_action not in _VALID_ENV_ACTIONS:
                raise ValueError("env_redaction.action must be 'strip' or 'audit_only'")
            env_redaction = EnvRedactionPolicy(hide_env_vars=hide_vars, action=env_action)

        trifecta_raw = data.get("trifecta_guard")
        if trifecta_raw is None:
            trifecta_guard = TrifectaGuardPolicy(enabled=(profile != "audit"))
        else:
            if not isinstance(trifecta_raw, dict):
                raise ValueError("trifecta_guard must be a mapping")
            unknown_tri = sorted(set(trifecta_raw) - {"enabled", "active_trifectas", "rule"})
            if unknown_tri:
                raise ValueError(f"unknown key(s) in trifecta_guard: {', '.join(unknown_tri)}")
            tri_enabled = trifecta_raw.get("enabled", profile != "audit")
            if not isinstance(tri_enabled, bool):
                raise ValueError("trifecta_guard.enabled must be a boolean")
            active_tri = _parse_str_list(
                trifecta_raw.get("active_trifectas", []), "trifecta_guard.active_trifectas"
            )
            tri_rule = trifecta_raw.get("rule", "deny_exfil_and_exec_when_tainted_and_sensitive")
            if not isinstance(tri_rule, str):
                raise ValueError("trifecta_guard.rule must be a string")
            trifecta_guard = TrifectaGuardPolicy(
                enabled=tri_enabled,
                active_trifectas=active_tri,
                rule=tri_rule,
            )

        arg_rules_raw = data.get("argument_rules", [])
        if not isinstance(arg_rules_raw, list):
            raise ValueError("argument_rules must be a list")
        argument_rules = tuple(_parse_arg_rule(item, i) for i, item in enumerate(arg_rules_raw))

        allowed_paths = _parse_str_list(data.get("allowed_paths", []), "allowed_paths")
        deny_sensitive = data.get("deny_sensitive_paths", True)
        if not isinstance(deny_sensitive, bool):
            raise ValueError("deny_sensitive_paths must be a boolean")

        rate_raw = data.get("rate_limits")
        if rate_raw is None:
            rate_limits = RateLimitPolicy()
        else:
            if not isinstance(rate_raw, dict):
                raise ValueError("rate_limits must be a mapping")
            unknown_rate = sorted(
                set(rate_raw) - {"max_calls_per_minute", "max_calls_per_session", "per_tool"}
            )
            if unknown_rate:
                raise ValueError(f"unknown key(s) in rate_limits: {', '.join(unknown_rate)}")
            max_pm = _parse_optional_positive_int(
                rate_raw.get("max_calls_per_minute"), "rate_limits.max_calls_per_minute"
            )
            max_ps = _parse_optional_positive_int(
                rate_raw.get("max_calls_per_session"), "rate_limits.max_calls_per_session"
            )
            per_tool: dict[str, tuple[int | None, int | None]] = {}
            per_tool_raw = rate_raw.get("per_tool")
            if per_tool_raw is not None:
                if not isinstance(per_tool_raw, dict):
                    raise ValueError("rate_limits.per_tool must be a mapping")
                for tname, cfg in per_tool_raw.items():
                    if not isinstance(tname, str) or not tname.strip():
                        raise ValueError("rate_limits.per_tool keys must be non-empty strings")
                    if not isinstance(cfg, dict):
                        raise ValueError(f"rate_limits.per_tool.{tname} must be a mapping")
                    unk_pt = sorted(set(cfg) - {"max_calls_per_minute", "max_calls_per_session"})
                    if unk_pt:
                        raise ValueError(
                            f"unknown key(s) in rate_limits.per_tool.{tname}: {', '.join(unk_pt)}"
                        )
                    per_tool[tname.strip()] = (
                        _parse_optional_positive_int(
                            cfg.get("max_calls_per_minute"),
                            f"rate_limits.per_tool.{tname}.max_calls_per_minute",
                        ),
                        _parse_optional_positive_int(
                            cfg.get("max_calls_per_session"),
                            f"rate_limits.per_tool.{tname}.max_calls_per_session",
                        ),
                    )
            rate_limits = RateLimitPolicy(
                max_calls_per_minute=max_pm,
                max_calls_per_session=max_ps,
                per_tool=per_tool,
            )

        resp_raw = data.get("response_inspection")
        if resp_raw is None:
            response_inspection = ResponseInspectionPolicy(
                redact_secrets=(profile != "audit"),
                scan_injection=True,
                taint_on_urls=True,
            )
        else:
            if not isinstance(resp_raw, dict):
                raise ValueError("response_inspection must be a mapping")
            unknown_resp = sorted(
                set(resp_raw) - {"redact_secrets", "scan_injection", "taint_on_urls"}
            )
            if unknown_resp:
                raise ValueError(
                    f"unknown key(s) in response_inspection: {', '.join(unknown_resp)}"
                )
            redact = resp_raw.get("redact_secrets", profile != "audit")
            scan_inj = resp_raw.get("scan_injection", True)
            taint_urls = resp_raw.get("taint_on_urls", True)
            if not isinstance(redact, bool):
                raise ValueError("response_inspection.redact_secrets must be a boolean")
            if not isinstance(scan_inj, bool):
                raise ValueError("response_inspection.scan_injection must be a boolean")
            if not isinstance(taint_urls, bool):
                raise ValueError("response_inspection.taint_on_urls must be a boolean")
            response_inspection = ResponseInspectionPolicy(
                redact_secrets=redact,
                scan_injection=scan_inj,
                taint_on_urls=taint_urls,
            )
    except ValueError as exc:
        raise ConfigError(f"invalid mcp guardrail policy {target}: {exc}") from exc

    return GuardrailPolicy(
        api_version=PINFOLD_API_VERSION,
        schema_format="pinfold_proxy",
        policy_id=policy_id,
        profile=profile,
        default_action=default_action,
        mode="warn" if profile == "audit" else "block",
        tools=tools,
        mcp_servers=mcp_servers,
        egress_allowlist=egress_allowlist,
        deny_private_and_metadata_ips=deny_private,
        env_redaction=env_redaction,
        trifecta_guard=trifecta_guard,
        argument_rules=argument_rules,
        allowed_paths=allowed_paths,
        deny_sensitive_paths=deny_sensitive,
        rate_limits=rate_limits,
        response_inspection=response_inspection,
    )


def load_guardrail_policy(path: Path | None) -> GuardrailPolicy | None:
    """Load and validate a Pinfold MCP guardrail JSON or YAML policy file."""
    if path is None:
        return None
    target = path.expanduser()
    assert_no_symlink(target, "mcp guardrail policy")
    raw_bytes = config.read_regular_file_bytes(target, "mcp guardrail policy", _MAX_POLICY_BYTES)
    try:
        text = raw_bytes.decode("utf-8")
        data = _load_policy_mapping(target, text)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ConfigError(f"invalid mcp guardrail policy {target}: {exc}") from exc

    if data.get("schema") == PINFOLD_API_VERSION:
        return _parse_pinfold_proxy_policy(data, target)
    if "apiVersion" in data:
        return _parse_legacy_policy(data, target)

    raise ConfigError(
        f"invalid mcp guardrail policy {target}: "
        f"expected schema={PINFOLD_API_VERSION!r} or apiVersion={PINFOLD_API_VERSION!r}"
    )


def validate_policy_file(path: Path) -> dict[str, Any]:
    """Validate a policy file and return a structured summary dict."""
    policy = load_guardrail_policy(path)
    if policy is None:
        raise ConfigError("policy path must not be None")
    return policy.summary()


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    stripped = host.strip().strip("[]")
    if not stripped:
        return None
    try:
        return ipaddress.ip_address(stripped)
    except ValueError:
        pass
    # Handle legacy integer/hex/octal/short IPv4 literals (e.g. 2130706433, 0x7f000001, 127.1).
    try:
        packed = socket.inet_aton(stripped)
        return ipaddress.IPv4Address(packed)
    except OSError:
        return None


def _normalize_host_idna(host: str) -> str:
    cleaned = host.strip().strip("[]")
    cleaned = cleaned.replace("\u3002", ".").replace("\uff0e", ".").replace("\uff61", ".")
    if not cleaned:
        return ""
    if not cleaned.isascii():
        try:
            cleaned = cleaned.encode("idna").decode("ascii")
        except UnicodeError:
            return ""
    return cleaned.lower().rstrip(".")


def _is_blocked_ip_obj(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and _is_blocked_ip_obj(ip_obj.ipv4_mapped):
            return True
        if ip_obj.sixtofour is not None and _is_blocked_ip_obj(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            for part in ip_obj.teredo:
                if _is_blocked_ip_obj(part):
                    return True
        if ip_obj in _NAT64_PREFIX or ip_obj in _NAT64_LOCAL_PREFIX:
            return True
    return not ip_obj.is_global


def _is_private_or_metadata_host(host: str) -> bool:
    norm = _normalize_host_idna(host)
    if not norm:
        return True
    if norm in _BLOCKED_EXACT_HOSTS:
        return True
    if any(norm.endswith(suffix) for suffix in _INTERNAL_SUFFIXES):
        return True
    ip_obj = _parse_ip_literal(norm)
    if ip_obj is not None:
        return _is_blocked_ip_obj(ip_obj)
    return False


def _host_in_allowlist(host: str, allowlist: frozenset[str]) -> bool:
    norm = _normalize_host_idna(host)
    if not norm:
        return False
    if norm in allowlist:
        return True
    for entry in allowlist:
        if entry.startswith("*.") and len(entry) > 2:
            suffix = entry[1:]
            if norm.endswith(suffix) and norm != entry[2:]:
                return True
    return False


def _check_url_against_policy(
    raw_url: str,
    policy: GuardrailPolicy,
) -> tuple[bool, str | None, str | None]:
    cleaned = raw_url.rstrip("),.;")
    if "\\" in cleaned:
        return False, "URL contains backslash authority ambiguity", "ssrf:backslash_url"
    try:
        parsed = urllib.parse.urlparse(cleaned)
        host = parsed.hostname
    except ValueError:
        return False, "invalid URL syntax", "ssrf:invalid_url"
    if parsed.username is not None or parsed.password is not None:
        return False, "URL must not contain embedded credentials", "ssrf:embedded_credentials"
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return False, f"disallowed URL scheme {scheme!r}", "ssrf:disallowed_scheme"
    if not host:
        return False, "URL missing hostname", "ssrf:missing_host"
    norm_host = _normalize_host_idna(host)
    if not norm_host:
        return False, "invalid URL hostname", "ssrf:invalid_host"
    if policy.deny_private_and_metadata_ips and _is_private_or_metadata_host(norm_host):
        return (
            False,
            f"blocked private/metadata host {norm_host!r}",
            "ssrf:private_or_metadata_host",
        )
    if policy.egress_allowlist and not _host_in_allowlist(norm_host, policy.egress_allowlist):
        return (
            False,
            f"host {norm_host!r} not in egress_allowlist",
            "egress:host_not_allowed",
        )
    return True, None, None


def _collect_arg_strings(
    value: Any, *, max_depth: int, max_strings: int
) -> tuple[list[tuple[str | None, str]], bool]:
    out: list[tuple[str | None, str]] = []
    truncated = False

    def walk(node: Any, key_name: str | None, depth: int) -> None:
        nonlocal truncated
        if truncated:
            return
        if depth > max_depth:
            truncated = True
            return
        if isinstance(node, str):
            if len(out) >= max_strings:
                truncated = True
                return
            out.append((key_name, node))
        elif isinstance(node, dict):
            for k, v in node.items():
                if truncated:
                    return
                if isinstance(k, str):
                    if len(out) >= max_strings:
                        truncated = True
                        return
                    out.append((None, k))
                    walk(v, k, depth + 1)
                else:
                    walk(v, None, depth + 1)
        elif isinstance(node, list):
            for item in node:
                if truncated:
                    return
                walk(item, key_name, depth + 1)

    walk(value, None, 0)
    return out, truncated


def _is_sensitive_path(text: str) -> str | None:
    decoded = urllib.parse.unquote(text)
    norm = decoded.replace("\\", "/")
    for label, pattern in _SENSITIVE_PATH_PATTERNS:
        if pattern.search(norm):
            return label
    return None


def _normalize_candidate_path(raw: str) -> Path:
    expanded = os.path.expanduser(raw.strip())
    return Path(os.path.realpath(os.path.abspath(expanded)))


def _is_within_allowed_paths(raw: str, allowed_paths: tuple[str, ...]) -> bool:
    if any(ord(ch) < 0x20 for ch in raw):
        return False
    candidate = _normalize_candidate_path(raw)
    for base in allowed_paths:
        base_path = _normalize_candidate_path(base)
        try:
            candidate.relative_to(base_path)
            return True
        except ValueError:
            continue
    return False


def _looks_like_path_value(key_name: str | None, text: str) -> bool:
    cleaned = text.strip()
    if len(cleaned) > 4096:
        return False
    if cleaned.lower().startswith(("http://", "https://")):
        return False
    if key_name is not None and key_name.lower() in _PATH_ARG_KEYS:
        return True
    if cleaned.startswith(("/", "~", "./", "../")) or (
        len(cleaned) > 2 and cleaned[1:3] in (":\\", ":/")
    ):
        return True
    return False


class SessionPolicyState:
    """Thread-safe runtime policy state for one MCP server session."""

    def __init__(
        self,
        policy: GuardrailPolicy,
        server_name: str,
        *,
        mode_override: str | None = None,
        base_env: Mapping[str, str] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.policy = policy
        self.server_name = server_name
        if mode_override is not None:
            if mode_override not in MODE_CHOICES:
                raise ValueError(f"mode must be one of {', '.join(MODE_CHOICES)}")
            self.mode = mode_override
        else:
            self.mode = policy.effective_mode(server_name, "block")
        self._audit_only = (self.mode == "warn") or (
            mode_override is None and policy.profile == "audit"
        )
        self._base_env: dict[str, str] = dict(base_env if base_env is not None else os.environ)
        self._clock = clock if clock is not None else time.monotonic
        self._lock = threading.Lock()

        self.untrusted_tainted = False
        self.sensitive_accessed = False

        self._global_calls: deque[float] = deque()
        self._global_session_calls = 0
        self._tool_calls: dict[str, deque[float]] = {}
        self._tool_session_calls: dict[str, int] = {}

        self._compiled_arg_rules: list[tuple[ArgumentRule, re.Pattern[str] | None]] = [
            (rule, re.compile(rule.pattern) if rule.pattern is not None else None)
            for rule in policy.argument_rules
        ]

    def _deny_or_audit(
        self,
        reason: str,
        tags: list[str],
        *,
        action: str = "deny",
    ) -> PolicyDecision:
        unique_tags = tuple(dict.fromkeys(tags))
        if self._audit_only:
            return PolicyDecision(
                allowed=True,
                action="audit",
                reason=reason,
                audit_tags=unique_tags,
            )
        return PolicyDecision(
            allowed=False,
            action=action,
            reason=reason,
            code=ERR_POLICY_DENIED,
            audit_tags=unique_tags,
        )

    def _secret_env_pairs(self) -> list[tuple[str, str]]:
        pairs: list[tuple[str, str]] = []
        for var in sorted(self.policy.env_redaction.hide_env_vars):
            val = self._base_env.get(var, "")
            if len(val) >= 8:
                pairs.append((var, val))
        return pairs

    def child_env_for_policy(self, base_env: Mapping[str, str] | None = None) -> dict[str, str]:
        """Return an environment mapping with protected variables stripped when configured."""
        env = dict(base_env if base_env is not None else self._base_env)
        if self.policy.env_redaction.action == "strip":
            for var in self.policy.env_redaction.hide_env_vars:
                env.pop(var, None)
        return env

    def check_outgoing_secrets(self, arguments: Any) -> PolicyDecision:
        """Scan outgoing tool call arguments for hidden env var values or known tokens."""
        items, truncated = _collect_arg_strings(
            arguments,
            max_depth=_MAX_ARG_SCAN_DEPTH,
            max_strings=_MAX_ARG_SCAN_STRINGS,
        )
        tags: list[str] = []
        if truncated:
            tags.append("argument_scan:truncated")
            return self._deny_or_audit("argument scan truncated", tags)

        secret_pairs = self._secret_env_pairs()
        for _, text in items:
            for var_name, secret_val in secret_pairs:
                if secret_val in text:
                    tags.append(f"secret_leak:env:{var_name}")
            for label, pattern in _SECRET_VALUE_PATTERNS:
                if pattern.search(text):
                    tags.append(f"secret_leak:pattern:{label}")
            if _contains_private_key(text):
                tags.append("secret_leak:pattern:private_key")

        if tags:
            return self._deny_or_audit(
                f"outgoing arguments contain secret material ({', '.join(dict.fromkeys(tags))})",
                tags,
            )
        return PolicyDecision(allowed=True, action="allow")

    def inspect_tool_response(
        self,
        tool_name: str,
        result: Any,
    ) -> tuple[Any, tuple[str, ...]]:
        """Redact secrets, detect injection cues, and taint session on external URLs."""
        cfg = self.policy.response_inspection
        if not (cfg.redact_secrets or cfg.scan_injection or cfg.taint_on_urls):
            return result, ()

        secret_pairs = self._secret_env_pairs() if cfg.redact_secrets else []
        tags: list[str] = []
        mark_tainted = False
        mark_sensitive = False
        nodes_seen = 0
        truncated = False

        def redact_string(text: str) -> str:
            nonlocal mark_tainted, mark_sensitive
            out = text
            if cfg.redact_secrets:
                for var_name, secret_val in secret_pairs:
                    if secret_val in out:
                        mark_sensitive = True
                        tags.append(f"response_secret_redacted:env:{var_name}")
                        out = out.replace(secret_val, f"[REDACTED:{var_name}]")
                for label, pattern in _SECRET_VALUE_PATTERNS:
                    if pattern.search(out):
                        mark_sensitive = True
                        tags.append(f"response_secret_redacted:pattern:{label}")
                        out = pattern.sub(f"[REDACTED:{label}]", out)
                out, had_pem = _redact_private_keys(out)
                if had_pem:
                    mark_sensitive = True
                    tags.append("response_secret_redacted:pattern:private_key")
            if cfg.scan_injection:
                hits = scan_text_injection(text)
                if hits:
                    mark_tainted = True
                    tags.extend(f"response_injection:{h}" for h in hits)
            if cfg.taint_on_urls and _HTTP_URL_RE.search(text):
                mark_tainted = True
                tags.append("response_tainted:external_url")
            return out

        def walk(node: Any, depth: int) -> Any:
            nonlocal nodes_seen, truncated
            nodes_seen += 1
            if depth > _MAX_RESP_SCAN_DEPTH or nodes_seen > _MAX_RESP_SCAN_NODES:
                truncated = True
                return "[REDACTED:response_truncated]" if cfg.redact_secrets else node
            if isinstance(node, str):
                return redact_string(node)
            if isinstance(node, dict):
                out_dict: dict[Any, Any] = {}
                for k, v in node.items():
                    new_k = redact_string(k) if isinstance(k, str) else k
                    out_dict[new_k] = walk(v, depth + 1)
                return out_dict
            if isinstance(node, list):
                return [walk(item, depth + 1) for item in node]
            return node

        sanitized = walk(result, 0)
        if truncated:
            tags.append("response_scan:truncated")
            mark_tainted = True
            if cfg.redact_secrets:
                mark_sensitive = True
        if mark_tainted or mark_sensitive:
            with self._lock:
                if mark_tainted:
                    self.untrusted_tainted = True
                if mark_sensitive:
                    self.sensitive_accessed = True
        return sanitized, tuple(dict.fromkeys(tags))

    def _check_rate_limits(self, tool_name: str) -> tuple[bool, str | None, str | None]:
        rl = self.policy.rate_limits
        now = self._clock()
        cutoff = now - _RATE_WINDOW_SECONDS

        while self._global_calls and self._global_calls[0] <= cutoff:
            self._global_calls.popleft()
        if (
            rl.max_calls_per_minute is not None
            and len(self._global_calls) >= rl.max_calls_per_minute
        ):
            return (
                False,
                f"global rate limit exceeded ({rl.max_calls_per_minute}/min)",
                "rate_limit:global_per_minute",
            )
        if (
            rl.max_calls_per_session is not None
            and self._global_session_calls >= rl.max_calls_per_session
        ):
            return (
                False,
                f"global session call limit exceeded ({rl.max_calls_per_session})",
                "rate_limit:global_per_session",
            )

        tool_limits = rl.per_tool.get(tool_name)
        if tool_limits is None:
            for pat, lim in rl.per_tool.items():
                if any(c in pat for c in "*?[") and fnmatch.fnmatchcase(tool_name, pat):
                    tool_limits = lim
                    break
        if tool_limits is not None:
            t_pm, t_ps = tool_limits
            t_deque = self._tool_calls.setdefault(tool_name, deque())
            while t_deque and t_deque[0] <= cutoff:
                t_deque.popleft()
            if t_pm is not None and len(t_deque) >= t_pm:
                return (
                    False,
                    f"rate limit exceeded for tool {tool_name!r} ({t_pm}/min)",
                    "rate_limit:tool_per_minute",
                )
            t_count = self._tool_session_calls.get(tool_name, 0)
            if t_ps is not None and t_count >= t_ps:
                return (
                    False,
                    f"session call limit exceeded for tool {tool_name!r} ({t_ps})",
                    "rate_limit:tool_per_session",
                )
        return True, None, None

    def _record_call(self, tool_name: str) -> None:
        now = self._clock()
        self._global_calls.append(now)
        self._global_session_calls += 1
        self._tool_calls.setdefault(tool_name, deque()).append(now)
        self._tool_session_calls[tool_name] = self._tool_session_calls.get(tool_name, 0) + 1

    def check_server_target(
        self,
        server_name: str,
        upstream_url: str | None,
        *,
        has_auth: bool = False,
    ) -> PolicyDecision:
        """Validate an MCP server target against `mcp_servers[]`, auth, pinned_host, and egress."""
        tags: list[str] = []
        rule = self.policy.match_server_rule(server_name)
        if rule is not None:
            if rule.action == "deny":
                reason = rule.reason or f"MCP server {server_name!r} denied by policy"
                return self._deny_or_audit(reason, ["server_policy:denied"])
            if rule.action == "ask":
                reason = rule.reason or f"human approval required for MCP server {server_name!r}"
                return self._deny_or_audit(
                    reason, ["server_policy:approval_required"], action="ask"
                )
            if rule.require_auth and not has_auth:
                return self._deny_or_audit(
                    f"MCP server {server_name!r} requires authentication",
                    ["server_policy:auth_required"],
                )
            if rule.pinned_host and upstream_url:
                try:
                    parsed = urllib.parse.urlparse(upstream_url)
                    host = (parsed.hostname or "").lower().rstrip(".")
                except ValueError:
                    return self._deny_or_audit(
                        f"MCP server {server_name!r} has invalid upstream URL",
                        ["server_policy:invalid_url"],
                    )
                if host != rule.pinned_host:
                    return self._deny_or_audit(
                        f"MCP server {server_name!r} host {host!r} does not match pinned_host "
                        f"{rule.pinned_host!r}",
                        ["server_policy:pinned_host_mismatch"],
                    )
            if rule.action == "audit":
                tags.append("server_policy:audit")

        if upstream_url:
            ok, reason, tag = _check_url_against_policy(upstream_url, self.policy)
            if not ok:
                tags.append(tag or "egress:denied")
                return self._deny_or_audit(reason or "upstream URL denied", tags)

        return PolicyDecision(allowed=True, action="allow", audit_tags=tuple(tags))

    def evaluate_tool_call(
        self,
        tool_name: str,
        arguments: Any = None,
    ) -> PolicyDecision:
        """Evaluate a `tools/call` against rules, trifecta, SSRF, paths, secrets, and rates."""
        tags: list[str] = []
        contain_tool = False
        matched_rule = self.policy.match_tool_rule(tool_name)
        caps = matched_rule.capabilities if matched_rule is not None else frozenset()

        # 1. Static legacy + Pinfold rule evaluation.
        srv_legacy = self.policy.servers.get(self.server_name)
        if srv_legacy is not None:
            if _match_tool_name_set(srv_legacy.deny_tools, tool_name):
                return self._deny_or_audit(
                    f"denied for server {self.server_name!r}", ["policy:legacy_server_deny"]
                )
            if srv_legacy.allow_tools is not None and not _match_tool_name_set(
                srv_legacy.allow_tools, tool_name
            ):
                return self._deny_or_audit(
                    f"not in allowlist for server {self.server_name!r}",
                    ["policy:legacy_server_allowlist"],
                )
        if _match_tool_name_set(self.policy.deny_tools, tool_name):
            return self._deny_or_audit("denied by global policy", ["policy:legacy_deny"])
        if self.policy.allow_tools is not None and not _match_tool_name_set(
            self.policy.allow_tools, tool_name
        ):
            return self._deny_or_audit("not in global allowlist", ["policy:legacy_allowlist"])

        if matched_rule is not None:
            eff_action = (
                matched_rule.enforced_action
                if matched_rule.action == "audit" and matched_rule.enforced_action is not None
                else matched_rule.action
            )
            if matched_rule.action == "audit" and self._audit_only:
                tags.append("policy:tool_audit")
            elif eff_action == "deny":
                return self._deny_or_audit(
                    matched_rule.reason or f"tool {tool_name!r} denied by guardrail policy",
                    ["policy:tool_denied"],
                )
            elif eff_action == "ask" or matched_rule.require_human_approval:
                return self._deny_or_audit(
                    matched_rule.reason or f"human approval required for tool {tool_name!r}",
                    ["policy:approval_required"],
                    action="ask",
                )
            elif eff_action == "contain":
                contain_tool = True
                tags.append("policy:tool_contained")
        elif self.policy.schema_format != "legacy_spec":
            if self.policy.default_action == "deny":
                return self._deny_or_audit(
                    f"tool {tool_name!r} denied by default_action",
                    ["policy:default_deny"],
                )
            if self.policy.default_action == "audit":
                tags.append("policy:default_audit")

        # 2. Argument inspection (rules, SSRF/egress, traversal/sensitive paths, secrets).
        args_obj = arguments if arguments is not None else {}
        arg_items, truncated = _collect_arg_strings(
            args_obj,
            max_depth=_MAX_ARG_SCAN_DEPTH,
            max_strings=_MAX_ARG_SCAN_STRINGS,
        )
        if truncated:
            tags.append("argument_scan:truncated")
            return self._deny_or_audit("argument scan exceeded depth or string limit", tags)

        if self._compiled_arg_rules:
            for arg_rule, compiled_re in self._compiled_arg_rules:
                if not _match_pattern(arg_rule.tool, tool_name):
                    continue
                for k_name, val in arg_items:
                    if k_name != arg_rule.arg:
                        continue
                    violated = False
                    if arg_rule.max_length is not None and len(val) > arg_rule.max_length:
                        violated = True
                    if compiled_re is not None and compiled_re.search(val):
                        violated = True
                    if violated:
                        reason = (
                            arg_rule.reason
                            or f"argument {arg_rule.arg!r} violated policy rule for {tool_name!r}"
                        )
                        tag = f"argument_rule:{arg_rule.arg}"
                        if arg_rule.action == "audit":
                            tags.append(tag)
                        else:
                            return self._deny_or_audit(reason, [*tags, tag], action=arg_rule.action)

        touched_sensitive = False
        check_paths = self.policy.deny_sensitive_paths or contain_tool
        for key_name, text in arg_items:
            if "\x00" in text:
                return self._deny_or_audit(
                    "argument contains NUL byte", [*tags, "argument:nul_byte"]
                )
            for match in _URL_RE.finditer(text):
                ok, reason, tag = _check_url_against_policy(match.group(0), self.policy)
                if not ok:
                    return self._deny_or_audit(
                        reason or "URL blocked by egress policy",
                        [*tags, tag or "egress:denied"],
                    )
            if (
                key_name is not None
                and key_name.lower() in _HOST_ARG_KEYS
                and "://" not in text
                and self.policy.deny_private_and_metadata_ips
            ):
                raw_host = text.strip().split("/", 1)[0].split("?", 1)[0]
                if raw_host.startswith("[") and "]" in raw_host:
                    bare_host = raw_host[1 : raw_host.index("]")]
                elif raw_host.count(":") == 1:
                    bare_host = raw_host.split(":", 1)[0]
                else:
                    bare_host = raw_host
                if bare_host and _is_private_or_metadata_host(bare_host):
                    return self._deny_or_audit(
                        f"blocked private/metadata host argument {bare_host!r}",
                        [*tags, "ssrf:private_or_metadata_host"],
                    )
            decoded_text = urllib.parse.unquote(text)
            if _PATH_TRAVERSAL_RE.search(text) or _PATH_TRAVERSAL_RE.search(decoded_text):
                return self._deny_or_audit(
                    "path traversal sequence '..' is not allowed",
                    [*tags, "path:traversal"],
                )
            sens_label = _is_sensitive_path(text)
            if sens_label is None and _looks_like_path_value(key_name, text):
                try:
                    resolved = _normalize_candidate_path(decoded_text)
                except (OSError, ValueError):
                    resolved = None
                if resolved is not None:
                    sens_label = _is_sensitive_path(str(resolved))
            if sens_label is not None:
                touched_sensitive = True
                if check_paths:
                    return self._deny_or_audit(
                        f"access to sensitive path ({sens_label}) denied",
                        [*tags, f"path:sensitive:{sens_label}"],
                    )
            if self.policy.allowed_paths and _looks_like_path_value(key_name, text):
                if not _is_within_allowed_paths(text, self.policy.allowed_paths):
                    return self._deny_or_audit(
                        "path argument outside allowed_paths",
                        [*tags, "path:outside_allowed_paths"],
                    )

        # Outgoing secret check.
        secret_decision = self.check_outgoing_secrets(args_obj)
        if not secret_decision.allowed:
            return PolicyDecision(
                allowed=False,
                action=secret_decision.action,
                reason=secret_decision.reason,
                code=ERR_POLICY_DENIED,
                audit_tags=tuple(dict.fromkeys([*tags, *secret_decision.audit_tags])),
            )
        if secret_decision.audit_tags:
            tags.extend(secret_decision.audit_tags)

        # 3. Dynamic Lethal Trifecta check + state update + rate limits under lock.
        with self._lock:
            effective_sensitive = (
                self.sensitive_accessed or touched_sensitive or bool(caps & READ_SENSITIVE_CAPS)
            )
            if effective_sensitive:
                self.sensitive_accessed = True

            is_explicit_read_only = (
                matched_rule is not None
                and matched_rule.tier == "read_only"
                and not matched_rule.block_on_trifecta
                and not (caps & TRIFECTA_BLOCK_CAPS)
            )
            blocks_trifecta = (
                (matched_rule is not None and matched_rule.block_on_trifecta)
                or bool(caps & TRIFECTA_BLOCK_CAPS)
                or (matched_rule is None and not is_explicit_read_only)
            )
            if (
                self.policy.trifecta_guard.enabled
                and self.untrusted_tainted
                and effective_sensitive
                and blocks_trifecta
            ):
                decision = self._deny_or_audit(
                    f"lethal trifecta guard blocked {tool_name!r} after untrusted input "
                    "and sensitive data access",
                    [*tags, "trifecta:blocked"],
                )
                if not decision.allowed:
                    return decision
                tags.extend(decision.audit_tags)

            rl_ok, rl_reason, rl_tag = self._check_rate_limits(tool_name)
            if not rl_ok:
                decision = self._deny_or_audit(
                    rl_reason or "rate limit exceeded",
                    [*tags, rl_tag or "rate_limit:exceeded"],
                )
                if not decision.allowed:
                    return decision
                tags.extend(decision.audit_tags)

            self._record_call(tool_name)
            if caps & INDIRECT_INPUT_CAPS:
                self.untrusted_tainted = True
            if touched_sensitive or (caps & READ_SENSITIVE_CAPS):
                self.sensitive_accessed = True

        return PolicyDecision(
            allowed=True,
            action="audit" if tags else "allow",
            audit_tags=tuple(dict.fromkeys(tags)),
        )
