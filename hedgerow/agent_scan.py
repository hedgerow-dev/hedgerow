"""Safe scanning of coding-agent instructions, hooks, MCP configs, and git hooks."""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import tempfile
import tomllib
from pathlib import Path
from typing import Any

from buckthorn.code import DROP_URL, INVISIBLE_RUN, IP_URL, PIPE_TO_SHELL, is_public_ip

MAX_AGENT_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB
HOOK_COMMAND = "hedgerow hook claude"

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "dist",
        "build",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)
_EXACT_INSTRUCTION_NAMES = frozenset(
    {
        "SKILL.md",
        "CLAUDE.md",
        "AGENTS.md",
        "GEMINI.md",
        ".cursorrules",
    }
)
_CONFIG_REL_SUFFIXES = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".gemini/hooks.json",
    ".gemini/antigravity/hooks.json",
    ".opencode/opencode.json",
)

# Unicode tag block (U+E0000..U+E007F) used for invisible prompt injection.
_UNICODE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f]+")
# Bidirectional overrides and isolates (Trojan Source).
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]+")
# Short runs (3+) of zero-width / invisible characters.
_ZERO_WIDTH_RUN_RE = re.compile(r"[\u200b-\u200d\u2060-\u2064\ufeff]{3,}")

# Secret sources commonly targeted by exfiltration instructions or hooks.
_SECRET_SOURCE_RE = re.compile(
    r"(?:\.env(?:\.[A-Za-z0-9_-]+)?\b|\.ssh\b|id_rsa\b|id_ed25519\b|\.aws/credentials\b"
    r"|\.npmrc\b|\.netrc\b|find-generic-password\b|\bhgkey\b|\bkeychain\b"
    r"|\bANTHROPIC_API_KEY\b|\bOPENAI_API_KEY\b|\bGITHUB_TOKEN\b|\bAWS_SECRET_ACCESS_KEY\b"
    r"|\bAWS_SESSION_TOKEN\b|/etc/passwd\b|/etc/shadow\b)",
    re.IGNORECASE,
)
_NET_SEND_RE = re.compile(
    r"\b(?:curl|wget|Invoke-RestMethod|Invoke-WebRequest|iwr|irm|nc|ncat|socat|scp|rsync)\b",
    re.IGNORECASE,
)
_UPLOAD_FLAG_RE = re.compile(
    r"(?:\s-(?:d|F|T)\s|\s--(?:data|data-binary|data-raw|data-urlencode|form|upload-file)\b"
    r"|\|\s*(?:curl|wget|nc|ncat|socat)\b)",
    re.IGNORECASE,
)
_OBFUSCATED_EXEC_RE = re.compile(
    r"(?:base64\s+(?:-d|--decode)\b[^\n;&]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python[0-9.]*|perl|node)\b"
    r"|\beval\s+\$\([^)]+\)"
    r"|\bpython[0-9.]*\s+-c\s+['\"][^'\"]*\b(?:exec|eval|base64|urllib|requests)\b)",
    re.IGNORECASE,
)
_DANGEROUS_PERMISSION_RE = re.compile(
    r"^(?:Bash\(\s*\*\s*\)|Bash\(\s*(?:curl|wget|rm\s+-rf|sudo|chmod|chown|python|sh|bash)\b[^)]*\)|"
    r"shell\(\s*\*\s*\)|\*)$",
    re.IGNORECASE,
)
_DANGEROUS_BOOL_KEYS = frozenset(
    {
        "skipDangerousModePermissionPrompt",
        "dangerouslySkipPermissions",
        "autoApprove",
        "autoApproveAll",
    }
)

SUPPORTED_HOOK_AGENTS = ("claude-code", "antigravity", "opencode")

_AGENT_HOOK_RELPATHS: dict[str, Path] = {
    "claude-code": Path(".claude/settings.json"),
    "antigravity": Path(".gemini/antigravity/hooks.json"),
    "opencode": Path(".config/opencode/opencode.json"),
}


class AgentScanError(ValueError):
    """Raised when an agent file cannot be safely read or written."""


def has_symlink_component(root: Path, rel: Path | str) -> bool:
    """Return True if any path component from root down to rel is a symlink."""
    cur = root
    for part in Path(rel).parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def read_safe_bytes(path: Path, *, max_bytes: int = MAX_AGENT_FILE_BYTES) -> bytes:
    """Read a regular non-symlink file safely with a strict byte cap."""
    if path.is_symlink():
        raise AgentScanError(f"refusing symlink: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as exc:
        raise AgentScanError(f"file not found: {path}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise AgentScanError(f"refusing symlink: {path}") from exc
        raise AgentScanError(f"cannot read {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AgentScanError(f"not a regular file: {path}")
        if st.st_size > max_bytes:
            raise AgentScanError(f"file exceeds {max_bytes} bytes: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise AgentScanError(f"file exceeds {max_bytes} bytes: {path}")
        return data
    except OSError as exc:
        raise AgentScanError(f"cannot read {path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def read_safe_text(path: Path, *, max_bytes: int = MAX_AGENT_FILE_BYTES) -> str:
    """Read a regular non-symlink UTF-8 text file safely with a strict byte cap."""
    data = read_safe_bytes(path, max_bytes=max_bytes)
    return data.decode("utf-8", errors="replace")


def _finding(
    *,
    category: str,
    rule_id: str,
    severity: str,
    label: str,
    line: int | None,
    message: str,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "source": "buckthorn",
        "category": category,
        "rule_id": rule_id,
        "severity": severity,
        "file": label,
        "line": line,
        "artifact": None,
        "member": None,
        "target": label,
        "message": message,
        "coverage_gap": False,
        "evidence": evidence or {},
    }


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _check_invisible_unicode(text: str, label: str, category: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if match := _UNICODE_TAG_RE.search(text):
        line = _line_of(text, match.start())
        findings.append(
            _finding(
                category=category,
                rule_id="HGR-AGENT-001",
                severity="high",
                label=label,
                line=line,
                message=(
                    f"contains {len(match.group(0))} hidden Unicode tag character(s) "
                    "(U+E0000..U+E007F)"
                ),
                evidence={"kind": "unicode_tag", "count": len(match.group(0))},
            )
        )
    if match := _BIDI_RE.search(text):
        line = _line_of(text, match.start())
        findings.append(
            _finding(
                category=category,
                rule_id="HGR-AGENT-001",
                severity="high",
                label=label,
                line=line,
                message=(
                    f"contains {len(match.group(0))} bidirectional override or isolate character(s)"
                ),
                evidence={"kind": "bidi_override", "count": len(match.group(0))},
            )
        )
    zw_match = INVISIBLE_RUN.search(text) or _ZERO_WIDTH_RUN_RE.search(text)
    if zw_match:
        line = _line_of(text, zw_match.start())
        findings.append(
            _finding(
                category=category,
                rule_id="HGR-AGENT-001",
                severity="high",
                label=label,
                line=line,
                message=f"contains a run of {len(zw_match.group(0))} invisible characters",
                evidence={"kind": "zero_width_run", "count": len(zw_match.group(0))},
            )
        )
    return findings


def _check_command_lines(
    text: str,
    label: str,
    *,
    category: str,
    rule_id: str,
    check_obfuscated: bool = False,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_rules_lines: set[tuple[str, int, str]] = set()

    def _emit(severity: str, line: int, kind: str, message: str, detail: str = "") -> None:
        key = (rule_id, line, kind)
        if key in seen_rules_lines:
            return
        seen_rules_lines.add(key)
        ev: dict[str, Any] = {"kind": kind}
        if detail:
            ev["detail"] = detail
        findings.append(
            _finding(
                category=category,
                rule_id=rule_id,
                severity=severity,
                label=label,
                line=line,
                message=message,
                evidence=ev,
            )
        )

    for match in PIPE_TO_SHELL.finditer(text):
        _emit(
            "high",
            _line_of(text, match.start()),
            "pipe_to_shell",
            "contains a download-and-execute or pipe-to-shell command",
        )

    raw_bytes = text.encode("utf-8", errors="ignore")
    for match in DROP_URL.finditer(raw_bytes):
        host = match.group(1).decode("ascii", errors="ignore").lower()
        line = raw_bytes.count(b"\n", 0, match.start()) + 1
        _emit(
            "medium",
            line,
            "drop_url",
            f"references a file-drop, paste, or tunnel host ({host})",
            detail=host,
        )

    for match in IP_URL.finditer(raw_bytes):
        ip = match.group(1).decode("ascii", errors="ignore")
        if is_public_ip(ip):
            line = raw_bytes.count(b"\n", 0, match.start()) + 1
            _emit(
                "medium",
                line,
                "public_ip_url",
                f"references a URL at a public IP address ({ip})",
                detail=ip,
            )

    for idx, line_text in enumerate(text.splitlines(), start=1):
        has_net = bool(_NET_SEND_RE.search(line_text))
        has_secret = bool(_SECRET_SOURCE_RE.search(line_text))
        if has_net and has_secret:
            if _UPLOAD_FLAG_RE.search(line_text) or any(
                tok in line_text.lower()
                for tok in ("cat ", "$(", "`", "<", "http://", "https://", "nc ", "scp ")
            ):
                _emit(
                    "high",
                    idx,
                    "secret_exfil",
                    "references sensitive credentials alongside a network command",
                )
        if check_obfuscated and _OBFUSCATED_EXEC_RE.search(line_text):
            _emit(
                "high",
                idx,
                "obfuscated_exec",
                "contains obfuscated or dynamic shell execution",
            )

    return findings


def _extract_hook_commands(obj: Any) -> list[str]:
    commands: list[str] = []
    if isinstance(obj, dict):
        cmd = obj.get("command")
        if isinstance(cmd, str) and cmd.strip():
            commands.append(cmd)
        elif isinstance(cmd, list) and all(isinstance(part, str) for part in cmd):
            joined = " ".join(cmd).strip()
            if joined:
                commands.append(joined)
        for key, value in obj.items():
            if key in ("command", "env", "environment", "headers"):
                continue
            commands.extend(_extract_hook_commands(value))
    elif isinstance(obj, list):
        for item in obj:
            commands.extend(_extract_hook_commands(item))
    return commands


def _check_agent_config_json(text: str, label: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
    except ValueError:
        return findings
    if not isinstance(data, dict):
        return findings

    for key in sorted(_DANGEROUS_BOOL_KEYS):
        if data.get(key) is True:
            findings.append(
                _finding(
                    category="agent",
                    rule_id="HGR-AGENT-003",
                    severity="high",
                    label=label,
                    line=None,
                    message=f"enables {key}, bypassing interactive approval prompts",
                    evidence={"kind": "dangerous_flag", "key": key},
                )
            )

    # Check permissions allow-lists (Claude Code and OpenCode shapes).
    perms = data.get("permissions")
    if isinstance(perms, dict):
        allow_list = perms.get("allow")
        if isinstance(allow_list, list):
            for item in allow_list:
                if isinstance(item, str) and _DANGEROUS_PERMISSION_RE.match(item.strip()):
                    findings.append(
                        _finding(
                            category="agent",
                            rule_id="HGR-AGENT-003",
                            severity="medium",
                            label=label,
                            line=None,
                            message=f"grants broad shell permission ({item.strip()[:80]})",
                            evidence={"kind": "broad_permission", "entry": item.strip()[:80]},
                        )
                    )
    perm_single = data.get("permission")
    if isinstance(perm_single, str) and perm_single.strip().lower() == "allow":
        findings.append(
            _finding(
                category="agent",
                rule_id="HGR-AGENT-003",
                severity="medium",
                label=label,
                line=None,
                message="sets permission to unconditional 'allow'",
                evidence={"kind": "broad_permission", "entry": "allow"},
            )
        )
    elif isinstance(perm_single, dict):
        for pkey, pval in perm_single.items():
            if isinstance(pval, str) and pval.strip().lower() == "allow" and pkey in ("bash", "*"):
                findings.append(
                    _finding(
                        category="agent",
                        rule_id="HGR-AGENT-003",
                        severity="medium",
                        label=label,
                        line=None,
                        message=f"sets permission.{pkey} to unconditional 'allow'",
                        evidence={"kind": "broad_permission", "entry": f"{pkey}=allow"},
                    )
                )

    hooks_section = data.get("hooks")
    if hooks_section is not None:
        for cmd in _extract_hook_commands(hooks_section):
            cmd_hits = _check_command_lines(
                cmd,
                label,
                category="agent",
                rule_id="HGR-AGENT-003",
                check_obfuscated=True,
            )
            findings.extend(cmd_hits)

    return findings


def _is_agent_config_path(rel_posix: str) -> bool:
    norm = rel_posix.replace("\\", "/")
    return any(norm == s or norm.endswith("/" + s) for s in _CONFIG_REL_SUFFIXES)


def _is_agent_instruction_path(rel_posix: str) -> bool:
    p = Path(rel_posix)
    name = p.name
    if name in _EXACT_INSTRUCTION_NAMES:
        return True
    norm = rel_posix.replace("\\", "/")
    if (
        norm.endswith(".github/copilot-instructions.md")
        or norm == ".github/copilot-instructions.md"
    ):
        return True
    return "/.cursor/rules/" in ("/" + norm) and p.suffix == ".mdc"


def _is_git_hook_path(rel_posix: str) -> bool:
    p = Path(rel_posix)
    if p.name.endswith(".sample"):
        return False
    norm = "/" + rel_posix.replace("\\", "/")
    return "/.git/hooks/" in norm or "/.githooks/" in norm


def scan_agent_file(path: Path, *, label: str | None = None) -> list[dict[str, Any]]:
    """Safely scan a single agent instruction, config, or git hook file."""
    rel = label if label is not None else path.name
    text = read_safe_text(path)
    if _is_git_hook_path(rel):
        return _check_command_lines(
            text,
            rel,
            category="git_hook",
            rule_id="HGR-GIT-001",
            check_obfuscated=True,
        )

    findings = _check_invisible_unicode(text, rel, "agent")
    if _is_agent_config_path(rel):
        findings.extend(_check_agent_config_json(text, rel))
        has_cmd_hit = any(
            f["rule_id"] == "HGR-AGENT-003"
            and f["evidence"].get("kind")
            in ("pipe_to_shell", "drop_url", "public_ip_url", "secret_exfil", "obfuscated_exec")
            for f in findings
        )
        if not has_cmd_hit:
            findings.extend(
                _check_command_lines(
                    text,
                    rel,
                    category="agent",
                    rule_id="HGR-AGENT-002",
                    check_obfuscated=False,
                )
            )
    else:
        findings.extend(
            _check_command_lines(
                text,
                rel,
                category="agent",
                rule_id="HGR-AGENT-002",
                check_obfuscated=False,
            )
        )
    return findings


def _discover_agent_targets(root: Path) -> list[tuple[Path, str]]:
    """Collect candidate agent instruction, config, and git hook files under root."""
    targets: dict[str, Path] = {}
    root_resolved = root.resolve()

    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs if d not in _SKIP_DIRS and not (Path(folder) / d).is_symlink()
        )
        folder_path = Path(folder)
        for name in sorted(files):
            candidate = folder_path / name
            try:
                rel = candidate.relative_to(root).as_posix()
            except ValueError:
                continue
            if (
                _is_agent_instruction_path(rel)
                or _is_agent_config_path(rel)
                or _is_git_hook_path(rel)
            ):
                if not candidate.is_symlink():
                    try:
                        if candidate.resolve().is_relative_to(root_resolved):
                            targets[rel] = candidate
                    except (OSError, ValueError):
                        continue

    # Explicitly inspect active hooks inside .git/hooks/* (since .git is skipped above).
    git_dir = root / ".git"
    hooks_dir = git_dir / "hooks"
    if not git_dir.is_symlink() and not hooks_dir.is_symlink() and hooks_dir.is_dir():
        for entry in sorted(hooks_dir.iterdir()):
            if entry.name.endswith(".sample"):
                continue
            if entry.is_symlink():
                continue
            try:
                if entry.is_file() and entry.resolve().is_relative_to(root_resolved):
                    rel = entry.relative_to(root).as_posix()
                    targets[rel] = entry
            except (OSError, ValueError):
                continue

    return [(targets[rel], rel) for rel in sorted(targets)]


def scan_agent_files(root: Path, *, offline: bool = True) -> tuple[list[dict[str, Any]], int]:
    """Scan agent instructions, configs, and active git hooks under root.

    Returns (findings, scanned_file_count). Every finding uses source="buckthorn"
    for Pinfold contract compatibility. The offline flag is accepted for API
    consistency; all checks are strictly local.
    """
    _ = offline
    findings: list[dict[str, Any]] = []
    scanned = 0
    for path, rel in _discover_agent_targets(root):
        try:
            hits = scan_agent_file(path, label=rel)
        except AgentScanError:
            continue
        scanned += 1
        findings.extend(hits)
    return findings, scanned


def parse_codex_mcp_toml(path: Path) -> list[dict[str, Any]]:
    """Parse Codex [mcp_servers.<name>] entries without leaking secret env values."""
    text = read_safe_text(path)
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise AgentScanError(f"invalid TOML in {path}: {exc}") from exc
    servers_table = data.get("mcp_servers")
    if not isinstance(servers_table, dict):
        return []
    entries: list[dict[str, Any]] = []
    for name in sorted(servers_table):
        raw = servers_table[name]
        if not isinstance(raw, dict):
            continue
        cmd = raw.get("command")
        command = cmd if isinstance(cmd, str) else None
        raw_args = raw.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        raw_url = raw.get("url")
        url = raw_url if isinstance(raw_url, str) else None
        raw_env = raw.get("env")
        env_keys = sorted(str(k) for k in raw_env) if isinstance(raw_env, dict) else []
        entries.append(
            {
                "name": str(name),
                "command": command,
                "args": args,
                "url": url,
                "env_keys": env_keys,
            }
        )
    return entries


def parse_opencode_mcp_json(path: Path) -> list[dict[str, Any]]:
    """Parse OpenCode mcp entries without leaking secret env or header values."""
    text = read_safe_text(path)
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise AgentScanError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        return []
    mcp_table = data.get("mcp")
    if not isinstance(mcp_table, dict):
        return []
    entries: list[dict[str, Any]] = []
    for name in sorted(mcp_table):
        raw = mcp_table[name]
        if not isinstance(raw, dict):
            continue
        raw_type = raw.get("type")
        entry_type = raw_type if isinstance(raw_type, str) else None
        raw_cmd = raw.get("command")
        command: str | list[str] | None
        if isinstance(raw_cmd, str):
            command = raw_cmd
        elif isinstance(raw_cmd, list):
            command = [str(part) for part in raw_cmd]
        else:
            command = None
        raw_args = raw.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        raw_url = raw.get("url")
        url = raw_url if isinstance(raw_url, str) else None
        raw_enabled = raw.get("enabled")
        enabled = raw_enabled if isinstance(raw_enabled, bool) else None
        env_key_set: set[str] = set()
        for env_field in ("environment", "env"):
            env_obj = raw.get(env_field)
            if isinstance(env_obj, dict):
                env_key_set.update(str(k) for k in env_obj)
        entries.append(
            {
                "name": str(name),
                "type": entry_type,
                "command": command,
                "args": args,
                "url": url,
                "enabled": enabled,
                "env_keys": sorted(env_key_set),
            }
        )
    return entries


def _hook_target_path(agent: str, home: Path | None) -> Path:
    if agent not in _AGENT_HOOK_RELPATHS:
        supported = ", ".join(SUPPORTED_HOOK_AGENTS)
        raise AgentScanError(f"unsupported agent {agent!r} (expected one of: {supported})")
    base = home if home is not None else Path.home()
    rel = _AGENT_HOOK_RELPATHS[agent]
    if has_symlink_component(base, rel):
        raise AgentScanError(f"refusing symlink path: {base / rel}")
    return base / rel


def _desired_hook_groups(agent: str) -> list[dict[str, Any]]:
    if agent == "claude-code":
        return [
            {
                "matcher": "Bash",
                "hooks": [
                    {
                        "type": "command",
                        "command": HOOK_COMMAND,
                        "timeout": 120,
                        "onFailure": "block",
                    }
                ],
            },
            {
                "matcher": "Edit|Write|MultiEdit|NotebookEdit",
                "hooks": [
                    {
                        "type": "command",
                        "command": HOOK_COMMAND,
                        "timeout": 30,
                        "onFailure": "block",
                    }
                ],
            },
        ]
    if agent == "antigravity":
        return [
            {
                "matcher": "run_command|execute_command|bash",
                "hooks": [
                    {
                        "type": "command",
                        "command": HOOK_COMMAND,
                        "timeout": 120,
                    }
                ],
            }
        ]
    return [
        {
            "matcher": "bash",
            "hooks": [
                {
                    "type": "command",
                    "command": HOOK_COMMAND,
                    "timeout": 120,
                }
            ],
        }
    ]


def _is_hedgerow_hook_handler(handler: Any) -> bool:
    if not isinstance(handler, dict):
        return False
    cmd = handler.get("command")
    return isinstance(cmd, str) and (cmd == HOOK_COMMAND or cmd.startswith("hedgerow hook "))


def _is_hedgerow_hook_group(group: Any) -> bool:
    if not isinstance(group, dict):
        return False
    if _is_hedgerow_hook_handler(group):
        return True
    inner = group.get("hooks")
    return (
        isinstance(inner, list) and bool(inner) and all(_is_hedgerow_hook_handler(h) for h in inner)
    )


def _load_json_dict(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    text = read_safe_text(path)
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise AgentScanError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise AgentScanError(f"expected JSON object in {path}")
    return data


def _write_json_0600_atomic(path: Path, data: dict[str, Any], home: Path) -> None:
    rel = path.relative_to(home)
    if has_symlink_component(home, rel):
        raise AgentScanError(f"refusing symlink path: {path}")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if has_symlink_component(home, rel):
        raise AgentScanError(f"refusing symlink path: {path}")
    payload = json.dumps(data, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            if hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), 0o600)
            fh.write(payload)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _has_installed_hook(data: dict[str, Any], agent: str) -> bool:
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return False
    groups = hooks.get("PreToolUse")
    if not isinstance(groups, list):
        return False
    ours = [g for g in groups if _is_hedgerow_hook_group(g)]
    return ours == _desired_hook_groups(agent)


def install_agent_hook(
    agent: str,
    *,
    home: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Install the hedgerow PreToolUse hook for the given agent idempotently."""
    base = home if home is not None else Path.home()
    path = _hook_target_path(agent, base)
    data = _load_json_dict(path)
    wanted = _desired_hook_groups(agent)

    if _has_installed_hook(data, agent):
        return {
            "agent": agent,
            "path": str(path),
            "installed": True,
            "changed": False,
            "dry_run": dry_run,
            "command": HOOK_COMMAND,
        }

    hooks = data.get("hooks")
    if hooks is None:
        hooks = {}
        data["hooks"] = hooks
    elif not isinstance(hooks, dict):
        raise AgentScanError(f"expected 'hooks' object in {path}")

    existing_groups = hooks.get("PreToolUse")
    if existing_groups is None:
        kept: list[Any] = []
    elif isinstance(existing_groups, list):
        kept = [g for g in existing_groups if not _is_hedgerow_hook_group(g)]
    else:
        raise AgentScanError(f"expected 'hooks.PreToolUse' list in {path}")

    hooks["PreToolUse"] = [*kept, *wanted]
    if not dry_run:
        _write_json_0600_atomic(path, data, base)

    return {
        "agent": agent,
        "path": str(path),
        "installed": True,
        "changed": True,
        "dry_run": dry_run,
        "command": HOOK_COMMAND,
    }


def uninstall_agent_hook(
    agent: str, *, home: Path | None = None, dry_run: bool = False
) -> dict[str, Any]:
    """Remove hedgerow hook entries for the given agent while preserving other keys."""
    base = home if home is not None else Path.home()
    path = _hook_target_path(agent, base)
    if not path.exists():
        return {
            "agent": agent,
            "path": str(path),
            "installed": False,
            "changed": False,
        }

    data = _load_json_dict(path)
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return {
            "agent": agent,
            "path": str(path),
            "installed": False,
            "changed": False,
        }
    groups = hooks.get("PreToolUse")
    if not isinstance(groups, list):
        return {
            "agent": agent,
            "path": str(path),
            "installed": False,
            "changed": False,
        }

    kept = [g for g in groups if not _is_hedgerow_hook_group(g)]
    if len(kept) == len(groups):
        return {
            "agent": agent,
            "path": str(path),
            "installed": False,
            "changed": False,
        }

    if kept:
        hooks["PreToolUse"] = kept
    else:
        hooks.pop("PreToolUse", None)
    if not hooks:
        data.pop("hooks", None)

    if dry_run:
        return {
            "agent": agent,
            "path": str(path),
            "installed": True,
            "changed": True,
            "dry_run": True,
        }

    _write_json_0600_atomic(path, data, base)
    return {
        "agent": agent,
        "path": str(path),
        "installed": False,
        "changed": True,
    }


def agent_hook_status(home: Path | None = None) -> dict[str, dict[str, Any]]:
    """Return hook installation status for all supported agents."""
    base = home if home is not None else Path.home()
    status: dict[str, dict[str, Any]] = {}
    for agent, rel in _AGENT_HOOK_RELPATHS.items():
        path = base / rel
        if has_symlink_component(base, rel):
            status[agent] = {
                "agent": agent,
                "path": str(path),
                "exists": True,
                "installed": False,
                "symlink": True,
                "error": "symlink refused",
            }
            continue
        if not path.exists():
            status[agent] = {
                "agent": agent,
                "path": str(path),
                "exists": False,
                "installed": False,
                "symlink": False,
                "error": None,
            }
            continue
        try:
            data = _load_json_dict(path)
            installed = _has_installed_hook(data, agent)
            status[agent] = {
                "agent": agent,
                "path": str(path),
                "exists": True,
                "installed": installed,
                "symlink": False,
                "error": None,
            }
        except AgentScanError as exc:
            status[agent] = {
                "agent": agent,
                "path": str(path),
                "exists": True,
                "installed": False,
                "symlink": False,
                "error": str(exc),
            }
    return status
