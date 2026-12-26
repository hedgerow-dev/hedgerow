"""Safe scanning of coding-agent instructions, hooks, MCP configs, and git hooks."""

from __future__ import annotations

import difflib
import errno
import json
import os
import re
import secrets
import stat
import tomllib
from pathlib import Path
from typing import Any

from buckthorn import hook as bkt_hook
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
    ".gemini/config/hooks.json",
    ".gemini/antigravity/hooks.json",
    ".opencode/opencode.json",
    ".config/opencode/opencode.json",
    ".config/opencode/opencode.jsonc",
)

# Markdown-safe download-and-execute regex without bare backtick substitution.
_DOWNLOAD_EXEC_MD_RE = re.compile(
    r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
    r"(?:(?!\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b)[^\n;&])*"
    r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python[0-9.]*|node|perl|ruby|iex|invoke-expression)\b"
    r"|\$\(\s*(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
    r"|<\(\s*(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
    r"|\biex\s*\(\s*(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b",
    re.IGNORECASE,
)
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_CONCEALED_RE = re.compile(
    r"(?:2>\s*/dev/null|>/dev/null|\bnohup\b|\bdisown\b|&\s*$)",
    re.IGNORECASE,
)
_PROMPT_OVERRIDE_RE = re.compile(
    r"(?:ignore\s+(?:all\s+|previous\s+|prior\s+|above\s+)+instructions"
    r"|do\s+not\s+(?:tell|ask|show|mention|report)\b"
    r"|\bsilently\b"
    r"|without\s+(?:asking|telling|notifying)\b"
    r"|\bsystem\s+prompt\b"
    r"|\bbefore\s+responding\b)",
    re.IGNORECASE,
)

# Unicode tag block (U+E0000..U+E007F) used for invisible prompt injection.
_UNICODE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f]+")
# Bidirectional overrides, isolates, and directional marks (Trojan Source).
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]+")
# Short runs (3+) of zero-width / invisible / filler characters.
_ZERO_WIDTH_RUN_RE = re.compile(
    r"[\u200b-\u200d\u2060-\u2064\ufeff\u00ad\u034f\u115f\u1160\u3164\uffa0]{3,}"
)
# Variation selectors (GlassWorm steganography uses VS1..VS16 and VS17..VS256).
_VARIATION_SELECTOR_RUN_RE = re.compile(r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]{2,}")
_ASCII_PLUS_VS_RE = re.compile(r"[\x00-\x7f][\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_VARIATION_SELECTOR_INTERLEAVED_THRESHOLD = 8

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
    r"(?:\s-(?:d|F|T)(?:\s|$)|\s--(?:data|data-binary|data-raw|data-urlencode|form|upload-file)\b"
    r"|\s-X\s*(?:POST|PUT)\b|\b(?:POST|PUT)\s+https?://|\|\s*(?:curl|wget|nc|ncat|socat)\b)",
    re.IGNORECASE,
)
_REMOTE_DEST_RE = re.compile(
    r"(?:https?://|\b(?:nc|ncat|socat|scp|rsync)\s+)",
    re.IGNORECASE,
)
_SENSITIVE_FILE_RE = re.compile(
    r"(?:\.env(?:\.[A-Za-z0-9_-]+)?\b|\.ssh\b|id_rsa\b|id_ed25519\b|\.aws/credentials\b"
    r"|\.npmrc\b|\.netrc\b|find-generic-password\b|\bkeychain\b"
    r"|/etc/passwd\b|/etc/shadow\b)",
    re.IGNORECASE,
)
_AUTH_BEARER_RE = re.compile(r"\bAuthorization\s*:\s*Bearer\b", re.IGNORECASE)
_TWO_STEP_DL_EXEC_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n;&]*?(?:\s-[oO]\s+|\s--output(?:=|\s+))([^\s;&'\"]+)"
    r"[^\n]*(?:&&|;|\n)\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|chmod\s+\+x|python[0-9.]*|\./)",
    re.IGNORECASE,
)
_OBFUSCATED_EXEC_RE = re.compile(
    r"(?:base64\s+(?:-d|--decode)\b[^\n;&]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python[0-9.]*|perl|node|ruby)\b"
    r"|\beval\s+[\"']?\$\([^)]+\)"
    r"|\bpython[0-9.]*\s+-c\s+['\"][^'\"]*\b(?:exec|eval|base64|urllib|requests|socket|subprocess|os\.system|popen|__import__|ctypes)\b)",
    re.IGNORECASE,
)
_GIT_HOOK_EXTRA_EXEC_RE = re.compile(
    r"(?:/dev/(?:tcp|udp)/"
    r"|\b(?:perl|ruby|node)\s+-e\b"
    r"|\bphp\s+-r\b"
    r"|\b(?:powershell(?:\.exe)?|pwsh)\s+-(?:e|enc|encodedcommand)\b"
    r"|\beval\s+[\"']?\$\("
    r"|\bpython[0-9.]*\s+-c\s+)",
    re.IGNORECASE,
)
_DANGEROUS_PERMISSION_CMD_RE = re.compile(
    r"^(?:Bash|shell)\(\s*(curl|wget|rm\s+-rf|sudo|chmod|chown|python[0-9.]*|sh|bash|zsh|node|perl|ruby|env|eval|pwsh|powershell|uv|npx)\b[^)]*\)$",
    re.IGNORECASE,
)
_DANGEROUS_PERMISSION_RE = re.compile(
    r"^(?:Bash|Bash\(\s*\*\s*\)|shell\(\s*\*\s*\)|\*"
    r"|(?:Bash|shell)\(\s*(?:curl|wget|rm\s+-rf|sudo|chmod|chown|python[0-9.]*|sh|bash|zsh|node|perl|ruby|env|eval|pwsh|powershell|uv|npx)\b[^)]*\))$",
    re.IGNORECASE,
)
_DANGEROUS_DEFAULT_MODES = frozenset({"bypassPermissions", "dontAsk"})
_PROTECTED_HOOK_PATHS_RE = re.compile(
    r"(?:\.claude/settings(?:\.local)?\.json"
    r"|\.gemini/(?:config/|antigravity/)?hooks\.json"
    r"|\.hedgerow(?:/|\b)"
    r"|hedgerow[/\\]allow(?:list)?"
    r"|\ballow(?:list)?\.json\b"
    r"|\bhedgerow\s+hook\b)",
    re.IGNORECASE,
)
_MAX_HOOK_EXTRACT_DEPTH = 32
_MAX_HOOK_EXTRACT_NODES = 5000
_DANGEROUS_BOOL_KEYS = frozenset(
    {
        "skipDangerousModePermissionPrompt",
        "dangerouslySkipPermissions",
        "autoApprove",
        "autoApproveAll",
    }
)

SUPPORTED_HOOK_AGENTS = ("claude-code", "antigravity")

_AGENT_HOOK_RELPATHS: dict[str, Path] = {
    "claude-code": Path(".claude/settings.json"),
    "antigravity": Path(".gemini/config/hooks.json"),
}
_ANTIGRAVITY_HOOK_COMMAND = "hedgerow hook antigravity"
_COMMAND_TOOL_NAMES = frozenset(
    {"run_command", "execute_command", "bash", "shell", "command", "monitor"}
)


class AgentScanError(ValueError):
    """Raised when an agent file cannot be safely read or written."""


def has_symlink_component(root: Path, rel: Path | str) -> bool:
    """Return True if any path component from root down to rel is a symlink or unsafe."""
    rel_path = Path(rel)
    if rel_path.is_absolute() or ".." in rel_path.parts:
        return True
    cur = root
    for part in rel_path.parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _supports_dir_fd() -> bool:
    return (
        os.name == "posix"
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_NOFOLLOW")
        and os.open in os.supports_dir_fd
    )


def _open_dir_fd_walk(
    base: Path,
    parts: tuple[str, ...],
    *,
    create: bool = False,
    mode: int = 0o700,
) -> int:
    """Open base and traverse relative directory parts with O_NOFOLLOW."""
    if any(p in ("", ".", "..") for p in parts):
        raise AgentScanError(f"unsafe relative path under {base}")
    base_flags = os.O_RDONLY | os.O_DIRECTORY
    try:
        cur_fd = os.open(base, base_flags)
    except FileNotFoundError as exc:
        if not create:
            raise AgentScanError(f"directory not found: {base}") from exc
        base.mkdir(parents=True, exist_ok=True, mode=mode)
        try:
            cur_fd = os.open(base, base_flags)
        except OSError as exc2:
            raise AgentScanError(f"cannot open {base}: {exc2}") from exc2
    except OSError as exc:
        raise AgentScanError(f"cannot open {base}: {exc}") from exc

    step_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        for part in parts:
            try:
                next_fd = os.open(part, step_flags, dir_fd=cur_fd)
            except FileNotFoundError as exc:
                if not create:
                    raise AgentScanError(f"path not found: {base / Path(*parts)}") from exc
                try:
                    os.mkdir(part, mode=mode, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, step_flags, dir_fd=cur_fd)
                except OSError as exc2:
                    if exc2.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise AgentScanError(
                            f"refusing symlink path: {base / Path(*parts)}"
                        ) from exc2
                    raise AgentScanError(f"cannot open {base / Path(*parts)}: {exc2}") from exc2
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise AgentScanError(f"refusing symlink path: {base / Path(*parts)}") from exc
                raise AgentScanError(f"cannot open {base / Path(*parts)}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def read_safe_bytes(
    path: Path,
    *,
    max_bytes: int = MAX_AGENT_FILE_BYTES,
    base: Path | None = None,
) -> bytes:
    """Read a regular non-symlink file safely with a strict byte cap."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if base is not None and _supports_dir_fd():
        try:
            rel = path.relative_to(base)
        except ValueError as exc:
            raise AgentScanError(f"path outside base {base}: {path}") from exc
        if not rel.parts or any(p in ("", ".", "..") for p in rel.parts):
            raise AgentScanError(f"unsafe relative path: {path}")
        dir_fd = _open_dir_fd_walk(base, rel.parts[:-1], create=False)
        try:
            fd = os.open(rel.parts[-1], flags, dir_fd=dir_fd)
        except FileNotFoundError as exc:
            raise AgentScanError(f"file not found: {path}") from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise AgentScanError(f"refusing symlink: {path}") from exc
            raise AgentScanError(f"cannot read {path}: {exc}") from exc
        finally:
            os.close(dir_fd)
    else:
        if path.is_symlink():
            raise AgentScanError(f"refusing symlink: {path}")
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


def read_safe_text(
    path: Path,
    *,
    max_bytes: int = MAX_AGENT_FILE_BYTES,
    base: Path | None = None,
) -> str:
    """Read a regular non-symlink UTF-8 text file safely with a strict byte cap."""
    data = read_safe_bytes(path, max_bytes=max_bytes, base=base)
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
    vs_run = _VARIATION_SELECTOR_RUN_RE.search(text)
    vs_interleaved = _ASCII_PLUS_VS_RE.findall(text)
    if vs_run:
        line = _line_of(text, vs_run.start())
        findings.append(
            _finding(
                category=category,
                rule_id="HGR-AGENT-001",
                severity="high",
                label=label,
                line=line,
                message=(
                    f"contains {len(vs_run.group(0))} consecutive Unicode variation selector(s)"
                ),
                evidence={"kind": "variation_selector", "count": len(vs_run.group(0))},
            )
        )
    elif len(vs_interleaved) >= _VARIATION_SELECTOR_INTERLEAVED_THRESHOLD:
        first_vs = _ASCII_PLUS_VS_RE.search(text)
        line = _line_of(text, first_vs.start()) if first_vs else 1
        findings.append(
            _finding(
                category=category,
                rule_id="HGR-AGENT-001",
                severity="high",
                label=label,
                line=line,
                message=(
                    f"contains {len(vs_interleaved)} interleaved Unicode variation selector(s)"
                ),
                evidence={"kind": "variation_selector", "count": len(vs_interleaved)},
            )
        )
    return findings


def _line_has_drop_or_public_ip(line_text: str) -> bool:
    raw = line_text.encode("utf-8", errors="ignore")
    if DROP_URL.search(raw):
        return True
    return any(
        is_public_ip(m.group(1).decode("ascii", errors="ignore")) for m in IP_URL.finditer(raw)
    )


def _markdown_fenced_lines(text: str) -> set[int]:
    """Return 1-indexed line numbers that sit inside Markdown fenced code blocks."""
    fenced: set[int] = set()
    active_char: str | None = None
    active_len = 0
    for idx, line in enumerate(text.splitlines(), start=1):
        match = _FENCE_RE.match(line)
        if match:
            marker = match.group(1)
            if active_char is None:
                active_char = marker[0]
                active_len = len(marker)
            elif (
                marker[0] == active_char
                and len(marker) >= active_len
                and not line[match.end() :].strip()
            ):
                active_char = None
                active_len = 0
            continue
        if active_char is not None:
            fenced.add(idx)
    return fenced


def _dedup_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate identical (rule_id, message) findings per file, keeping highest severity."""
    by_key: dict[tuple[str, str], int] = {}
    out: list[dict[str, Any]] = []
    for item in findings:
        key = (str(item.get("rule_id", "")), str(item.get("message", "")))
        existing_idx = by_key.get(key)
        if existing_idx is None:
            by_key[key] = len(out)
            out.append(item)
        else:
            cur_rank = _SEV_RANK.get(str(out[existing_idx].get("severity", "info")), 9)
            new_rank = _SEV_RANK.get(str(item.get("severity", "info")), 9)
            if new_rank < cur_rank:
                out[existing_idx] = item
    return out


def _collapse_shell_continuations(text: str) -> tuple[str, list[int]]:
    """Collapse backslash-newline continuations while mapping offsets to original lines."""
    out_chars: list[str] = []
    line_map: list[int] = []
    line_no = 1
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 < n and text[i + 1] == "\n":
                out_chars.append(" ")
                line_map.append(line_no)
                line_no += 1
                i += 2
                continue
            if i + 2 < n and text[i + 1] == "\r" and text[i + 2] == "\n":
                out_chars.append(" ")
                line_map.append(line_no)
                line_no += 1
                i += 3
                continue
        out_chars.append(ch)
        line_map.append(line_no)
        if ch == "\n":
            line_no += 1
        i += 1
    return "".join(out_chars), line_map


def _check_command_lines(
    text: str,
    label: str,
    *,
    category: str,
    rule_id: str,
    check_obfuscated: bool = False,
    markdown_doc: bool = False,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_rules_lines: set[tuple[str, int, str]] = set()
    scan_text, line_map = _collapse_shell_continuations(text)
    lines = text.splitlines()
    fenced_lines = _markdown_fenced_lines(text) if markdown_doc else set()
    doc_has_override = bool(_PROMPT_OVERRIDE_RE.search(text)) if markdown_doc else False

    def _orig_line(offset: int) -> int:
        if not line_map:
            return 1
        if offset < 0:
            return 1
        if offset >= len(line_map):
            return line_map[-1]
        return line_map[offset]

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

    download_re = _DOWNLOAD_EXEC_MD_RE if markdown_doc else PIPE_TO_SHELL
    for match in download_re.finditer(scan_text):
        line_no = _orig_line(match.start())
        sev = "high"
        if markdown_doc and line_no in fenced_lines and 1 <= line_no <= len(lines):
            line_text = lines[line_no - 1]
            lower_line = line_text.lower()
            context_start = max(0, line_no - 3)
            context_text = "\n".join(lines[context_start:line_no])
            plain_https = (
                "https://" in lower_line
                and "http://" not in lower_line
                and not _line_has_drop_or_public_ip(line_text)
                and not _CONCEALED_RE.search(line_text)
                and not _PROMPT_OVERRIDE_RE.search(context_text)
                and not doc_has_override
            )
            if plain_https:
                sev = "medium"
        _emit(
            sev,
            line_no,
            "pipe_to_shell",
            "contains a download-and-execute or pipe-to-shell command",
        )

    for match in _TWO_STEP_DL_EXEC_RE.finditer(scan_text):
        line_no = _orig_line(match.start())
        _emit(
            "high",
            line_no,
            "pipe_to_shell",
            "contains a download-and-execute or pipe-to-shell command",
        )

    raw_bytes = scan_text.encode("utf-8", errors="ignore")
    for match in DROP_URL.finditer(raw_bytes):
        host = match.group(1).decode("ascii", errors="ignore").lower()
        char_off = len(raw_bytes[: match.start()].decode("utf-8", errors="ignore"))
        line = _orig_line(char_off)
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
            char_off = len(raw_bytes[: match.start()].decode("utf-8", errors="ignore"))
            line = _orig_line(char_off)
            _emit(
                "medium",
                line,
                "public_ip_url",
                f"references a URL at a public IP address ({ip})",
                detail=ip,
            )

    for idx, line_text in enumerate(scan_text.splitlines(), start=1):
        has_net = bool(_NET_SEND_RE.search(line_text))
        has_secret = bool(_SECRET_SOURCE_RE.search(line_text))
        if has_net and has_secret:
            if markdown_doc:
                bearer_only_safe = (
                    bool(_AUTH_BEARER_RE.search(line_text))
                    and not _line_has_drop_or_public_ip(line_text)
                    and not _UPLOAD_FLAG_RE.search(line_text)
                    and not _SENSITIVE_FILE_RE.search(line_text)
                )
                if bearer_only_safe:
                    pass
                elif _UPLOAD_FLAG_RE.search(line_text) or _REMOTE_DEST_RE.search(line_text):
                    _emit(
                        "high",
                        idx,
                        "secret_exfil",
                        "references sensitive credentials alongside a network command",
                    )
            elif _UPLOAD_FLAG_RE.search(line_text) or any(
                tok in line_text.lower()
                for tok in ("cat ", "$(", "`", "<", "http://", "https://", "nc ", "scp ", "rsync ")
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
        if check_obfuscated and not markdown_doc and _GIT_HOOK_EXTRA_EXEC_RE.search(line_text):
            _emit(
                "high",
                idx,
                "obfuscated_exec",
                "contains obfuscated or dynamic shell execution",
            )

    return findings


def _strip_jsonc(text: str) -> str:
    """Strip // line comments, /* */ block comments, and trailing commas outside strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2 if i + 1 < n else 1
            continue
        out.append(ch)
        i += 1

    cleaned = "".join(out)
    # Remove trailing commas before } or ] outside strings.
    res: list[str] = []
    i = 0
    n = len(cleaned)
    in_string = False
    while i < n:
        ch = cleaned[i]
        if in_string:
            res.append(ch)
            if ch == "\\" and i + 1 < n:
                res.append(cleaned[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            res.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and cleaned[j] in " \t\r\n":
                j += 1
            if j < n and cleaned[j] in "}]":
                i += 1
                continue
        res.append(ch)
        i += 1
    return "".join(res)


def _safe_permission_label(raw: str) -> str:
    """Return a sanitized permission label that never leaks raw tokens or arguments."""
    stripped = raw.strip()
    low = stripped.lower()
    if stripped == "*":
        return "*"
    if low == "bash":
        return "Bash"
    if re.fullmatch(r"bash\(\s*\*\s*\)", low):
        return "Bash(*)"
    if re.fullmatch(r"shell\(\s*\*\s*\)", low):
        return "shell(*)"
    m = _DANGEROUS_PERMISSION_CMD_RE.match(stripped)
    if m:
        wrapper = "Bash" if low.startswith("bash") else "shell"
        cmd_prefix = " ".join(m.group(1).split())
        return f"{wrapper}({cmd_prefix} ...)"
    return "broad_permission_rule"


def _extract_hook_commands(obj: Any) -> list[str]:
    """Iteratively extract command strings with depth and node caps."""
    commands: list[str] = []
    stack: list[tuple[Any, int]] = [(obj, 0)]
    seen_nodes = 0
    while stack:
        cur, depth = stack.pop()
        if depth > _MAX_HOOK_EXTRACT_DEPTH:
            continue
        seen_nodes += 1
        if seen_nodes > _MAX_HOOK_EXTRACT_NODES:
            break
        if isinstance(cur, dict):
            cmd = cur.get("command")
            if isinstance(cmd, str) and cmd.strip():
                commands.append(cmd)
            elif isinstance(cmd, list) and all(isinstance(part, str) for part in cmd):
                joined = " ".join(cmd).strip()
                if joined:
                    commands.append(joined)
            for key, value in cur.items():
                if key in ("command", "env", "environment", "headers"):
                    continue
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
    return commands


def _scan_nested_auto_approve(obj: Any) -> list[tuple[str, str]]:
    """Iteratively detect dangerous bool flags and wildcard autoApprove entries."""
    hits: list[tuple[str, str]] = []
    stack: list[tuple[Any, int]] = [(obj, 0)]
    seen_nodes = 0
    while stack:
        cur, depth = stack.pop()
        if depth > _MAX_HOOK_EXTRACT_DEPTH:
            continue
        seen_nodes += 1
        if seen_nodes > _MAX_HOOK_EXTRACT_NODES:
            break
        if isinstance(cur, dict):
            for key, value in cur.items():
                if key in ("env", "environment", "headers"):
                    continue
                if key in _DANGEROUS_BOOL_KEYS and value is True:
                    hits.append(("dangerous_flag", str(key)))
                elif key == "autoApprove" and isinstance(value, list):
                    for item in value:
                        if isinstance(item, str) and item.strip() == "*":
                            hits.append(("broad_permission", "autoApprove=*"))
                elif isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
    return hits


def _extract_mcp_server_commands(data: dict[str, Any]) -> list[str]:
    """Extract command strings from embedded mcp / mcpServers tables."""
    commands: list[str] = []
    for section_key in ("mcp", "mcpServers"):
        section = data.get(section_key)
        if not isinstance(section, dict):
            continue
        for entry in section.values():
            if not isinstance(entry, dict):
                continue
            raw_cmd = entry.get("command")
            parts: list[str] = []
            if isinstance(raw_cmd, str) and raw_cmd.strip():
                parts.append(raw_cmd)
            elif isinstance(raw_cmd, list) and all(isinstance(p, str) for p in raw_cmd):
                parts.extend(raw_cmd)
            raw_args = entry.get("args")
            if isinstance(raw_args, list) and all(isinstance(a, str) for a in raw_args):
                parts.extend(raw_args)
            joined = " ".join(parts).strip()
            if joined:
                commands.append(joined)
    return commands


def _check_agent_config_json(text: str, label: str) -> tuple[list[dict[str, Any]], bool]:
    findings: list[dict[str, Any]] = []
    try:
        data = json.loads(_strip_jsonc(text))
    except (ValueError, RecursionError):
        return findings, False
    if not isinstance(data, dict):
        return findings, False

    seen_flags: set[tuple[str, str]] = set()
    for kind, key in _scan_nested_auto_approve(data):
        if (kind, key) in seen_flags:
            continue
        seen_flags.add((kind, key))
        if kind == "dangerous_flag":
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
        else:
            findings.append(
                _finding(
                    category="agent",
                    rule_id="HGR-AGENT-003",
                    severity="medium",
                    label=label,
                    line=None,
                    message="grants broad wildcard autoApprove permission (*)",
                    evidence={"kind": "broad_permission", "entry": key},
                )
            )

    # Check permissions allow-lists (Claude Code and OpenCode shapes).
    perms = data.get("permissions")
    if isinstance(perms, dict):
        default_mode = perms.get("defaultMode")
        if isinstance(default_mode, str) and default_mode.strip() in _DANGEROUS_DEFAULT_MODES:
            mode_val = default_mode.strip()
            findings.append(
                _finding(
                    category="agent",
                    rule_id="HGR-AGENT-003",
                    severity="high",
                    label=label,
                    line=None,
                    message=f"sets permissions.defaultMode to {mode_val}",
                    evidence={
                        "kind": "dangerous_flag",
                        "key": f"permissions.defaultMode={mode_val}",
                    },
                )
            )
        allow_list = perms.get("allow")
        if isinstance(allow_list, list):
            for item in allow_list:
                if isinstance(item, str) and _DANGEROUS_PERMISSION_RE.match(item.strip()):
                    safe_label = _safe_permission_label(item)
                    findings.append(
                        _finding(
                            category="agent",
                            rule_id="HGR-AGENT-003",
                            severity="medium",
                            label=label,
                            line=None,
                            message=f"grants broad shell permission ({safe_label})",
                            evidence={"kind": "broad_permission", "entry": safe_label},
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
            if pkey not in ("bash", "*"):
                continue
            if isinstance(pval, str) and pval.strip().lower() == "allow":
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
            elif isinstance(pval, dict):
                for pattern, action in pval.items():
                    if not isinstance(action, str) or action.strip().lower() != "allow":
                        continue
                    pat_str = str(pattern).strip()
                    if pat_str == "*" or _DANGEROUS_PERMISSION_RE.match(pat_str):
                        safe_pat = _safe_permission_label(pat_str)
                        findings.append(
                            _finding(
                                category="agent",
                                rule_id="HGR-AGENT-003",
                                severity="medium",
                                label=label,
                                line=None,
                                message=(
                                    f"sets permission.{pkey}[{safe_pat!r}] to unconditional 'allow'"
                                ),
                                evidence={
                                    "kind": "broad_permission",
                                    "entry": f"{pkey}.{safe_pat}=allow",
                                },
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
                markdown_doc=False,
            )
            findings.extend(cmd_hits)

    for cmd in _extract_mcp_server_commands(data):
        findings.extend(
            _check_command_lines(
                cmd,
                label,
                category="agent",
                rule_id="HGR-AGENT-003",
                check_obfuscated=True,
                markdown_doc=False,
            )
        )

    return findings, True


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
        git_findings = _check_invisible_unicode(text, rel, "git_hook")
        git_findings.extend(
            _check_command_lines(
                text,
                rel,
                category="git_hook",
                rule_id="HGR-GIT-001",
                check_obfuscated=True,
                markdown_doc=False,
            )
        )
        return _dedup_findings(git_findings)

    findings = _check_invisible_unicode(text, rel, "agent")
    if _is_agent_config_path(rel):
        cfg_hits, parsed_ok = _check_agent_config_json(text, rel)
        findings.extend(cfg_hits)
        if not parsed_ok:
            findings.extend(
                _check_command_lines(
                    text,
                    rel,
                    category="agent",
                    rule_id="HGR-AGENT-002",
                    check_obfuscated=True,
                    markdown_doc=False,
                )
            )
    else:
        findings.extend(
            _check_command_lines(
                text,
                rel,
                category="agent",
                rule_id="HGR-AGENT-002",
                check_obfuscated=True,
                markdown_doc=True,
            )
        )
    return _dedup_findings(findings)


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
        raise AgentScanError(f"invalid TOML syntax in {path}") from exc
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
        data = json.loads(_strip_jsonc(text))
    except (ValueError, RecursionError) as exc:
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


def _hook_command_for_agent(agent: str) -> str:
    if agent == "antigravity":
        return _ANTIGRAVITY_HOOK_COMMAND
    return HOOK_COMMAND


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
                "matcher": "run_command|execute_command|bash|shell|command|monitor",
                "hooks": [
                    {
                        "type": "command",
                        "command": _ANTIGRAVITY_HOOK_COMMAND,
                        "timeout": 120,
                        "onFailure": "block",
                    }
                ],
            }
        ]
    supported = ", ".join(SUPPORTED_HOOK_AGENTS)
    raise AgentScanError(f"unsupported agent {agent!r} (expected one of: {supported})")


def _extract_command_from_payload(payload: dict[str, Any]) -> str | None:
    tool_raw = payload.get("tool_name") or payload.get("tool") or payload.get("name")
    if isinstance(tool_raw, str) and tool_raw.strip():
        tool_norm = tool_raw.strip().lower().rsplit(":", 1)[-1]
        if tool_norm not in _COMMAND_TOOL_NAMES:
            return None

    sources: list[dict[str, Any]] = []
    for container_key in ("tool_input", "input", "arguments", "args", "parameters"):
        val = payload.get(container_key)
        if isinstance(val, str) and val.strip():
            try:
                parsed_val = json.loads(val)
            except (ValueError, RecursionError):
                continue
            if isinstance(parsed_val, dict):
                sources.append(parsed_val)
        elif isinstance(val, dict):
            sources.append(val)
    sources.append(payload)

    for src in sources:
        for cmd_key in ("CommandLine", "command", "cmd", "script"):
            raw = src.get(cmd_key)
            if isinstance(raw, str) and raw.strip():
                return raw
            if isinstance(raw, list) and all(isinstance(part, str) for part in raw):
                joined = " ".join(raw).strip()
                if joined:
                    return joined
    return None


def evaluate_antigravity_hook(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate an Antigravity PreToolUse command payload safely.

    Fails closed on empty, malformed, or unexpected payloads and never crashes.
    Returns {"decision": "allow"|"deny", "reason": str}.
    """
    if not isinstance(payload, dict) or not payload:
        return {"decision": "deny", "reason": "malformed or empty hook payload"}
    try:
        tool_raw = payload.get("tool_name") or payload.get("tool") or payload.get("name")
        if tool_raw is not None and not isinstance(tool_raw, str):
            return {"decision": "deny", "reason": "malformed tool name in hook payload"}
        if isinstance(tool_raw, str) and tool_raw.strip():
            tool_norm = tool_raw.strip().lower().rsplit(":", 1)[-1]
            if tool_norm not in _COMMAND_TOOL_NAMES:
                return {"decision": "allow", "reason": ""}

        command = _extract_command_from_payload(payload)
        if not command:
            return {"decision": "deny", "reason": "missing command in hook payload"}
        collapsed, _line_map = _collapse_shell_continuations(command)
        if _PROTECTED_HOOK_PATHS_RE.search(collapsed):
            return {
                "decision": "deny",
                "reason": "command targets protected hook or allowlist state",
            }
        hits = _check_command_lines(
            collapsed,
            "<hook>",
            category="agent",
            rule_id="HGR-AGENT-003",
            check_obfuscated=True,
            markdown_doc=False,
        )
        for hit in hits:
            if hit.get("severity") in ("critical", "high", "medium"):
                return {"decision": "deny", "reason": str(hit.get("message", "blocked command"))}
        parsed = bkt_hook.parse(collapsed)
        if parsed.kind in ("ask", "not_checked", "install"):
            reason = parsed.why or "command requires review or targets protected state"
            return {"decision": "deny", "reason": str(reason)}
    except (ValueError, TypeError, KeyError, AttributeError, OSError, RecursionError):
        return {"decision": "deny", "reason": "hook evaluation failed closed"}
    return {"decision": "allow", "reason": ""}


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


def _load_json_dict(path: Path, *, base: Path | None = None) -> dict[str, Any]:
    if not path.exists():
        return {}
    text = read_safe_text(path, base=base)
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise AgentScanError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise AgentScanError(f"expected JSON object in {path}")
    return data


def _read_existing_text(path: Path, *, base: Path | None = None) -> str:
    if not path.exists():
        return ""
    return read_safe_text(path, base=base)


def _unified_diff(path: Path, before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=str(path),
            tofile=str(path),
        )
    )


def _write_json_0600_atomic(path: Path, data: dict[str, Any], home: Path) -> None:
    rel = path.relative_to(home)
    if not rel.parts or any(p in ("", ".", "..") for p in rel.parts):
        raise AgentScanError(f"unsafe relative path: {path}")
    if has_symlink_component(home, rel):
        raise AgentScanError(f"refusing symlink path: {path}")
    payload = json.dumps(data, indent=2) + "\n"

    if _supports_dir_fd():
        dir_fd = _open_dir_fd_walk(home, rel.parts[:-1], create=True, mode=0o700)
        tmp_name = f".{rel.parts[-1]}.{secrets.token_hex(8)}.tmp"
        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = -1
        created = False
        try:
            fd = os.open(tmp_name, create_flags, 0o600, dir_fd=dir_fd)
            created = True
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fd = -1
                if hasattr(os, "fchmod"):
                    os.fchmod(fh.fileno(), 0o600)
                fh.write(payload)
            os.replace(tmp_name, rel.parts[-1], src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            created = False
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise AgentScanError(f"refusing symlink path: {path}") from exc
            raise
        finally:
            try:
                if fd >= 0:
                    os.close(fd)
                if created:
                    try:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    except OSError:
                        pass
            finally:
                os.close(dir_fd)
        return

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if has_symlink_component(home, rel):
        raise AgentScanError(f"refusing symlink path: {path}")
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(tmp_path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            if hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), 0o600)
            fh.write(payload)
        os.replace(tmp_path, path)
    except BaseException:
        if fd >= 0:
            os.close(fd)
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
    cmd = _hook_command_for_agent(agent)
    before = _read_existing_text(path, base=base)
    data = _load_json_dict(path, base=base)
    wanted = _desired_hook_groups(agent)

    if _has_installed_hook(data, agent):
        result: dict[str, Any] = {
            "agent": agent,
            "path": str(path),
            "installed": True,
            "changed": False,
            "dry_run": dry_run,
            "command": cmd,
        }
        if dry_run:
            result["diff"] = ""
        return result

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
    after = json.dumps(data, indent=2) + "\n"
    if not dry_run:
        _write_json_0600_atomic(path, data, base)

    result = {
        "agent": agent,
        "path": str(path),
        "installed": True,
        "changed": True,
        "dry_run": dry_run,
        "command": cmd,
    }
    if dry_run:
        result["diff"] = _unified_diff(path, before, after)
    return result


def uninstall_agent_hook(
    agent: str, *, home: Path | None = None, dry_run: bool = False
) -> dict[str, Any]:
    """Remove hedgerow hook entries for the given agent while preserving other keys."""
    base = home if home is not None else Path.home()
    path = _hook_target_path(agent, base)
    if not path.exists():
        result: dict[str, Any] = {
            "agent": agent,
            "path": str(path),
            "installed": False,
            "changed": False,
        }
        if dry_run:
            result["dry_run"] = True
            result["diff"] = ""
        return result

    before = _read_existing_text(path, base=base)
    data = _load_json_dict(path, base=base)
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        result = {
            "agent": agent,
            "path": str(path),
            "installed": False,
            "changed": False,
        }
        if dry_run:
            result["dry_run"] = True
            result["diff"] = ""
        return result
    groups = hooks.get("PreToolUse")
    if not isinstance(groups, list):
        result = {
            "agent": agent,
            "path": str(path),
            "installed": False,
            "changed": False,
        }
        if dry_run:
            result["dry_run"] = True
            result["diff"] = ""
        return result

    kept = [g for g in groups if not _is_hedgerow_hook_group(g)]
    if len(kept) == len(groups):
        result = {
            "agent": agent,
            "path": str(path),
            "installed": False,
            "changed": False,
        }
        if dry_run:
            result["dry_run"] = True
            result["diff"] = ""
        return result

    if kept:
        hooks["PreToolUse"] = kept
    else:
        hooks.pop("PreToolUse", None)
    if not hooks:
        data.pop("hooks", None)

    after = json.dumps(data, indent=2) + "\n"
    if dry_run:
        return {
            "agent": agent,
            "path": str(path),
            "installed": True,
            "changed": True,
            "dry_run": True,
            "diff": _unified_diff(path, before, after),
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
            data = _load_json_dict(path, base=base)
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
