"""Read-only workstation audit for global MCP configs, agent files, extensions, and Ollama."""

from __future__ import annotations

import errno
import io
import os
import stat
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from buckthorn import cli as bkt_cli
from buckthorn import findings as bkt_findings
from buckthorn import mcp_config as bkt_mcp
from buckthorn import scan as bkt_scan
from buckthorn import vsix as bkt_vsix
from buckthorn.findings import COVERAGE_RULE_IDS
from hayward.findings import is_coverage_gap
from hayward.scanner import ModelFileScanner

from hedgerow import __version__
from hedgerow.agent_scan import (
    AgentScanError,
    _check_command_lines,
    has_symlink_component,
    parse_codex_mcp_toml,
    parse_opencode_mcp_json,
    read_safe_bytes,
    read_safe_text,
    scan_agent_file,
)
from hedgerow.allow import filter_expired_entries
from hedgerow.config import ConfigError

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_MAX_EXTENSION_FILE_BYTES = 2 * 1024 * 1024
_MAX_EXTENSION_TOTAL_BYTES = 20 * 1024 * 1024
_MAX_OLLAMA_SCAN_BYTES = 64 * 1024 * 1024
_MAX_EXTENSION_FILES = 300
_EXTENSION_SCAN_SUFFIXES = (
    ".js",
    ".mjs",
    ".cjs",
    ".json",
    ".sh",
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
)
_PRUNED_DIRS = frozenset(
    {
        "node_modules",
        ".git",
        "__pycache__",
        "extensions",
        "cache",
        "logs",
        ".tmp",
        "tmp",
        "marketplaces",
        "worktrees",
        "brain",
        "conversations",
        "builtin",
        "backups",
        "file-history",
        "sessions",
        "session-env",
        "shell-snapshots",
        "paste-cache",
        "plans",
        "projects",
        "plugin_data",
        "sidecar_data",
        "media_cas",
        "telemetry",
        "crashes",
        "plugins",
    }
)
_GLOBAL_AGENT_FILES = (
    ".claude/CLAUDE.md",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/AGENTS.md",
    ".gemini/GEMINI.md",
    ".gemini/hooks.json",
    ".gemini/config/hooks.json",
    ".config/opencode/AGENTS.md",
    ".config/opencode/opencode.json",
    ".config/opencode/opencode.jsonc",
    ".cursor/.cursorrules",
)
_GLOBAL_AGENT_DIRS = (
    ".claude/skills",
    ".claude/scheduled-tasks",
    ".codex/skills",
    ".gemini/config/skills",
    ".config/opencode/skills",
    ".cursor/rules",
    ".cursor/skills",
    ".codeium/windsurf/rules",
)
_GLOBAL_AGENT_FILENAMES = frozenset(
    {
        "SKILL.md",
        "CLAUDE.md",
        "AGENTS.md",
        "GEMINI.md",
        ".cursorrules",
        "settings.json",
        "settings.local.json",
        "hooks.json",
        "opencode.json",
        "opencode.jsonc",
    }
)
_EXTENSION_ROOTS = (
    ".vscode/extensions",
    ".cursor/extensions",
    ".windsurf/extensions",
    ".codeium/windsurf/extensions",
)
_GGUF_MAGIC = b"GGUF"


def _severity_value(raw: Any) -> str:
    val = getattr(raw, "value", raw)
    text = str(val).lower()
    return text if text in _SEVERITY_ORDER else "info"


def _rel_label(path: Path, home: Path) -> str:
    try:
        return "~/" + path.relative_to(home).as_posix()
    except ValueError:
        return path.as_posix()


def _claude_desktop_relpaths() -> list[Path]:
    paths = [
        Path("Library/Application Support/Claude/claude_desktop_config.json"),
        Path(".config/Claude/claude_desktop_config.json"),
        Path("AppData/Roaming/Claude/claude_desktop_config.json"),
    ]
    return paths


def _check_mcp_entry_text(
    label: str,
    server_name: str,
    command: str | list[str] | None,
    args: list[str],
    url: str | None,
) -> list[dict[str, Any]]:
    parts: list[str] = []
    if isinstance(command, str):
        parts.append(command)
    elif isinstance(command, list):
        parts.extend(str(p) for p in command)
    parts.extend(str(a) for a in args)
    if url:
        parts.append(url)
    combined = " ".join(parts).strip()
    if not combined:
        return []
    hits = _check_command_lines(
        combined,
        label,
        category="mcp",
        rule_id="HGR-MCP-001",
        check_obfuscated=True,
    )
    for hit in hits:
        hit["artifact"] = server_name
        hit["target"] = f"{label}:{server_name}"
        hit["evidence"]["server"] = server_name
    return hits


def _normalize_bkt_findings(
    category: str,
    label: str,
    results: list[Any],
    allow: list[dict[str, str]],
    ack: list[dict[str, str]],
) -> list[dict[str, Any]]:
    if allow or ack:
        bkt_cli._apply_allowlist(results, allow, ack)
    out: list[dict[str, Any]] = []
    for result in results:
        for f in result.findings:
            out.append(
                {
                    "source": "buckthorn",
                    "category": category,
                    "rule_id": f.rule_id,
                    "severity": _severity_value(f.severity),
                    "file": label,
                    "line": None,
                    "artifact": result.path or None,
                    "member": getattr(f, "file_path", None) or None,
                    "target": f"{label}:{result.path}" if result.path else label,
                    "message": f.message,
                    "coverage_gap": f.rule_id in COVERAGE_RULE_IDS,
                    "evidence": {},
                }
            )
    return out


def _scan_json_mcp_config(
    path: Path,
    label: str,
    client: str,
    *,
    offline: bool,
    allow: list[dict[str, str]],
    ack: list[dict[str, str]],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], str | None]:
    try:
        text = read_safe_text(path)
        entries = bkt_mcp.servers(text)
    except (AgentScanError, OSError, ValueError) as exc:
        return None, [], str(exc)
    if entries is None:
        return None, [], None

    findings: list[dict[str, Any]] = []
    server_names: list[str] = []
    for entry in entries:
        if isinstance(entry, tuple) and len(entry) == 2 and isinstance(entry[1], dict):
            name = str(entry[0])
            spec = entry[1]
            cmd = spec.get("command")
            args = spec.get("args") if isinstance(spec.get("args"), list) else []
            url = spec.get("url") or spec.get("serverUrl")
        elif isinstance(entry, dict):
            name = str(entry.get("name", "unknown"))
            cmd = entry.get("command")
            args = entry.get("args") if isinstance(entry.get("args"), list) else []
            url = entry.get("url") or entry.get("serverUrl")
        else:
            name = str(getattr(entry, "name", "unknown"))
            cmd = getattr(entry, "command", None)
            raw_args = getattr(entry, "args", ())
            args = list(raw_args) if isinstance(raw_args, (list, tuple)) else []
            url = getattr(entry, "url", None) or getattr(entry, "server_url", None)
        server_names.append(name)
        findings.extend(
            _check_mcp_entry_text(
                label,
                name,
                cmd if isinstance(cmd, (str, list)) else None,
                [str(a) for a in args],
                url if isinstance(url, str) else None,
            )
        )

    if not offline and entries:
        try:
            results = bkt_mcp.check(entries)
            findings.extend(_normalize_bkt_findings("mcp", label, results, allow, ack))
        except (OSError, ValueError) as exc:
            return (
                {"client": client, "path": label, "servers": server_names},
                findings,
                str(exc),
            )

    return {"client": client, "path": label, "servers": server_names}, findings, None


def _audit_global_mcp(
    home: Path,
    *,
    offline: bool,
    allow: list[dict[str, str]],
    ack: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, str]]]:
    components: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []

    json_candidates: list[tuple[str, Path]] = [
        ("claude-code", Path(".claude.json")),
        *[("claude-desktop", rel) for rel in _claude_desktop_relpaths()],
        ("antigravity", Path(".gemini/antigravity/mcp_config.json")),
        ("cursor", Path(".cursor/mcp.json")),
        ("windsurf", Path(".codeium/windsurf/mcp_config.json")),
    ]

    for client, rel in json_candidates:
        label = "~/" + rel.as_posix()
        if has_symlink_component(home, rel):
            skipped.append({"target": label, "category": "mcp", "reason": "symlink refused"})
            continue
        candidate = home / rel
        if not candidate.exists():
            continue
        comp, hits, err = _scan_json_mcp_config(
            candidate, label, client, offline=offline, allow=allow, ack=ack
        )
        if comp is not None:
            components.append(comp)
        findings.extend(hits)
        if err:
            skipped.append({"target": label, "category": "mcp", "reason": err})

    # Codex config.toml
    codex_rel = Path(".codex/config.toml")
    codex_label = "~/" + codex_rel.as_posix()
    if has_symlink_component(home, codex_rel):
        skipped.append({"target": codex_label, "category": "mcp", "reason": "symlink refused"})
    elif (home / codex_rel).exists():
        try:
            entries = parse_codex_mcp_toml(home / codex_rel)
            if entries:
                components.append(
                    {
                        "client": "codex",
                        "path": codex_label,
                        "servers": [e["name"] for e in entries],
                        "env_keys": {e["name"]: e["env_keys"] for e in entries if e["env_keys"]},
                    }
                )
            for e in entries:
                findings.extend(
                    _check_mcp_entry_text(codex_label, e["name"], e["command"], e["args"], e["url"])
                )
        except (AgentScanError, OSError, ValueError) as exc:
            skipped.append({"target": codex_label, "category": "mcp", "reason": str(exc)})

    for oc_name in ("opencode.json", "opencode.jsonc"):
        oc_rel = Path(".config/opencode") / oc_name
        oc_label = "~/" + oc_rel.as_posix()
        if has_symlink_component(home, oc_rel):
            skipped.append({"target": oc_label, "category": "mcp", "reason": "symlink refused"})
        elif (home / oc_rel).exists():
            try:
                entries = parse_opencode_mcp_json(home / oc_rel)
                if entries:
                    components.append(
                        {
                            "client": "opencode",
                            "path": oc_label,
                            "servers": [e["name"] for e in entries],
                            "env_keys": {
                                e["name"]: e["env_keys"] for e in entries if e["env_keys"]
                            },
                        }
                    )
                for e in entries:
                    findings.extend(
                        _check_mcp_entry_text(
                            oc_label, e["name"], e["command"], e["args"], e["url"]
                        )
                    )
            except (AgentScanError, OSError, ValueError) as exc:
                skipped.append({"target": oc_label, "category": "mcp", "reason": str(exc)})

    return components, findings, skipped


def _audit_global_agent_files(
    home: Path,
) -> tuple[list[str], list[dict[str, Any]], list[dict[str, str]]]:
    scanned: list[str] = []
    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    seen_paths: set[str] = set()
    home_resolved = home.resolve()

    for rel_str in _GLOBAL_AGENT_FILES:
        rel_path = Path(rel_str)
        label = "~/" + rel_path.as_posix()
        if has_symlink_component(home, rel_path):
            skipped.append({"target": label, "category": "agent", "reason": "symlink refused"})
            continue
        candidate = home / rel_path
        if not candidate.is_file():
            continue
        if label in seen_paths:
            continue
        seen_paths.add(label)
        try:
            if not candidate.resolve().is_relative_to(home_resolved):
                skipped.append({"target": label, "category": "agent", "reason": "outside root"})
                continue
            hits = scan_agent_file(candidate, label=label)
        except (AgentScanError, OSError, ValueError) as exc:
            skipped.append({"target": label, "category": "agent", "reason": str(exc)})
            continue
        scanned.append(label)
        findings.extend(hits)

    for rel_root_str in _GLOBAL_AGENT_DIRS:
        rel_root = Path(rel_root_str)
        if has_symlink_component(home, rel_root):
            skipped.append(
                {
                    "target": "~/" + rel_root.as_posix(),
                    "category": "agent",
                    "reason": "symlink refused",
                }
            )
            continue
        root_dir = home / rel_root
        if not root_dir.is_dir():
            continue
        root_resolved = root_dir.resolve()
        for folder, dirs, files in os.walk(root_dir, followlinks=False):
            dirs[:] = sorted(
                d for d in dirs if d not in _PRUNED_DIRS and not (Path(folder) / d).is_symlink()
            )
            folder_path = Path(folder)
            for name in sorted(files):
                is_rule = name.endswith(".mdc") and "rules" in folder_path.parts
                if name not in _GLOBAL_AGENT_FILENAMES and not is_rule:
                    continue
                candidate = folder_path / name
                label = _rel_label(candidate, home)
                if label in seen_paths:
                    continue
                seen_paths.add(label)
                if candidate.is_symlink():
                    skipped.append(
                        {"target": label, "category": "agent", "reason": "symlink refused"}
                    )
                    continue
                try:
                    if not candidate.resolve().is_relative_to(root_resolved):
                        skipped.append(
                            {"target": label, "category": "agent", "reason": "outside root"}
                        )
                        continue
                    hits = scan_agent_file(candidate, label=label)
                except (AgentScanError, OSError, ValueError) as exc:
                    skipped.append({"target": label, "category": "agent", "reason": str(exc)})
                    continue
                scanned.append(label)
                findings.extend(hits)

    return scanned, findings, skipped


def _read_unpacked_extension_members(ext_dir: Path) -> tuple[list[tuple[str, bytes]], int]:
    """Read bounded source/manifest files from an unpacked IDE extension folder."""
    members: list[tuple[str, bytes]] = []
    total_bytes = 0
    file_count = 0
    skipped_files = 0
    ext_resolved = ext_dir.resolve()

    for folder, dirs, files in os.walk(ext_dir, followlinks=False):
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in ("node_modules", ".git", "__pycache__")
            and not (Path(folder) / d).is_symlink()
        )
        folder_path = Path(folder)
        for name in sorted(files):
            if not name.lower().endswith(_EXTENSION_SCAN_SUFFIXES):
                continue
            candidate = folder_path / name
            if candidate.is_symlink():
                skipped_files += 1
                continue
            if file_count >= _MAX_EXTENSION_FILES or total_bytes >= _MAX_EXTENSION_TOTAL_BYTES:
                skipped_files += 1
                continue
            try:
                if not candidate.resolve().is_relative_to(ext_resolved):
                    skipped_files += 1
                    continue
                data = read_safe_bytes(candidate, max_bytes=_MAX_EXTENSION_FILE_BYTES)
            except (AgentScanError, OSError, ValueError):
                skipped_files += 1
                continue
            if total_bytes + len(data) > _MAX_EXTENSION_TOTAL_BYTES:
                skipped_files += 1
                continue
            rel = candidate.relative_to(ext_dir).as_posix()
            members.append((f"extension/{rel}", data))
            total_bytes += len(data)
            file_count += 1

    return members, skipped_files


def _audit_extensions(
    home: Path,
    allow: list[dict[str, str]],
    ack: list[dict[str, str]],
) -> tuple[list[str], list[dict[str, Any]], list[dict[str, str]]]:
    scanned: list[str] = []
    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []

    for rel_str in _EXTENSION_ROOTS:
        rel_root = Path(rel_str)
        if has_symlink_component(home, rel_root):
            skipped.append(
                {
                    "target": "~/" + rel_root.as_posix(),
                    "category": "extension",
                    "reason": "symlink refused",
                }
            )
            continue
        ext_root = home / rel_root
        if not ext_root.is_dir():
            continue
        for entry in sorted(ext_root.iterdir()):
            label = _rel_label(entry, home)
            if entry.is_symlink():
                skipped.append(
                    {"target": label, "category": "extension", "reason": "symlink refused"}
                )
                continue
            if entry.is_file() and entry.suffix.lower() == ".vsix":
                try:
                    raw = read_safe_bytes(
                        entry, max_bytes=_MAX_EXTENSION_TOTAL_BYTES, base=ext_root
                    )
                    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                        total_uncompressed = sum(info.file_size for info in zf.infolist())
                    if total_uncompressed > _MAX_EXTENSION_TOTAL_BYTES:
                        raise AgentScanError(
                            f"decompressed size exceeds {_MAX_EXTENSION_TOTAL_BYTES} bytes"
                        )
                    members, read_findings = bkt_scan.read_archive(entry, data=raw)
                    vsix_findings = bkt_vsix.scan_vsix(members, read_findings)
                except (AgentScanError, OSError, ValueError, zipfile.BadZipFile) as exc:
                    skipped.append({"target": label, "category": "extension", "reason": str(exc)})
                    continue
                scanned.append(label)
                results = [bkt_findings.Result(entry.name, "", vsix_findings)]
                findings.extend(_normalize_bkt_findings("extension", label, results, allow, ack))
            elif entry.is_dir() and (entry / "package.json").exists():
                if (entry / "package.json").is_symlink():
                    skipped.append(
                        {"target": label, "category": "extension", "reason": "symlink refused"}
                    )
                    continue
                members, skipped_files = _read_unpacked_extension_members(entry)
                if not members:
                    continue
                try:
                    vsix_findings = bkt_vsix.scan_vsix(members, [])
                except (OSError, ValueError) as exc:
                    skipped.append({"target": label, "category": "extension", "reason": str(exc)})
                    continue
                scanned.append(label)
                if skipped_files:
                    skipped.append(
                        {
                            "target": label,
                            "category": "extension",
                            "reason": f"{skipped_files} oversized/unreadable file(s) skipped",
                        }
                    )
                results = [bkt_findings.Result(entry.name, "", vsix_findings)]
                findings.extend(_normalize_bkt_findings("extension", label, results, allow, ack))

    return scanned, findings, skipped


def _read_magic_4_and_id(path: Path) -> tuple[bytes, tuple[int, int]]:
    """Safely read first 4 bytes and (st_dev, st_ino) of a regular non-symlink file."""
    if path.is_symlink():
        raise AgentScanError(f"refusing symlink: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise AgentScanError(f"refusing symlink: {path}") from exc
        raise AgentScanError(f"cannot read {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AgentScanError(f"not a regular file: {path}")
        return os.read(fd, 4), (st.st_dev, st.st_ino)
    finally:
        os.close(fd)


def _read_gguf_prefix_if_magic(path: Path, max_bytes: int) -> bytes | None:
    """Open once with O_NOFOLLOW|O_NONBLOCK; return bounded prefix only if GGUF magic matches."""
    if path.is_symlink():
        raise AgentScanError(f"refusing symlink: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise AgentScanError(f"refusing symlink: {path}") from exc
        raise AgentScanError(f"cannot read {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AgentScanError(f"not a regular file: {path}")
        magic = os.read(fd, 4)
        if magic != _GGUF_MAGIC:
            return None
        chunks = [magic]
        remaining = max_bytes - len(magic)
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _matches_file_id(path: Path, expected_id: tuple[int, int]) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) == expected_id


def _audit_ollama_blobs(
    home: Path,
) -> tuple[list[str], list[dict[str, Any]], list[dict[str, str]]]:
    rel_blobs = Path(".ollama/models/blobs")
    if has_symlink_component(home, rel_blobs):
        return (
            [],
            [],
            [
                {
                    "target": "~/.ollama/models/blobs",
                    "category": "ollama",
                    "reason": "symlink refused",
                }
            ],
        )
    blobs_dir = home / rel_blobs
    if not blobs_dir.is_dir():
        return [], [], []

    scanner = ModelFileScanner()
    scanned: list[str] = []
    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []

    for entry in sorted(blobs_dir.iterdir()):
        if not entry.name.startswith("sha256-"):
            continue
        label = _rel_label(entry, home)
        if entry.is_symlink():
            skipped.append({"target": label, "category": "ollama", "reason": "symlink refused"})
            continue
        try:
            prefix = _read_gguf_prefix_if_magic(entry, _MAX_OLLAMA_SCAN_BYTES)
        except (AgentScanError, OSError) as exc:
            skipped.append({"target": label, "category": "ollama", "reason": str(exc)})
            continue
        if prefix is None:
            continue
        tmp_path: Path | None = None
        try:
            tmp_fd, tmp_name = tempfile.mkstemp(prefix="hedgerow-ollama-", suffix=".gguf")
            tmp_path = Path(tmp_name)
            try:
                if hasattr(os, "fchmod"):
                    os.fchmod(tmp_fd, 0o600)
                with os.fdopen(tmp_fd, "wb") as tf:
                    tf.write(prefix)
            except BaseException:
                raise
            hits = scanner.scan_file(tmp_path)
        except (OSError, ValueError) as exc:
            skipped.append({"target": label, "category": "ollama", "reason": str(exc)})
            continue
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
        scanned.append(label)
        for f in hits:
            evidence: dict[str, Any] = {}
            conf = getattr(f, "confidence", None)
            if conf is not None:
                evidence["confidence"] = getattr(conf, "value", conf)
            cat = getattr(f, "category", None)
            if cat is not None:
                evidence["hayward_category"] = getattr(cat, "value", cat)
            reason = getattr(f, "reason", None)
            if reason:
                evidence["reason"] = str(reason)
            findings.append(
                {
                    "source": "hayward",
                    "category": "model",
                    "rule_id": f.rule_id,
                    "severity": _severity_value(f.severity),
                    "file": label,
                    "line": getattr(f, "line", None),
                    "artifact": entry.name,
                    "member": None,
                    "target": label,
                    "message": f.message,
                    "coverage_gap": is_coverage_gap(f),
                    "evidence": evidence,
                }
            )

    return scanned, findings, skipped


def audit_host(
    *,
    home: Path | None = None,
    offline: bool = True,
    allowlist_path: Path | None = None,
) -> dict[str, Any]:
    """Perform a read-only audit of global MCP configs, agent files, extensions, and Ollama."""
    base = (home if home is not None else Path.home()).resolve()

    allow: list[dict[str, str]] = []
    ack: list[dict[str, str]] = []
    if allowlist_path is not None:
        try:
            allow, ack = bkt_cli._load_allowlist_file(allowlist_path)
        except bkt_cli.InputError as exc:
            raise ConfigError(str(exc)) from exc
        allow = filter_expired_entries(allow)
        ack = filter_expired_entries(ack)

    mcp_components, mcp_findings, mcp_skipped = _audit_global_mcp(
        base, offline=offline, allow=allow, ack=ack
    )
    agent_files, agent_findings, agent_skipped = _audit_global_agent_files(base)
    ext_scanned, ext_findings, ext_skipped = _audit_extensions(base, allow, ack)
    ollama_models, ollama_findings, ollama_skipped = _audit_ollama_blobs(base)

    findings = [*mcp_findings, *agent_findings, *ext_findings, *ollama_findings]
    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f["severity"], 9), f["target"], f["rule_id"]))
    skipped = [*mcp_skipped, *agent_skipped, *ext_skipped, *ollama_skipped]

    has_flag = any(not f["coverage_gap"] for f in findings)
    has_gap = any(f["coverage_gap"] for f in findings)
    if has_flag:
        verdict = "flagged"
    elif has_gap:
        verdict = "not_verified"
    else:
        verdict = "clean"

    server_count = sum(len(c.get("servers", [])) for c in mcp_components)
    return {
        "schema_version": 1,
        "tool": "hedgerow",
        "version": __version__,
        "target": str(base),
        "status": verdict,
        "verdict": verdict,
        "offline": offline,
        "counts": {
            "mcp_configs": len(mcp_components),
            "mcp_servers": server_count,
            "agent_files": len(agent_files),
            "extensions": len(ext_scanned),
            "ollama_models": len(ollama_models),
        },
        "components": {
            "mcp_configs": mcp_components,
            "agent_files": agent_files,
            "extensions": ext_scanned,
            "ollama_models": ollama_models,
        },
        "findings": findings,
        "skipped": skipped,
    }
