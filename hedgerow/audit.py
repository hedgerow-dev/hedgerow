"""Unified repository audit combining Hayward model scans with Buckthorn checks."""

from __future__ import annotations

import importlib.metadata
import json
import os
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

from buckthorn import cli as bkt_cli
from buckthorn import hf as bkt_hf
from buckthorn import init as bkt_init
from buckthorn import lock as bkt_lock
from buckthorn import mcp_config as bkt_mcp
from buckthorn import osv as bkt_osv
from buckthorn.findings import COVERAGE_RULE_IDS
from hayward.findings import is_coverage_gap
from hayward.scanner import ModelFileScanner

from hedgerow import __version__
from hedgerow.agent_scan import AgentScanError, read_safe_text, scan_agent_files
from hedgerow.allow import filter_expired_entries
from hedgerow.config import ConfigError, HedgerowConfig
from hedgerow.daemon import resolve_osv_snapshot

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "warning",
    "info": "note",
}
_MCP_CANDIDATES = (
    ".mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    "claude_desktop_config.json",
)
_MODEL_EXCLUDES = [
    ".git/**",
    ".venv/**",
    "venv/**",
    "node_modules/**",
    "__pycache__/**",
    "dist/**",
    "build/**",
    *_MCP_CANDIDATES,
]


class AuditError(ValueError):
    """Raised when an audit target cannot be read."""


def _rel_posix(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _severity_value(raw: Any) -> str:
    val = getattr(raw, "value", raw)
    text = str(val).lower()
    return text if text in _SEVERITY_ORDER else "info"


def _audit_models(root: Path, extra_excludes: list[str]) -> tuple[int, list[dict[str, Any]]]:
    scanner = ModelFileScanner()
    excludes = [*_MODEL_EXCLUDES, *extra_excludes]
    files = scanner.discover_files(root, exclude=excludes)
    findings: list[dict[str, Any]] = []
    for path in files:
        rel = _rel_posix(path, root)
        for f in scanner.scan_file(path):
            sev = _severity_value(f.severity)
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
                    "severity": sev,
                    "file": rel,
                    "line": getattr(f, "line", None),
                    "artifact": None,
                    "member": None,
                    "target": rel,
                    "message": f.message,
                    "coverage_gap": is_coverage_gap(f),
                    "evidence": evidence,
                }
            )
    return len(files), findings


def _normalize_bkt_results(
    category: str,
    label: str,
    results: list[Any],
    allow: list[dict[str, str]],
    ack: list[dict[str, str]],
) -> list[dict[str, Any]]:
    if allow or ack:
        bkt_cli._apply_allowlist(results, allow, ack)
    findings: list[dict[str, Any]] = []
    for result in results:
        for f in result.findings:
            sev = _severity_value(f.severity)
            findings.append(
                {
                    "source": "buckthorn",
                    "category": category,
                    "rule_id": f.rule_id,
                    "severity": sev,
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
    return findings


_HF_CONFIG_KEYS = frozenset({"auto_map", "model_type", "architectures"})
_HF_MARKER_FILES = (
    "tokenizer_config.json",
    "preprocessor_config.json",
    "processor_config.json",
)


def _has_symlink_component(root: Path, rel: str) -> bool:
    rel_path = Path(rel)
    if rel_path.is_absolute():
        return True
    cur = root
    for part in rel_path.parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _is_safe_rel_path(root: Path, rel: str) -> bool:
    if not rel or rel.startswith("-"):
        return False
    p = Path(rel)
    if p.is_absolute() or any(part in ("", ".", "..") for part in p.parts):
        return False
    if _has_symlink_component(root, rel):
        return False
    try:
        return (root / p).resolve().is_relative_to(root.resolve())
    except (OSError, ValueError):
        return False


def _is_hf_model_folder(root: Path) -> bool:
    cfg_path = root / "config.json"
    if cfg_path.is_symlink():
        return False
    if any((root / name).is_file() and not (root / name).is_symlink() for name in _HF_MARKER_FILES):
        return True
    if not cfg_path.is_file():
        return False
    try:
        data = json.loads(read_safe_text(cfg_path, base=root))
    except (AgentScanError, OSError, ValueError, RecursionError):
        return False
    return isinstance(data, dict) and any(k in data for k in _HF_CONFIG_KEYS)


def _discover_mcp_configs(root: Path) -> tuple[list[tuple[str, Any]], list[dict[str, str]]]:
    found: list[tuple[str, Any]] = []
    skipped: list[dict[str, str]] = []
    root_resolved = root.resolve()
    for rel in _MCP_CANDIDATES:
        if _has_symlink_component(root, rel):
            skipped.append({"target": rel, "category": "mcp", "reason": "symlink refused"})
            continue
        candidate = root / rel
        if not candidate.exists():
            continue
        try:
            if not candidate.resolve().is_relative_to(root_resolved):
                skipped.append({"target": rel, "category": "mcp", "reason": "outside root"})
                continue
        except ValueError:
            skipped.append({"target": rel, "category": "mcp", "reason": "outside root"})
            continue
        if not candidate.is_file():
            continue
        try:
            text = read_safe_text(candidate, base=root)
            entries = bkt_mcp.servers(text)
        except (AgentScanError, OSError, ValueError, RecursionError) as exc:
            skipped.append({"target": rel, "category": "mcp", "reason": str(exc)})
            continue
        if entries is not None:
            found.append((rel, entries))
    return found, skipped


def audit_repo(
    root: Path,
    config: HedgerowConfig,
    *,
    offline: bool = False,
    include_models: bool = True,
    include_lockfiles: bool = True,
    include_mcp: bool = True,
    include_agents: bool | None = None,
    fail_on: str = "low",
    fail_on_coverage: bool = False,
    exclude: list[str] | None = None,
    cache_dir_override: Path | None = None,
    no_cache: bool = False,
    lockfile_checker: Callable[[Path], list[Any]] | None = None,
    mcp_checker: Callable[[str, Any], list[Any]] | None = None,
) -> tuple[int, dict[str, Any]]:
    if not root.is_dir():
        raise AuditError(f"{root}: not a folder")
    if fail_on != "never" and fail_on not in _SEVERITY_ORDER:
        raise AuditError(f"invalid fail_on threshold: {fail_on!r}")

    effective_include_agents = (
        (include_lockfiles or include_mcp) if include_agents is None else include_agents
    )

    allow: list[dict[str, str]] = []
    ack: list[dict[str, str]] = []
    allowlist_path = config.proxy.effective_allowlist(use_default=not config.no_config)
    if allowlist_path is not None:
        try:
            allow, ack = bkt_cli._load_allowlist_file(allowlist_path)
            allow = filter_expired_entries(allow)
            ack = filter_expired_entries(ack)
        except bkt_cli.InputError as exc:
            raise AuditError(str(exc)) from exc

    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    counts = {"models": 0, "lockfiles": 0, "mcp_configs": 0, "agent_files": 0}

    if include_models:
        model_count, model_findings = _audit_models(root, list(exclude or ()))
        counts["models"] = model_count
        findings.extend(model_findings)
        if _is_hf_model_folder(root):
            try:
                hf_result = bkt_hf.scan_folder(root)
                hf_result.path = ""
                hf_findings = _normalize_bkt_results("hf", ".", [hf_result], allow, ack)
                for item in hf_findings:
                    if item.get("file") == "." and item.get("member"):
                        item["file"] = item["member"]
                findings.extend(hf_findings)
            except (OSError, ValueError) as exc:
                skipped.append({"target": ".", "category": "hf", "reason": str(exc)})

    if effective_include_agents:
        agent_findings, agent_count = scan_agent_files(root, offline=offline)
        counts["agent_files"] = agent_count
        findings.extend(agent_findings)

    if no_cache:
        cache_dir: Path | None = None
    elif cache_dir_override is not None:
        cache_dir = cache_dir_override
    else:
        cache_dir = config.proxy.effective_cache_dir()

    lockfiles, bkt_skipped = bkt_init.find_lockfiles(root) if include_lockfiles else ([], [])
    for rel, why in bkt_skipped:
        if Path(rel).name in bkt_lock.NUGET_LOCKFILES:
            if _has_symlink_component(root, rel):
                skipped.append({"target": rel, "category": "lockfile", "reason": "symlink refused"})
            elif not _is_safe_rel_path(root, rel):
                skipped.append(
                    {"target": rel, "category": "lockfile", "reason": "unsafe relative path"}
                )
            else:
                lockfiles.append(rel)
        else:
            skipped.append({"target": rel, "category": "lockfile", "reason": why})
    lockfiles.sort()

    mcp_found, mcp_skipped = _discover_mcp_configs(root) if include_mcp else ([], [])
    skipped.extend(mcp_skipped)

    if offline:
        for rel in lockfiles:
            skipped.append({"target": rel, "category": "lockfile", "reason": "offline mode"})
        for rel, _entries in mcp_found:
            skipped.append({"target": rel, "category": "mcp", "reason": "offline mode"})
    else:
        if include_lockfiles and lockfiles:
            if lockfile_checker is not None:
                for rel in lockfiles:
                    counts["lockfiles"] += 1
                    res = lockfile_checker(root / rel)
                    findings.extend(_normalize_bkt_results("lockfile", rel, res, allow, ack))
            else:
                try:
                    min_age_arg = config.proxy.min_age or None
                    held = bool(bkt_cli._min_age(min_age_arg)[0])
                    hold_fn = bkt_cli._hold(min_age_arg)
                    with bkt_osv.consult(config.proxy.osv) as osv_state:
                        resolve_osv_snapshot(osv_state)
                        unheld = (
                            bkt_cli._known_malware(osv_state, allow)
                            if osv_state.snapshot is not None
                            else None
                        )
                        known = (
                            bkt_cli._known_malware(osv_state, allow, hold=hold_fn)
                            if osv_state.snapshot is not None
                            else hold_fn
                        )
                        for rel in lockfiles:
                            counts["lockfiles"] += 1
                            is_npm = Path(rel).name in bkt_lock.NPM_LOCKFILES
                            is_nuget = Path(rel).name in bkt_lock.NUGET_LOCKFILES
                            res = bkt_cli._check_lockfile(
                                root / rel,
                                cache_dir=cache_dir,
                                all_files=False,
                                show_progress=False,
                                known_malware=unheld if is_npm else known,
                                held=held and not is_npm and not is_nuget,
                            )
                            findings.extend(
                                _normalize_bkt_results("lockfile", rel, res, allow, ack)
                            )
                except (
                    bkt_cli.InputError,
                    bkt_osv.SnapshotError,
                    ConfigError,
                    ValueError,
                ) as exc:
                    raise AuditError(str(exc)) from exc

        if include_mcp and mcp_found:
            for rel, entries in mcp_found:
                counts["mcp_configs"] += 1
                try:
                    if mcp_checker is not None:
                        res = mcp_checker(rel, entries)
                    else:
                        res = bkt_mcp.check(entries, cache_dir=cache_dir)
                except (OSError, ValueError) as exc:
                    raise AuditError(f"mcp {rel}: {exc}") from exc
                findings.extend(_normalize_bkt_results("mcp", rel, res, allow, ack))

    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f["severity"], 9), f["target"], f["rule_id"]))

    has_any_flag = any(not f["coverage_gap"] for f in findings)
    has_gap = any(f["coverage_gap"] for f in findings)
    if has_any_flag:
        verdict = "flagged"
    elif has_gap:
        verdict = "not_verified"
    else:
        verdict = "clean"

    threshold = -1 if fail_on == "never" else _SEVERITY_ORDER[fail_on]
    fails_threshold = any(
        (not f["coverage_gap"]) and _SEVERITY_ORDER.get(f["severity"], 9) <= threshold
        for f in findings
    )

    report: dict[str, Any] = {
        "schema_version": 1,
        "tool": "hedgerow",
        "version": __version__,
        "versions": {
            "hedgerow": __version__,
            "buckthorn": importlib.metadata.version("buckthorn"),
            "hayward": importlib.metadata.version("hayward"),
        },
        "root": str(root.resolve()),
        "offline": offline,
        "verdict": verdict,
        "counts": counts,
        "findings": findings,
        "skipped": skipped,
    }
    exit_code = 1 if (fails_threshold or (fail_on_coverage and has_gap)) else 0
    return exit_code, report


def render_text(report: dict[str, Any]) -> str:
    counts = report["counts"]
    header = (
        f"hedgerow audit: {report['verdict'].upper()} "
        f"(models={counts['models']}, lockfiles={counts['lockfiles']}, "
        f"mcp={counts['mcp_configs']}, agents={counts.get('agent_files', 0)}, "
        f"findings={len(report['findings'])})"
    )
    lines = [header]
    for f in report["findings"]:
        tag = "GAP" if f["coverage_gap"] else f["severity"].upper()
        lines.append(f"[{tag:<8}] {f['rule_id']:<16} {f['target']}  {f['message']}")
    for s in report["skipped"]:
        lines.append(f"[SKIP    ] {s['category']:<16} {s['target']}  {s['reason']}")
    return "\n".join(lines) + os.linesep


def render_sarif(report: dict[str, Any]) -> dict[str, Any]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in report["findings"]:
        rid = f["rule_id"]
        if rid not in rules_by_id:
            rules_by_id[rid] = {
                "id": rid,
                "shortDescription": {"text": f"Hedgerow security rule {rid}"},
                "properties": {"source": f["source"], "category": f["category"]},
            }
        raw_file = f.get("file") or f["target"]
        if raw_file == "." and f.get("member"):
            raw_file = f["member"]
        uri = urllib.parse.quote(str(raw_file), safe="/")
        phys_loc: dict[str, Any] = {"artifactLocation": {"uri": uri}}
        line_no = f.get("line")
        if isinstance(line_no, int) and not isinstance(line_no, bool) and line_no >= 1:
            phys_loc["region"] = {"startLine": line_no}
        results.append(
            {
                "ruleId": rid,
                "level": "note" if f["coverage_gap"] else _SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": f["message"]},
                "locations": [{"physicalLocation": phys_loc}],
                "properties": {
                    "source": f["source"],
                    "category": f["category"],
                    "coverage_gap": f["coverage_gap"],
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "hedgerow",
                        "version": report["version"],
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
