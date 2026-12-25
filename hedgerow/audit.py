"""Unified repository audit combining Hayward model scans with Buckthorn checks."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from buckthorn import cli as bkt_cli
from buckthorn import init as bkt_init
from buckthorn import lock as bkt_lock
from buckthorn import mcp_config as bkt_mcp
from buckthorn import osv as bkt_osv
from buckthorn.findings import COVERAGE_RULE_IDS
from hayward.findings import is_coverage_gap
from hayward.scanner import ModelFileScanner

from hedgerow import __version__
from hedgerow.config import HedgerowConfig

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "warning",
    "info": "note",
}
_MCP_CANDIDATES = (".mcp.json", "mcp.json", ".cursor/mcp.json", ".vscode/mcp.json")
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


def _audit_models(root: Path) -> tuple[int, list[dict[str, Any]]]:
    scanner = ModelFileScanner()
    files = scanner.discover_files(root, exclude=_MODEL_EXCLUDES)
    findings: list[dict[str, Any]] = []
    for path in files:
        rel = _rel_posix(path, root)
        for f in scanner.scan_file(path):
            sev = _severity_value(f.severity)
            findings.append(
                {
                    "source": "hayward",
                    "category": "model",
                    "rule_id": f.rule_id,
                    "severity": sev,
                    "target": rel,
                    "message": f.message,
                    "coverage_gap": is_coverage_gap(f),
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
    findings: list[dict[str, Any]] = []
    for result in results:
        if allow or ack:
            bkt_cli._apply_allowlist(result, allow, ack)
        for f in result.findings:
            sev = _severity_value(f.severity)
            findings.append(
                {
                    "source": "buckthorn",
                    "category": category,
                    "rule_id": f.rule_id,
                    "severity": sev,
                    "target": f"{label}:{result.path}" if result.path else label,
                    "message": f.message,
                    "coverage_gap": f.rule_id in COVERAGE_RULE_IDS,
                }
            )
    return findings


def _discover_mcp_configs(root: Path) -> tuple[list[tuple[str, Any]], list[dict[str, str]]]:
    found: list[tuple[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for rel in _MCP_CANDIDATES:
        candidate = root / rel
        if candidate.is_symlink():
            skipped.append({"target": rel, "category": "mcp", "reason": "symlink refused"})
            continue
        if not candidate.is_file():
            continue
        try:
            text = bkt_lock.read_lockfile_text(candidate)
            entries = bkt_mcp.servers(text)
        except (OSError, ValueError) as exc:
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
    fail_on: str = "low",
    fail_on_coverage: bool = False,
    lockfile_checker: Callable[[Path], list[Any]] | None = None,
    mcp_checker: Callable[[str, Any], list[Any]] | None = None,
) -> tuple[int, dict[str, Any]]:
    if not root.is_dir():
        raise AuditError(f"{root}: not a folder")
    if fail_on != "never" and fail_on not in _SEVERITY_ORDER:
        raise AuditError(f"invalid fail_on threshold: {fail_on!r}")

    allow: list[dict[str, str]] = []
    ack: list[dict[str, str]] = []
    if config.proxy.allowlist is not None:
        try:
            allow, ack = bkt_cli._load_allowlist_file(config.proxy.allowlist)
        except bkt_cli.InputError as exc:
            raise AuditError(str(exc)) from exc

    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    counts = {"models": 0, "lockfiles": 0, "mcp_configs": 0}

    if include_models:
        model_count, model_findings = _audit_models(root)
        counts["models"] = model_count
        findings.extend(model_findings)

    cache_dir = config.proxy.effective_cache_dir()
    lockfiles, bkt_skipped = bkt_init.find_lockfiles(root) if include_lockfiles else ([], [])
    for rel, why in bkt_skipped:
        skipped.append({"target": rel, "category": "lockfile", "reason": why})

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
                        known = (
                            bkt_cli._known_malware(osv_state, allow)
                            if osv_state.status == "ok"
                            else None
                        )
                        checker = hold_fn or known
                        if hold_fn and known:

                            def _combined(eco: str, name: str, ver: str) -> list[Any]:
                                return [*hold_fn(eco, name, ver), *known(eco, name, ver)]

                            checker = _combined
                        for rel in lockfiles:
                            counts["lockfiles"] += 1
                            res = bkt_cli._check_lockfile(
                                root / rel,
                                cache_dir=cache_dir,
                                all_files=False,
                                show_progress=False,
                                known_malware=checker,
                                held=held,
                            )
                            findings.extend(
                                _normalize_bkt_results("lockfile", rel, res, allow, ack)
                            )
                except (bkt_cli.InputError, bkt_osv.SnapshotError, ValueError) as exc:
                    raise AuditError(str(exc)) from exc

        if include_mcp and mcp_found:
            for rel, entries in mcp_found:
                counts["mcp_configs"] += 1
                if mcp_checker is not None:
                    res = mcp_checker(rel, entries)
                else:
                    res = bkt_mcp.check(entries, cache_dir=cache_dir)
                findings.extend(_normalize_bkt_results("mcp", rel, res, allow, ack))

    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f["severity"], 9), f["target"], f["rule_id"]))

    threshold = -1 if fail_on == "never" else _SEVERITY_ORDER[fail_on]
    has_flag = any(
        (not f["coverage_gap"]) and _SEVERITY_ORDER.get(f["severity"], 9) <= threshold
        for f in findings
    )
    has_gap = any(f["coverage_gap"] for f in findings)
    if has_flag:
        verdict = "flagged"
    elif has_gap:
        verdict = "not_verified"
    else:
        verdict = "clean"

    report: dict[str, Any] = {
        "schema_version": 1,
        "tool": "hedgerow",
        "version": __version__,
        "root": str(root.resolve()),
        "offline": offline,
        "verdict": verdict,
        "counts": counts,
        "findings": findings,
        "skipped": skipped,
    }
    exit_code = 1 if (has_flag or (fail_on_coverage and has_gap)) else 0
    return exit_code, report


def render_text(report: dict[str, Any]) -> str:
    counts = report["counts"]
    header = (
        f"hedgerow audit: {report['verdict'].upper()} "
        f"(models={counts['models']}, lockfiles={counts['lockfiles']}, "
        f"mcp={counts['mcp_configs']}, findings={len(report['findings'])})"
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
                "shortDescription": {"text": f["message"]},
                "properties": {"source": f["source"], "category": f["category"]},
            }
        uri = f["target"].split(":", 1)[0]
        results.append(
            {
                "ruleId": rid,
                "level": "note" if f["coverage_gap"] else _SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": f["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                        }
                    }
                ],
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
