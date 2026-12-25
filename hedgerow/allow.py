"""Manage Buckthorn/hedgerow allowlist JSON files safely."""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path
from typing import Any

from buckthorn import cli as bkt_cli

from hedgerow.config import ConfigError, _is_within, config_dir, write_private_text

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_ALLOWLIST_NAME = "buckthorn-allow.json"


def _load_doc(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise ConfigError(f"refusing symlink allowlist: {path}")
    if not path.exists():
        return {"allow": [], "acknowledge_unverified": []}
    try:
        allow, ack = bkt_cli._load_allowlist_file(path)
    except bkt_cli.InputError as exc:
        raise ConfigError(str(exc)) from exc
    return {"allow": list(allow), "acknowledge_unverified": list(ack)}


def _validate_and_save(path: Path, doc: dict[str, Any]) -> None:
    if path.is_symlink():
        raise ConfigError(f"refusing symlink allowlist: {path}")
    text = json.dumps(doc, indent=2) + "\n"
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", suffix=".json", delete=True
    ) as tmp:
        tmp.write(text)
        tmp.flush()
        try:
            bkt_cli._load_allowlist_file(Path(tmp.name))
        except bkt_cli.InputError as exc:
            raise ConfigError(str(exc)) from exc
    mode = 0o600 if _is_within(path.parent, config_dir()) else 0o644
    write_private_text(path, text, force=True, mode=mode)


def add_allow_entry(
    path: Path,
    *,
    rule: str,
    package: str,
    reason: str,
    version: str | None = None,
    ecosystem: str | None = None,
    file: str | None = None,
) -> dict[str, str]:
    doc = _load_doc(path)
    entry: dict[str, str] = {
        "rule": rule.strip(),
        "package": package.strip(),
        "reason": reason.strip(),
    }
    if version:
        entry["version"] = version.strip()
    if ecosystem:
        entry["ecosystem"] = ecosystem.strip()
    if file:
        entry["file"] = file.strip()
    doc["allow"].append(entry)
    _validate_and_save(path, doc)
    return entry


def add_ack_entry(
    path: Path,
    *,
    rule: str,
    package: str,
    version: str,
    sha256: str,
    reason: str,
) -> dict[str, str]:
    digest = sha256.strip().lower()
    if not _HEX64_RE.fullmatch(digest):
        raise ConfigError("sha256 must be a 64-character hex string")
    doc = _load_doc(path)
    entry = {
        "rule": rule.strip(),
        "package": package.strip(),
        "version": version.strip(),
        "sha256": digest,
        "reason": reason.strip(),
    }
    doc["acknowledge_unverified"].append(entry)
    _validate_and_save(path, doc)
    return entry


def list_entries(path: Path) -> dict[str, Any]:
    return _load_doc(path)


def remove_entries(
    path: Path,
    *,
    rule: str,
    package: str,
    version: str | None = None,
    sha256: str | None = None,
) -> int:
    doc = _load_doc(path)
    digest = sha256.strip().lower() if sha256 else None

    def _matches(entry: dict[str, str]) -> bool:
        if entry.get("rule") != rule or entry.get("package") != package:
            return False
        if version is not None and entry.get("version") != version:
            return False
        if digest is not None and entry.get("sha256", "").lower() != digest:
            return False
        return True

    before = len(doc["allow"]) + len(doc["acknowledge_unverified"])
    doc["allow"] = [e for e in doc["allow"] if not _matches(e)]
    doc["acknowledge_unverified"] = [e for e in doc["acknowledge_unverified"] if not _matches(e)]
    removed = before - (len(doc["allow"]) + len(doc["acknowledge_unverified"]))
    if removed:
        _validate_and_save(path, doc)
    return removed
