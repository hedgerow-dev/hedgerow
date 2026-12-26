"""Manage Buckthorn/hedgerow allowlist JSON files safely."""

from __future__ import annotations

import json
import re
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, overload

from buckthorn import cli as bkt_cli

from hedgerow.config import (
    ConfigError,
    _is_within,
    config_dir,
    read_audit_events,
    state_dir,
    write_private_text,
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_DURATION_RE = re.compile(r"^(\d+)([smhdw])$", re.IGNORECASE | re.ASCII)
_DURATION_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_MAX_DURATION_SECONDS = 3650 * 86400  # 10 years
_NON_BLOCKING_VERDICTS = frozenset({"", "clean", "cached"})
DEFAULT_ALLOWLIST_NAME = "buckthorn-allow.json"


def parse_expires(value: str | None) -> str | None:
    """Parse a duration (e.g. 30m, 24h, 7d, 2w) or ISO-8601 timestamp into UTC ISO-8601."""
    if value is None:
        return None
    raw = value.strip()
    if not raw:
        return None
    match = _DURATION_RE.fullmatch(raw)
    if match:
        amount = int(match.group(1))
        if amount <= 0:
            raise ConfigError(f"expiration duration must be greater than 0: {value!r}")
        unit = match.group(2).lower()
        seconds = amount * _DURATION_SECONDS[unit]
        if seconds > _MAX_DURATION_SECONDS:
            raise ConfigError(f"expiration duration exceeds 10 years: {value!r}")
        try:
            target = datetime.now(UTC) + timedelta(seconds=seconds)
        except OverflowError as exc:
            raise ConfigError(f"expiration duration overflows datetime: {value!r}") from exc
        return target.isoformat()
    normalized = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        dt = datetime.fromisoformat(normalized)
    except (ValueError, OverflowError) as exc:
        raise ConfigError(
            f"invalid expires value {value!r} (expected duration like 24h/7d or ISO-8601 timestamp)"
        ) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat()


def _is_entry_expired(entry: dict[str, Any], now_utc: datetime) -> bool:
    """Return True if an entry has an elapsed or malformed expires_at value (fail-closed)."""
    if "expires_at" not in entry or entry["expires_at"] is None:
        return False
    raw = entry["expires_at"]
    if not isinstance(raw, str):
        return True
    stripped = raw.strip()
    if not stripped:
        return True
    normalized = stripped[:-1] + "+00:00" if stripped.endswith(("Z", "z")) else stripped
    try:
        dt = datetime.fromisoformat(normalized)
    except (ValueError, OverflowError):
        return True
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC) <= now_utc


@overload
def filter_expired_entries(
    entries_or_data: list[dict[str, str]],
    now: datetime | None = None,
) -> list[dict[str, str]]: ...


@overload
def filter_expired_entries(
    entries_or_data: dict[str, Any],
    now: datetime | None = None,
) -> dict[str, Any]: ...


def filter_expired_entries(
    entries_or_data: list[dict[str, str]] | dict[str, Any],
    now: datetime | None = None,
) -> list[dict[str, str]] | dict[str, Any]:
    """Drop allowlist entries whose expires_at timestamp has passed or is malformed.

    Malformed expires_at values are dropped (fail-closed) so a broken expiration
    cannot silently turn a temporary exception into a permanent one.
    """
    if now is None:
        ref_now = datetime.now(UTC)
    elif now.tzinfo is None:
        ref_now = now.replace(tzinfo=UTC)
    else:
        ref_now = now.astimezone(UTC)
    if isinstance(entries_or_data, dict):
        result = dict(entries_or_data)
        for key in ("allow", "acknowledge_unverified"):
            items = result.get(key)
            if isinstance(items, list):
                result[key] = [
                    e for e in items if isinstance(e, dict) and not _is_entry_expired(e, ref_now)
                ]
        return result
    return [e for e in entries_or_data if not _is_entry_expired(e, ref_now)]


def last_blocked_event(path: Path | None = None) -> dict[str, Any] | None:
    """Return the most recent blocked/held event from audit.jsonl, or None."""
    target = path if path is not None else state_dir() / "audit.jsonl"
    events = read_audit_events(target, limit=0)
    for ev in reversed(events):
        if ev.get("event") == "block":
            return ev
        verdict = str(ev.get("verdict") or "")
        if verdict and verdict not in _NON_BLOCKING_VERDICTS:
            return ev
        blocks = ev.get("blocks")
        if isinstance(blocks, list) and blocks:
            for blk in reversed(blocks):
                if not isinstance(blk, dict):
                    continue
                blk_verdict = str(blk.get("verdict") or "")
                if blk_verdict in _NON_BLOCKING_VERDICTS:
                    continue
                merged = dict(blk)
                merged.setdefault("ts", ev.get("ts"))
                return merged
    return None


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
    expires_at: str | None = None,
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
    parsed_expires = parse_expires(expires_at)
    if parsed_expires is not None:
        entry["expires_at"] = parsed_expires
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
    expires_at: str | None = None,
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
    parsed_expires = parse_expires(expires_at)
    if parsed_expires is not None:
        entry["expires_at"] = parsed_expires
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
