"""XDG paths, strict hedgerow.toml config, and hardened local state helpers."""

from __future__ import annotations

import errno
import json
import os
import stat
import tempfile
import tomllib
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from buckthorn import lock as bkt_lock
from buckthorn import proxy as bkt_proxy

FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "info", "never")
MODE_CHOICES = ("block", "warn")

_MAX_CONFIG_BYTES = 256 * 1024
_MAX_AUDIT_READ_BYTES = 4 * 1024 * 1024
_PROXY_KEYS = frozenset(
    {
        "enabled",
        "host",
        "port",
        "allow_non_loopback",
        "min_age",
        "max_bytes",
        "cache_enabled",
        "cache_dir",
        "cache_max_bytes",
        "osv",
        "allowlist",
        "pypi_upstream",
        "npm_upstream",
        "hf_upstream",
    }
)
_GUARD_KEYS = frozenset({"enabled", "mode", "fail_on", "strict", "vet_remote_code", "remote_code"})
_AUDIT_KEYS = frozenset({"enabled", "path"})
_SECTIONS = frozenset({"proxy", "guard", "audit"})
_SECTION_ORDER = ("proxy", "guard", "audit")
_EDITABLE_CONFIG_KEYS: dict[str, tuple[str, str, str]] = {
    "proxy.min_age": ("proxy", "min_age", "str"),
    "proxy.osv": ("proxy", "osv", "bool"),
    "proxy.cache_enabled": ("proxy", "cache_enabled", "bool"),
    "guard.mode": ("guard", "mode", "str"),
    "guard.fail_on": ("guard", "fail_on", "str"),
    "guard.strict": ("guard", "strict", "bool"),
    "guard.vet_remote_code": ("guard", "vet_remote_code", "bool"),
    "guard.remote_code": ("guard", "remote_code", "list"),
}


class ConfigError(ValueError):
    """Invalid or unreadable hedgerow configuration."""


_WIN_ENV_DEFAULTS = {
    "XDG_CONFIG_HOME": ("APPDATA", "AppData/Roaming"),
    "XDG_CACHE_HOME": ("LOCALAPPDATA", "AppData/Local"),
    "XDG_STATE_HOME": ("LOCALAPPDATA", "AppData/Local"),
}


def _xdg(env_name: str, fallback: str) -> Path:
    raw = os.environ.get(env_name, "").strip()
    if raw:
        return Path(raw).expanduser() / "hedgerow"
    if os.name == "nt" and env_name in _WIN_ENV_DEFAULTS:
        win_env, win_fallback = _WIN_ENV_DEFAULTS[env_name]
        win_raw = os.environ.get(win_env, "").strip()
        if win_raw:
            return Path(win_raw).expanduser() / "hedgerow"
        return Path.home() / win_fallback / "hedgerow"
    return Path.home() / fallback / "hedgerow"


def config_dir() -> Path:
    return _xdg("XDG_CONFIG_HOME", ".config")


def cache_dir() -> Path:
    return _xdg("XDG_CACHE_HOME", ".cache")


def state_dir() -> Path:
    return _xdg("XDG_STATE_HOME", ".local/state")


def _is_within(path: Path, base: Path) -> bool:
    try:
        path.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False


def validate_upstream_url(raw: str, label: str) -> str:
    val = raw.strip()
    parsed = urllib.parse.urlparse(val)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConfigError(f"{label} must be an http:// or https:// URL")
    if parsed.username or parsed.password:
        raise ConfigError(f"{label} must not contain embedded credentials")
    return val


def validate_remote_code(repos: list[str], label: str) -> list[str]:
    cleaned: list[str] = []
    for entry in repos:
        if not isinstance(entry, str):
            raise ConfigError(f"{label} must be a list of non-empty strings")
        val = entry.strip()
        if not val or not val.strip("/"):
            raise ConfigError(f"{label} entries must not be empty")
        if "," in val:
            raise ConfigError(f"{label} entries must not contain commas: {val!r}")
        cleaned.append(val)
    return cleaned


@dataclass
class ProxySettings:
    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = 8787
    allow_non_loopback: bool = False
    min_age: str = ""
    max_bytes: str = "50M"
    cache_enabled: bool = True
    cache_dir: Path | None = None
    cache_max_bytes: str = "512M"
    osv: bool | None = None
    allowlist: Path | None = None
    pypi_upstream: str = bkt_proxy.DEFAULT_PYPI_UPSTREAM
    npm_upstream: str = bkt_proxy.DEFAULT_NPM_UPSTREAM
    hf_upstream: str = bkt_proxy.DEFAULT_HF_UPSTREAM

    def effective_cache_dir(self) -> Path | None:
        if not self.cache_enabled:
            return None
        return self.cache_dir if self.cache_dir is not None else cache_dir() / "proxy"

    def effective_allowlist(self, *, use_default: bool = True) -> Path | None:
        if self.allowlist is not None:
            return self.allowlist
        if not use_default:
            return None
        candidate = config_dir() / "buckthorn-allow.json"
        if candidate.is_symlink() or not candidate.exists() or not candidate.is_file():
            return None
        return candidate


@dataclass
class GuardSettings:
    enabled: bool = True
    mode: str = "block"
    fail_on: str = "high"
    strict: bool = False
    vet_remote_code: bool = False
    remote_code: list[str] = field(default_factory=list)


@dataclass
class HedgerowConfig:
    proxy: ProxySettings = field(default_factory=ProxySettings)
    guard: GuardSettings = field(default_factory=GuardSettings)
    audit_enabled: bool = True
    audit_log: Path | None = None
    source: Path | None = None
    no_config: bool = False

    def effective_audit_log(self) -> Path | None:
        if not self.audit_enabled:
            return None
        return self.audit_log if self.audit_log is not None else state_dir() / "audit.jsonl"

    def to_dict(self) -> dict[str, Any]:
        eff_cache = self.proxy.effective_cache_dir()
        eff_audit = self.effective_audit_log()
        return {
            "source": str(self.source) if self.source else None,
            "proxy": {
                "enabled": self.proxy.enabled,
                "host": self.proxy.host,
                "port": self.proxy.port,
                "allow_non_loopback": self.proxy.allow_non_loopback,
                "min_age": self.proxy.min_age,
                "max_bytes": self.proxy.max_bytes,
                "cache_enabled": self.proxy.cache_enabled,
                "cache_dir": str(eff_cache) if eff_cache else None,
                "cache_max_bytes": self.proxy.cache_max_bytes,
                "osv": self.proxy.osv,
                "allowlist": str(self.proxy.allowlist) if self.proxy.allowlist else None,
                "pypi_upstream": self.proxy.pypi_upstream,
                "npm_upstream": self.proxy.npm_upstream,
                "hf_upstream": self.proxy.hf_upstream,
            },
            "guard": {
                "enabled": self.guard.enabled,
                "mode": self.guard.mode,
                "fail_on": self.guard.fail_on,
                "strict": self.guard.strict,
                "vet_remote_code": self.guard.vet_remote_code,
                "remote_code": list(self.guard.remote_code),
            },
            "audit": {
                "enabled": self.audit_enabled,
                "path": str(eff_audit) if eff_audit else None,
            },
        }


def starter_config_toml() -> str:
    return """\
# hedgerow configuration. Zero telemetry, no root CA.
# Pass explicitly with `--config hedgerow.toml` (project files are never auto-loaded).

[proxy]
enabled = true
host = "127.0.0.1"
port = 8787
min_age = "7d"
# Enable after running `hedgerow osv refresh`:
# osv = true
cache_enabled = true
cache_max_bytes = "512M"
max_bytes = "50M"
# allowlist = "buckthorn-allow.json"

[guard]
enabled = true
mode = "block"
fail_on = "high"
strict = false
vet_remote_code = false
# remote_code = ["org/trusted-repo"]

[audit]
enabled = true
"""


def _expect_bool(table: dict[str, Any], key: str, section: str) -> bool:
    val = table[key]
    if not isinstance(val, bool):
        raise ConfigError(f"[{section}].{key} must be a boolean")
    return val


def _expect_str(table: dict[str, Any], key: str, section: str) -> str:
    val = table[key]
    if not isinstance(val, str):
        raise ConfigError(f"[{section}].{key} must be a string")
    return val


def _expect_int(table: dict[str, Any], key: str, section: str) -> int:
    val = table[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ConfigError(f"[{section}].{key} must be an integer")
    return val


def _resolve_path(raw: str, base_dir: Path) -> Path:
    p = Path(raw).expanduser()
    if p.is_absolute():
        return p
    return (base_dir / p).resolve()


def read_regular_file_bytes(path: Path, label: str, max_bytes: int, *, tail: bool = False) -> bytes:
    """Open a regular non-symlink file safely (O_NOFOLLOW + fstat) and read bounded bytes."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as exc:
        raise ConfigError(f"{label} not found: {path}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ConfigError(f"refusing symlink {label}: {path}") from exc
        raise ConfigError(f"cannot read {label} {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(f"{label} is not a regular file: {path}")
        if not tail and st.st_size > max_bytes:
            raise ConfigError(f"{label} exceeds {max_bytes} bytes: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            if tail and st.st_size > max_bytes:
                fh.seek(st.st_size - max_bytes)
                raw = fh.read()
                return raw.split(b"\n", 1)[-1]
            return fh.read(max_bytes + 1)[:max_bytes]
    except OSError as exc:
        raise ConfigError(f"cannot read {label} {path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _parse_proxy(raw: Any, base_dir: Path) -> ProxySettings:
    if not isinstance(raw, dict):
        raise ConfigError("[proxy] must be a table")
    unknown = sorted(set(raw) - _PROXY_KEYS)
    if unknown:
        raise ConfigError(f"unknown key(s) in [proxy]: {', '.join(unknown)}")
    settings = ProxySettings()
    if "enabled" in raw:
        settings.enabled = _expect_bool(raw, "enabled", "proxy")
    if "host" in raw:
        host = _expect_str(raw, "host", "proxy").strip()
        if not host:
            raise ConfigError("[proxy].host must not be empty")
        settings.host = host
    if "port" in raw:
        port = _expect_int(raw, "port", "proxy")
        if port < 0 or port > 65535:
            raise ConfigError("[proxy].port must be between 0 and 65535")
        settings.port = port
    if "allow_non_loopback" in raw:
        settings.allow_non_loopback = _expect_bool(raw, "allow_non_loopback", "proxy")
    if "min_age" in raw:
        min_age = _expect_str(raw, "min_age", "proxy").strip()
        if min_age:
            try:
                bkt_lock.parse_min_age(min_age)
            except ValueError as exc:
                raise ConfigError(f"[proxy].min_age: {exc}") from exc
        settings.min_age = min_age
    if "max_bytes" in raw:
        max_bytes = _expect_str(raw, "max_bytes", "proxy").strip()
        try:
            bkt_proxy.parse_byte_size(max_bytes)
        except ValueError as exc:
            raise ConfigError(f"[proxy].max_bytes: {exc}") from exc
        settings.max_bytes = max_bytes
    if "cache_enabled" in raw:
        settings.cache_enabled = _expect_bool(raw, "cache_enabled", "proxy")
    if "cache_dir" in raw:
        raw_dir = _expect_str(raw, "cache_dir", "proxy").strip()
        if not raw_dir:
            raise ConfigError("[proxy].cache_dir must not be empty")
        settings.cache_dir = _resolve_path(raw_dir, base_dir)
    if "cache_max_bytes" in raw:
        cap = _expect_str(raw, "cache_max_bytes", "proxy").strip()
        try:
            bkt_proxy.parse_byte_size(cap)
        except ValueError as exc:
            raise ConfigError(f"[proxy].cache_max_bytes: {exc}") from exc
        settings.cache_max_bytes = cap
    if "osv" in raw:
        settings.osv = _expect_bool(raw, "osv", "proxy")
    if "allowlist" in raw:
        raw_al = _expect_str(raw, "allowlist", "proxy").strip()
        if not raw_al:
            raise ConfigError("[proxy].allowlist must not be empty")
        settings.allowlist = _resolve_path(raw_al, base_dir)
    for key in ("pypi_upstream", "npm_upstream", "hf_upstream"):
        if key in raw:
            val = validate_upstream_url(_expect_str(raw, key, "proxy"), f"[proxy].{key}")
            setattr(settings, key, val)
    return settings


def _parse_guard(raw: Any) -> GuardSettings:
    if not isinstance(raw, dict):
        raise ConfigError("[guard] must be a table")
    unknown = sorted(set(raw) - _GUARD_KEYS)
    if unknown:
        raise ConfigError(f"unknown key(s) in [guard]: {', '.join(unknown)}")
    settings = GuardSettings()
    if "enabled" in raw:
        settings.enabled = _expect_bool(raw, "enabled", "guard")
    if "mode" in raw:
        mode = _expect_str(raw, "mode", "guard")
        if mode not in MODE_CHOICES:
            raise ConfigError(f"[guard].mode must be one of {', '.join(MODE_CHOICES)}")
        settings.mode = mode
    if "fail_on" in raw:
        fail_on = _expect_str(raw, "fail_on", "guard")
        if fail_on not in FAIL_ON_CHOICES:
            raise ConfigError(f"[guard].fail_on must be one of {', '.join(FAIL_ON_CHOICES)}")
        settings.fail_on = fail_on
    if "strict" in raw:
        settings.strict = _expect_bool(raw, "strict", "guard")
    if "vet_remote_code" in raw:
        settings.vet_remote_code = _expect_bool(raw, "vet_remote_code", "guard")
    if "remote_code" in raw:
        repos = raw["remote_code"]
        if not isinstance(repos, list):
            raise ConfigError("[guard].remote_code must be a list of non-empty strings")
        settings.remote_code = validate_remote_code(repos, "[guard].remote_code")
    return settings


def load_config(
    explicit_path: Path | None = None,
    *,
    no_config: bool = False,
) -> HedgerowConfig:
    """Load config from --config or user XDG config.toml (never auto-loads repo files)."""
    if no_config:
        return HedgerowConfig(no_config=True)

    target: Path | None = None
    if explicit_path is not None:
        target = explicit_path.expanduser()
        raw_bytes = read_regular_file_bytes(target, "config file", _MAX_CONFIG_BYTES)
    else:
        user_cfg = config_dir() / "config.toml"
        if user_cfg.is_symlink() or user_cfg.exists():
            target = user_cfg
            raw_bytes = read_regular_file_bytes(target, "config file", _MAX_CONFIG_BYTES)
        else:
            return HedgerowConfig()

    try:
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"config file {target}: {exc}") from exc

    unknown_sections = sorted(set(data) - _SECTIONS)
    if unknown_sections:
        raise ConfigError(f"unknown section(s) in {target}: {', '.join(unknown_sections)}")

    base_dir = target.resolve().parent
    proxy = _parse_proxy(data["proxy"], base_dir) if "proxy" in data else ProxySettings()
    guard = _parse_guard(data["guard"]) if "guard" in data else GuardSettings()

    audit_enabled = True
    audit_log: Path | None = None
    if "audit" in data:
        audit_raw = data["audit"]
        if not isinstance(audit_raw, dict):
            raise ConfigError("[audit] must be a table")
        unknown_audit = sorted(set(audit_raw) - _AUDIT_KEYS)
        if unknown_audit:
            raise ConfigError(f"unknown key(s) in [audit]: {', '.join(unknown_audit)}")
        if "enabled" in audit_raw:
            audit_enabled = _expect_bool(audit_raw, "enabled", "audit")
        if "path" in audit_raw:
            raw_path = _expect_str(audit_raw, "path", "audit").strip()
            if not raw_path:
                raise ConfigError("[audit].path must not be empty")
            audit_log = _resolve_path(raw_path, base_dir)

    return HedgerowConfig(
        proxy=proxy,
        guard=guard,
        audit_enabled=audit_enabled,
        audit_log=audit_log,
        source=target.resolve(),
    )


def _parse_bool_cli(key: str, raw_value: str) -> bool:
    norm = raw_value.strip().lower()
    if norm in ("true", "1", "yes", "on"):
        return True
    if norm in ("false", "0", "no", "off"):
        return False
    raise ConfigError(f"{key} must be a boolean (true or false)")


def _toml_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        return repr(val)
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False).replace("\x7f", "\\u007f")
    if isinstance(val, list):
        return "[" + ", ".join(_toml_value(item) for item in val) + "]"
    raise ConfigError(f"unsupported TOML value type: {type(val).__name__}")


def _dump_toml(data: dict[str, Any]) -> str:
    chunks: list[str] = []
    ordered_sections = [s for s in _SECTION_ORDER if s in data]
    ordered_sections.extend(sorted(s for s in data if s not in _SECTION_ORDER))
    for section in ordered_sections:
        table = data[section]
        if not isinstance(table, dict):
            raise ConfigError(f"[{section}] must be a table")
        lines = [f"[{section}]"]
        for key in table:
            lines.append(f"{key} = {_toml_value(table[key])}")
        chunks.append("\n".join(lines))
    return "\n\n".join(chunks) + ("\n" if chunks else "")


def update_user_config(
    key: str,
    raw_value: str,
    path: Path | None = None,
) -> tuple[Path, HedgerowConfig]:
    spec = _EDITABLE_CONFIG_KEYS.get(key)
    if spec is None:
        supported = ", ".join(sorted(_EDITABLE_CONFIG_KEYS))
        raise ConfigError(f"unsupported config key {key!r} (expected one of: {supported})")
    section, field_name, kind = spec

    target = path.expanduser() if path is not None else config_dir() / "config.toml"
    if target.is_symlink():
        raise ConfigError(f"refusing symlink config file: {target}")

    if target.exists():
        raw_bytes = read_regular_file_bytes(target, "config file", _MAX_CONFIG_BYTES)
    else:
        raw_bytes = starter_config_toml().encode("utf-8")

    try:
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"config file {target}: {exc}") from exc

    unknown_sections = sorted(set(data) - _SECTIONS)
    if unknown_sections:
        raise ConfigError(f"unknown section(s) in {target}: {', '.join(unknown_sections)}")

    sec_table = data.get(section)
    if sec_table is None:
        sec_table = {}
        data[section] = sec_table
    elif not isinstance(sec_table, dict):
        raise ConfigError(f"[{section}] must be a table")

    if kind == "bool":
        parsed_val: Any = _parse_bool_cli(key, raw_value)
    elif kind == "list":
        stripped = raw_value.strip()
        parsed_val = [] if not stripped else [item.strip() for item in stripped.split(",")]
    else:
        parsed_val = raw_value.strip()

    sec_table[field_name] = parsed_val

    base_dir = target.resolve().parent
    proxy = _parse_proxy(data["proxy"], base_dir) if "proxy" in data else ProxySettings()
    guard = _parse_guard(data["guard"]) if "guard" in data else GuardSettings()
    audit_enabled = True
    audit_log: Path | None = None
    if "audit" in data:
        audit_raw = data["audit"]
        if not isinstance(audit_raw, dict):
            raise ConfigError("[audit] must be a table")
        unknown_audit = sorted(set(audit_raw) - _AUDIT_KEYS)
        if unknown_audit:
            raise ConfigError(f"unknown key(s) in [audit]: {', '.join(unknown_audit)}")
        if "enabled" in audit_raw:
            audit_enabled = _expect_bool(audit_raw, "enabled", "audit")
        if "path" in audit_raw:
            raw_path = _expect_str(audit_raw, "path", "audit").strip()
            if not raw_path:
                raise ConfigError("[audit].path must not be empty")
            audit_log = _resolve_path(raw_path, base_dir)

    serialized = _dump_toml(data)
    try:
        tomllib.loads(serialized)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"failed to serialize config {target}: {exc}") from exc

    mode = 0o600 if _is_within(target.parent, config_dir()) else 0o644
    write_private_text(target, serialized, force=True, mode=mode)
    cfg = HedgerowConfig(
        proxy=proxy,
        guard=guard,
        audit_enabled=audit_enabled,
        audit_log=audit_log,
        source=target.resolve(),
    )
    return target, cfg


def ensure_private_dir(path: Path) -> None:
    if path.is_symlink():
        raise ConfigError(f"refusing symlink directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise ConfigError(f"refusing symlink directory: {path}")
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _prepare_parent_dir(parent: Path, *, private_bases: tuple[Path, ...]) -> None:
    if any(_is_within(parent, base) for base in private_bases):
        ensure_private_dir(parent)
    else:
        if parent.is_symlink():
            raise ConfigError(f"refusing symlink directory: {parent}")
        parent.mkdir(parents=True, exist_ok=True)


def write_private_text(path: Path, text: str, *, force: bool = True, mode: int = 0o600) -> None:
    if path.is_symlink():
        raise ConfigError(f"refusing to write symlink: {path}")
    if path.exists() and not force:
        raise ConfigError(f"file already exists (pass --force to overwrite): {path}")
    _prepare_parent_dir(path.parent, private_bases=(config_dir(), state_dir(), cache_dir()))
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            if hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), mode)
            fh.write(text)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def write_private_json(path: Path, data: dict[str, Any]) -> None:
    write_private_text(path, json.dumps(data, sort_keys=True) + "\n", force=True, mode=0o600)


def append_audit_event(path: Path, event: dict[str, Any]) -> None:
    _prepare_parent_dir(path.parent, private_bases=(state_dir(),))
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ConfigError(f"refusing symlink audit log: {path}") from exc
        raise ConfigError(f"cannot open audit log {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(f"audit log is not a regular file: {path}")
        line = (json.dumps(event, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        os.write(fd, line)
    finally:
        os.close(fd)


def read_audit_events(path: Path, limit: int = 20) -> list[dict[str, Any]]:
    if not path.is_symlink() and not path.exists():
        return []
    raw = read_regular_file_bytes(path, "audit log", _MAX_AUDIT_READ_BYTES, tail=True)
    events: list[dict[str, Any]] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events[-limit:] if limit > 0 else events
