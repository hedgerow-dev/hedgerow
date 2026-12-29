# Changelog

## 0.2.1 - 2026-12-29

- Changed `guard.vet_remote_code` default to `false` (fail closed on unallowlisted `trust_remote_code` repos unless opted in via `--vet-remote-code` or `vet_remote_code = true`), and updated `starter_config_toml()`, `README.md`, and `Hedgerow.app` settings fallback.
- Added mutually exclusive `--vet-remote-code` / `--no-vet-remote-code` CLI flags on `hedgerow run`.
- Requires Buckthorn `>=0.6.5` (adds `BKT-HF-011..013`, cloud storage SDK client detection, and Linux runtime credential path rules).

## 0.1.3 - 2026-12-25

- Requires Buckthorn 0.6.4 (optional `ProxyConfig.auth_nonce` enforcing `X-Hedgerow-Nonce` on `/healthz` and `/events`).
- Generates a per-daemon `secrets.token_urlsafe(24)` nonce in `0o600` `daemon.json`, validates `X-Hedgerow-Nonce` via `hmac.compare_digest` in `query_health` and `_HOOK_PROBE_PY`, and keeps the nonce out of `hedgerow status --json`.
- Prints a reload hint on stderr after `hedgerow allow add|ack|remove` and `hedgerow config set` when a daemon is running.
- In `Hedgerow.app`: reads the daemon nonce via `O_NOFOLLOW` + `fstat`, enforces constant-time `X-Hedgerow-Nonce` checks on loopback polls, verifies executable ownership and non-group/world-writable modes before invoking `hedgerow` or `uv`, pins `uv tool install` to the app version, and neutralizes trimmed leading whitespace/newline CSV formula prefixes.

## 0.1.2 - 2026-12-25

- Requires Buckthorn 0.6.3 (loopback `/events` ring buffer, DNS-rebinding/CSRF/security-header hardening, unscanned `/hf/` attachment forcing, concurrency cap, and socket timeout).
- Added CLI hooks for the macOS app: `pause`/`resume` with auto-resume on expiry, `shell-install` (fenced markers, symlink refusal, preserves existing file modes and CRLF), `shell-status --json`, `config set`, and sanitized `blocks` summaries in `audit.jsonl`.
- Hardened CLI and daemon: `daemon_pause` verifies `X-Hedgerow-Proxy: active`, `_find_hook_block` fails safely on corrupted markers, `hedgerow allow` defaults to `config_dir()` with `0o600` perms inside `config_dir()`, `_HOOK_PROBE_PY` uses `O_NOFOLLOW` and loopback checks, and `hedgerow run`/`shell-hook` strip `PIP_EXTRA_INDEX_URL`, `UV_EXTRA_INDEX_URL`, `PIP_FIND_LINKS`, `UV_FIND_LINKS`, and `UV_INDEX` for wrapped commands.
- Added the native Swift 6 + SwiftUI macOS menu bar app under `macos/` (`HedgerowCore`, `HedgerowApp`, `HedgerowCoreTests`, and `scripts/bundle_app.sh`).

## 0.1.1 - 2026-12-25

- Requires Buckthorn 0.6.2, which serves PEP 658 `.whl.metadata` requests. With 0.1.0, `hedgerow run -- uv pip install ...` failed against real PyPI with HTTP 403.
- Release checklist now includes a smoke test against live PyPI and npm before tagging.

## 0.1.0 - 2026-12-25

- Initial release of `hedgerow`, unifying Buckthorn (`>=0.6.1`) and Hayward (`>=1.20.0`) under one zero-telemetry CLI.
- `hedgerow run -- <command>`: runs Buckthorn's localhost registry and Hugging Face Hub proxy alongside Hayward's zero-code load guard (`--vet-remote-code` on by default, cross-venv fallback, `--fresh`, `--no-cache`, `--quiet`, bypass env warnings, sanitized `audit.jsonl` log).
- `hedgerow audit`: scans model files, lockfiles, and MCP configs in one text, JSON, or SARIF 2.1.0 report (`--no-config`, `--offline`, `--cache-dir`, `--no-cache`, `--exclude`, `--fail-on`, `--fail-on-coverage`).
- `hedgerow init`: writes `hedgerow.toml` (`0644`), sets up Buckthorn CI and pre-commit checks when lockfiles exist, and supports `--claude-hook`.
- `hedgerow allow`: manages `allow` and exact SHA-256 `acknowledge_unverified` allowlist entries with validation before writing.
- `hedgerow up`, `down`, `status`, `doctor`, `shell-hook {zsh,bash,fish}`, `cache {status,clear}`, `config {init,show}`, and `log`.
- Composite GitHub Action (`action.yml`).
- Full pass-through to Buckthorn (`proxy`, `check`, `diff`, `env`, `osv`, `guard`, `hook`, `hf`, `mcp`) and Hayward (`scan`, `hub`, `verify`, `receipt`, `lock`).
