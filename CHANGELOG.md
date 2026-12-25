# Changelog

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
