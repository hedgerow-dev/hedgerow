# Security

## Reporting a vulnerability

Email `hello@hedgerow.dev` with reproduction details. Please do not open a
public issue for unpatched security bugs.

## Security model

- Zero telemetry: `hedgerow` sends no scan data, usage stats, or package lists to Hedgerow servers.
- No local root CA: proxy routing uses index-URL environment variables (`PIP_INDEX_URL`, `UV_DEFAULT_INDEX`, `npm_config_registry`, `YARN_NPM_REGISTRY_SERVER`, `HF_ENDPOINT`, `HF_HUB_DISABLE_XET=1`).
- Untrusted repo boundary: `hedgerow` never auto-loads `hedgerow.toml` from the current directory or an audited target directory. Pass `--config PATH` explicitly for trusted project config.
- Private state: XDG state and config files are written with mode `0600` (and `0700` directories); symlinks are refused on config, state, cache, allowlist, and output paths.
- Audit log hygiene: `audit.jsonl` records only timestamp, command basename, exit code, and counters, never full command arguments or environment values.

## Non-goals and limits

- Static checks and index-URL rewriting are not a sandbox. Direct git/tarball URLs, local tool caches (unless `--fresh` is used), and arbitrary runtime payloads invoked after import remain outside static scope.
- For untrusted agent execution, run inside VM isolation such as Briar.
