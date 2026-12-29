# hedgerow

One command that runs Buckthorn and Hayward together. Zero telemetry, no local root CA.

## Install

```sh
pip install hedgerow
# or
uv tool install hedgerow
```

## Run a command with both layers on

```sh
hedgerow run -- pip install requests
hedgerow run -- python train.py
```

`hedgerow run` starts Buckthorn's localhost proxy for PyPI, npm, and Hugging Face Hub (setting `PIP_INDEX_URL`, `UV_DEFAULT_INDEX`, `PDM_PYPI_URL`, `npm_config_registry`, `BUN_CONFIG_REGISTRY`, `YARN_REGISTRY`, `YARN_NPM_REGISTRY_SERVER`, `HF_ENDPOINT`, and `HF_HUB_DISABLE_XET=1`). It also turns on `hayward.guard` through a temporary `sitecustomize.py` on `PYTHONPATH`, refusing unallowlisted `trust_remote_code` by default (pass `--vet-remote-code` to vet unallowlisted remote code with Buckthorn instead).

Flagged, unverified, and known-malware downloads get HTTP 403 before bytes hit disk. Unsafe `pickle.load`, `torch.load`, `joblib.load`, and `numpy.load(allow_pickle=True)` calls are refused before code runs.

Pass `--fresh` to bypass local `pip`, `uv`, and `npm` caches, `--vet-remote-code` to vet unallowlisted remote code with Buckthorn, or `--no-proxy` / `--no-guard` to turn off one layer.

## Repo and workstation audits

```sh
hedgerow init
hedgerow init --claude-hook
hedgerow audit
hedgerow audit --host --offline
hedgerow audit --offline --format sarif --output hedgerow.sarif
hedgerow agent install claude-code   # or antigravity
```

`hedgerow init` writes `hedgerow.toml` (mode `0644`, meant for git), sets up Buckthorn's GitHub Actions workflow and pre-commit hook when lockfiles are present, and optionally installs Buckthorn's Claude Code hook.

`hedgerow audit` scans model files (Hayward), lockfiles (Buckthorn), MCP configs (Buckthorn), coding-agent instructions and configs, active git hooks, and local Hugging Face folders in one text, JSON, or SARIF 2.1.0 report. Pass `--no-agents` to skip agent files, `--offline` to skip network checks, or `--no-config` in CI for untrusted repos.

`hedgerow audit --host` runs a read-only check of your workstation: global MCP configs, agent instructions and hooks, IDE extensions, and local Ollama GGUF blobs. It never prints secret env values.

## Allowlists with expiry

```sh
hedgerow allow last
hedgerow allow add --rule BKT-EXFIL-003 --package demo --reason "internal test fixture" --expires 7d
hedgerow allow ack --rule BKT-SKIP-001 --package demo --version 1.0.0 --sha256 <sha256> --reason "reviewed" --expires 7d
hedgerow cache status
hedgerow cache clear
```

`hedgerow allow last` prints the most recent blocked artifact and a quoted suggestion you can review. Temporary allowlist entries are dropped once `expires_at` passes, and cached artifacts are invalidated.

## Always-on local daemon, shell hook, and dashboard

```sh
hedgerow enable
hedgerow ui
hedgerow status
hedgerow doctor
hedgerow pause 15m
hedgerow resume
hedgerow down
```

`hedgerow enable` installs the per-user auto-start daemon service and fenced shell hook in one step. `hedgerow ui` opens the localhost dashboard in your browser. Use `hedgerow pause 15m` (or `until 09:00`) and `hedgerow resume` to step aside temporarily.

Supported shells: `zsh`, `bash`, `fish`, and `powershell`.

```sh
eval "$(hedgerow shell-hook zsh)"   # or bash
hedgerow shell-hook fish | source   # fish
```

Wrapped tools: `pip`, `pip3`, `uv`, `uvx`, `pipx`, `npm`, `pnpm`, `yarn`, `npx`, `bun`, `bunx`, `pnpx`, `pdm`, `hf`, and `huggingface-cli`. Set `HEDGEROW_BYPASS=1` for a single command if you need to skip the wrapper.

## MCP runtime guards and policies

```sh
hedgerow mcp
hedgerow mcp-policy init --profile balanced --output mcp-policy.json
hedgerow mcp-policy check mcp-policy.json
hedgerow mcp-wrap --policy mcp-policy.json -- npx -y @modelcontextprotocol/server-filesystem .
hedgerow mcp-proxy --upstream https://mcp.example.com/mcp --policy mcp-policy.json
```

`hedgerow mcp` starts a unified local MCP server for Buckthorn, Hayward, and `hedgerow_audit`.

`hedgerow mcp-wrap` wraps a stdio MCP server and checks tool poisoning, rug pulls (pinning `tools/list` definitions), secret leaks, SSRF, and sensitive paths.

`hedgerow mcp-proxy` runs a loopback Streamable HTTP and legacy SSE proxy in front of a remote MCP server with the same runtime checks and IP-pinned upstream connections.

Policies use `pinfold.dev/mcp-guardrails/v1` with `strict`, `balanced`, and `audit` presets.

## Config and audit log

Create a starter config at `$XDG_CONFIG_HOME/hedgerow/config.toml` (or pass `--path ./hedgerow.toml`):

```sh
hedgerow config init
hedgerow config show
hedgerow run --config ./hedgerow.toml -- uv pip install -r requirements.txt
hedgerow log
```

Project `hedgerow.toml` files are never auto-loaded from untrusted directories; pass `--config` explicitly. Audit logs record command basename, exit code, and scan counts only, never full arguments or environment values.

## Pass-through subcommands

Buckthorn: `proxy`, `check`, `diff`, `env`, `osv`, `guard`, `hook`, `hf`.

Hayward: `scan`, `hub`, `verify`, `receipt`, `lock`, `explain`.

## Limits

Already-cached packages in `pip`, `uv`, `npm`, or `HF_HOME` skip the proxy unless you pass `--fresh`. Direct git or tarball URLs also skip index-URL rewriting, so pair `hedgerow run` with `hedgerow audit` in CI. Static checks cover install, start-up, and import code; they are not a sandbox.

## License

MIT
