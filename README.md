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

`hedgerow run` starts Buckthorn's localhost proxy for PyPI, npm, and Hugging Face Hub (setting `PIP_INDEX_URL`, `UV_DEFAULT_INDEX`, `npm_config_registry`, `YARN_NPM_REGISTRY_SERVER`, `HF_ENDPOINT`, and `HF_HUB_DISABLE_XET=1`). It also turns on `hayward.guard` through a temporary `sitecustomize.py` on `PYTHONPATH`, with `--vet-remote-code` on by default.

Flagged, unverified, and known-malware downloads get HTTP 403 before bytes hit disk. Unsafe `pickle.load`, `torch.load`, `joblib.load`, and `numpy.load(allow_pickle=True)` calls are refused before code runs.

Pass `--fresh` to bypass local `pip`, `uv`, and `npm` caches, or `--no-proxy`, `--no-guard`, or `--no-vet-remote-code` to turn off one layer.

## Repo onboarding, audit, and allowlists

```sh
hedgerow init
hedgerow init --claude-hook
hedgerow audit
hedgerow audit --offline --format sarif --output hedgerow.sarif
hedgerow allow add --rule BKT-EXFIL-003 --package demo --reason "internal test fixture"
hedgerow cache status
hedgerow cache clear
```

`hedgerow init` writes `hedgerow.toml` (mode `0644`, meant for git), sets up Buckthorn's GitHub Actions workflow and pre-commit hook when lockfiles are present, and optionally installs Buckthorn's Claude Code hook.

`hedgerow audit` scans model files (Hayward), lockfiles (Buckthorn), and MCP configs (Buckthorn) in one text, JSON, or SARIF 2.1.0 report. Pass `--offline` to skip network lockfile and MCP checks, or `--no-config` in CI for untrusted repos.

## Always-on local daemon and shell hook

```sh
hedgerow up
hedgerow status
hedgerow doctor
hedgerow down
```

To route interactive `pip`, `uv`, `npm`, `pnpm`, `yarn`, and `npx` calls through the daemon (falling back to `hedgerow run` when stopped):

```sh
eval "$(hedgerow shell-hook zsh)"   # or bash
hedgerow shell-hook fish | source   # fish
```

Set `HEDGEROW_BYPASS=1` for a single command if you need to skip the wrapper.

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

Buckthorn: `proxy`, `check`, `diff`, `env`, `osv`, `guard`, `hook`, `hf`, `mcp`.

Hayward: `scan`, `hub`, `verify`, `receipt`, `lock`.

## Limits

Already-cached packages in `pip`, `uv`, `npm`, or `HF_HOME` skip the proxy unless you pass `--fresh`. Direct git or tarball URLs also skip index-URL rewriting, so pair `hedgerow run` with `hedgerow audit` in CI. Static checks cover install, start-up, and import code; they are not a sandbox.

## License

MIT
