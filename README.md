# hedgerow

One command that runs Buckthorn and Hayward together. Zero telemetry, no local root CA.

## Install

```sh
pip install hedgerow
```

## Run a command with both layers on

```sh
hedgerow run -- pip install requests
hedgerow run -- python train.py
```

`hedgerow run` starts Buckthorn's localhost proxy for PyPI, npm, and Hugging Face Hub (setting `PIP_INDEX_URL`, `UV_DEFAULT_INDEX`, `npm_config_registry`, `HF_ENDPOINT`, and `HF_HUB_DISABLE_XET=1`). It also turns on `hayward.guard` through a temporary `sitecustomize.py` on `PYTHONPATH`, with `--vet-remote-code` on by default.

Flagged, unverified, and known-malware downloads get HTTP 403 before bytes hit disk. Unsafe `pickle.load`, `torch.load`, `joblib.load`, and `numpy.load(allow_pickle=True)` calls are refused before code runs.

Pass `--no-proxy`, `--no-guard`, or `--no-vet-remote-code` to turn off one layer.

## Subcommands

`hedgerow proxy`, `hedgerow check`, `hedgerow diff`, `hedgerow env`, and `hedgerow init` pass through to Buckthorn.

`hedgerow scan` and `hedgerow hub` pass through to Hayward.

```sh
hedgerow proxy
hedgerow check uv.lock
hedgerow scan ./models
```

## Limits

Already-cached packages in `pip`, `uv`, `npm`, or `HF_HOME` skip the proxy. Direct git or tarball URLs also skip index-URL rewriting, so pair `hedgerow run` with `hedgerow check` in CI. Static checks cover install, start-up, and import code; they are not a sandbox.

## License

MIT
