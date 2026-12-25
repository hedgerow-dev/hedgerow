# Releasing

Releases go to PyPI from `.github/workflows/release.yml` when a GitHub release
is published, using PyPI Trusted Publishing (OIDC). No API token is stored.

## One-time setup

On pypi.org, under Account settings, Publishing, add a pending publisher:

- PyPI project name: `hedgerow`
- Owner: `hedgerow-dev`
- Repository name: `hedgerow`
- Workflow name: `release.yml`
- Environment name: `pypi`

On GitHub, under Settings, Environments, create `pypi` and optionally require
reviewer approval before uploads publish.

## Each release

1. Verify `buckthorn` and `hayward` minimum versions in `pyproject.toml` are already published on PyPI.
2. Update version in `pyproject.toml`, `hedgerow/__init__.py`, and `CHANGELOG.md`.
3. Run `ruff check .`, `ruff format --check hedgerow tests`, and `pytest`.
4. Merge to `main` and wait for CI.
5. Run the `Release` workflow manually (`workflow_dispatch`) on `main` to test building and installing the wheel without publishing.
6. Draft and publish a GitHub release tagged `vX.Y.Z` on `main`. The tag must match `pyproject.toml`.
7. Check https://pypi.org/p/hedgerow and run `uvx hedgerow --version`.
