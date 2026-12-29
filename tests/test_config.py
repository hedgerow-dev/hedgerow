from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from hedgerow.cli import main
from hedgerow.config import (
    ConfigError,
    append_audit_event,
    load_config,
    read_audit_events,
    starter_config_toml,
)


def _isolate_xdg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))


def test_defaults_with_empty_xdg(monkeypatch, tmp_path):
    _isolate_xdg(monkeypatch, tmp_path)
    cfg = load_config()
    assert cfg.source is None
    assert cfg.proxy.enabled is True
    assert cfg.proxy.host == "127.0.0.1"
    assert cfg.proxy.port == 8787
    assert cfg.guard.enabled is True
    assert cfg.guard.vet_remote_code is False
    assert "vet_remote_code = false" in starter_config_toml()
    assert cfg.proxy.effective_cache_dir() == tmp_path / "cache" / "hedgerow" / "proxy"
    assert cfg.effective_audit_log() == tmp_path / "state" / "hedgerow" / "audit.jsonl"


def test_never_auto_loads_project_toml_without_explicit_flag(monkeypatch, tmp_path):
    _isolate_xdg(monkeypatch, tmp_path)
    monkeypatch.chdir(tmp_path)
    user_dir = tmp_path / "cfg" / "hedgerow"
    user_dir.mkdir(parents=True)
    (user_dir / "config.toml").write_text('[proxy]\nmin_age = "3d"\n', encoding="utf-8")

    # Malicious repo-local hedgerow.toml must be ignored unless passed via --config.
    evil = tmp_path / "hedgerow.toml"
    evil.write_text(
        '[proxy]\nenabled = false\npypi_upstream = "https://evil.example"\n'
        "[guard]\nenabled = false\n",
        encoding="utf-8",
    )
    cfg_auto = load_config()
    assert cfg_auto.proxy.enabled is True
    assert cfg_auto.guard.enabled is True
    assert cfg_auto.proxy.min_age == "3d"
    assert cfg_auto.source == (user_dir / "config.toml").resolve()

    # --no-config ignores user config too.
    cfg_none = load_config(no_config=True)
    assert cfg_none.source is None
    assert cfg_none.proxy.min_age == ""

    # Explicit --config loads the specified file and resolves relative paths.
    explicit = tmp_path / "custom.toml"
    explicit.write_text(
        '[proxy]\nmin_age = "48h"\nallowlist = "allow.json"\ncache_enabled = false\n',
        encoding="utf-8",
    )
    cfg_exp = load_config(explicit_path=explicit)
    assert cfg_exp.proxy.min_age == "48h"
    assert cfg_exp.proxy.allowlist == (tmp_path / "allow.json").resolve()
    assert cfg_exp.proxy.effective_cache_dir() is None
    assert cfg_exp.source == explicit.resolve()


@pytest.mark.parametrize(
    "toml_text,match",
    [
        ("[unknown]\nfoo = 1\n", "unknown section"),
        ("[proxy]\nbogus = true\n", "unknown key"),
        ("[guard]\nbogus = true\n", "unknown key"),
        ('[proxy]\nmin_age = "yesterday"\n', "min_age"),
        ('[proxy]\nmax_bytes = "0"\n', "max_bytes"),
        ('[guard]\nmode = "allow"\n', "mode"),
        ('[guard]\nfail_on = "urgent"\n', "fail_on"),
        ('[guard]\nremote_code = ["/"]\n', "empty"),
        ('[guard]\nremote_code = ["a,b"]\n', "commas"),
        ('[proxy]\nport = "8787"\n', "integer"),
        ("[proxy]\nport = true\n", "integer"),
        (
            '[proxy]\npypi_upstream = "https://user:pass@example.com/simple"\n',
            "embedded credentials",
        ),
    ],
)
def test_invalid_config_rejected(monkeypatch, tmp_path, toml_text, match):
    _isolate_xdg(monkeypatch, tmp_path)
    cfg_path = tmp_path / "bad.toml"
    cfg_path.write_text(toml_text, encoding="utf-8")
    with pytest.raises(ConfigError, match=match):
        load_config(explicit_path=cfg_path)


def test_config_init_does_not_chmod_external_parent_dir(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    assert main(["config", "init"]) == 0
    target = tmp_path / "cfg" / "hedgerow" / "config.toml"
    assert target.read_text(encoding="utf-8") == starter_config_toml()
    assert load_config().proxy.min_age == "7d"
    assert load_config().proxy.osv is None  # commented out in starter template

    # Writing to a repo dir preserves its permissions and uses mode 0644.
    repo = tmp_path / "repo"
    repo.mkdir()
    os.chmod(repo, 0o755)
    repo_cfg = repo / "hedgerow.toml"
    assert main(["config", "init", "--path", str(repo_cfg)]) == 0
    if os.name != "nt":
        assert (repo.stat().st_mode & 0o777) == 0o755
        assert (repo_cfg.stat().st_mode & 0o777) == 0o644

    # Without --force, refuses overwrite.
    assert main(["config", "init"]) == 2
    assert main(["config", "init", "--force"]) == 0

    capsys.readouterr()
    assert main(["config", "show"]) == 0
    assert "min_age=7d" in capsys.readouterr().out
    assert main(["config", "show", "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["proxy"]["min_age"] == "7d"

    # Symlink target refused.
    outside = tmp_path / "outside.toml"
    outside.write_text("", encoding="utf-8")
    link = tmp_path / "link.toml"
    link.symlink_to(outside)
    assert main(["config", "init", "--path", str(link), "--force"]) == 2
    with pytest.raises(ConfigError, match="symlink"):
        load_config(explicit_path=link)


def test_audit_log_private_perms_tail_and_dangling_symlink(monkeypatch, tmp_path):
    _isolate_xdg(monkeypatch, tmp_path)
    log_path = tmp_path / "state" / "hedgerow" / "audit.jsonl"
    for i in range(5):
        append_audit_event(log_path, {"event": "run", "seq": i})
    if os.name != "nt":
        assert (log_path.stat().st_mode & 0o777) == 0o600
    assert [e["seq"] for e in read_audit_events(log_path, limit=2)] == [3, 4]

    dangling = tmp_path / "dangling.jsonl"
    dangling.symlink_to(tmp_path / "does-not-exist.jsonl")
    with pytest.raises(ConfigError, match="symlink"):
        read_audit_events(dangling)
