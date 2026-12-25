from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from buckthorn.findings import COVERAGE_RULE_IDS

from hedgerow.allow import add_ack_entry, add_allow_entry, list_entries, remove_entries
from hedgerow.cli import main
from hedgerow.config import ConfigError


def _isolate_xdg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))


def test_allow_add_ack_list_remove_cli(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    al = tmp_path / "allow.json"
    sha = "a" * 64

    assert (
        main(
            [
                "allow",
                "add",
                "--allowlist",
                str(al),
                "--rule",
                "BKT-EXFIL-003",
                "--package",
                "demo",
                "--version",
                "1.0.0",
                "--ecosystem",
                "pypi",
                "--reason",
                "internal test fixture",
            ]
        )
        == 0
    )
    gap_rule = sorted(COVERAGE_RULE_IDS)[0]
    assert (
        main(
            [
                "allow",
                "ack",
                "--allowlist",
                str(al),
                "--rule",
                gap_rule,
                "--package",
                "demo",
                "--version",
                "1.0.0",
                "--sha256",
                sha,
                "--reason",
                "reviewed manually",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["allow", "list", "--allowlist", str(al), "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert len(doc["allow"]) == 1
    assert len(doc["acknowledge_unverified"]) == 1
    assert doc["acknowledge_unverified"][0]["sha256"] == sha

    assert (
        main(
            [
                "allow",
                "remove",
                "--allowlist",
                str(al),
                "--rule",
                "BKT-EXFIL-003",
                "--package",
                "demo",
            ]
        )
        == 0
    )
    assert len(list_entries(al)["allow"]) == 0
    assert remove_entries(al, rule=gap_rule, package="demo", sha256=sha) == 1
    assert len(list_entries(al)["acknowledge_unverified"]) == 0


def test_allow_rejects_bad_entries_and_symlinks(tmp_path):
    al = tmp_path / "allow.json"
    gap_rule = sorted(COVERAGE_RULE_IDS)[0]
    # Coverage gap cannot go in `allow`.
    with pytest.raises(ConfigError):
        add_allow_entry(al, rule=gap_rule, package="demo", reason="no")
    # Bad SHA-256 rejected in `ack`.
    with pytest.raises(ConfigError, match="64-character"):
        add_ack_entry(
            al,
            rule=gap_rule,
            package="demo",
            version="1.0.0",
            sha256="not-a-hash",
            reason="no",
        )
    # Symlink refused.
    outside = tmp_path / "outside.json"
    outside.write_text('{"allow": []}', encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(outside)
    with pytest.raises(ConfigError, match="symlink"):
        add_allow_entry(link, rule="BKT-EXFIL-003", package="demo", reason="no")


def test_allow_default_path_uses_config_dir(monkeypatch, tmp_path, capsys):
    _isolate_xdg(monkeypatch, tmp_path)
    other_cwd = tmp_path / "elsewhere"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)
    assert (
        main(
            [
                "allow",
                "add",
                "--rule",
                "BKT-EXFIL-003",
                "--package",
                "demo",
                "--reason",
                "default location check",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert not (other_cwd / "buckthorn-allow.json").exists()
    expected = tmp_path / "cfg" / "hedgerow" / "buckthorn-allow.json"
    assert expected.is_file()
    if os.name != "nt":
        assert (expected.stat().st_mode & 0o777) == 0o600

    project_allow = other_cwd / "buckthorn-allow.json"
    assert (
        main(
            [
                "allow",
                "add",
                "--allowlist",
                str(project_allow),
                "--rule",
                "BKT-EXFIL-003",
                "--package",
                "demo",
                "--reason",
                "project local location check",
            ]
        )
        == 0
    )
    assert project_allow.is_file()
    if os.name != "nt":
        assert (project_allow.stat().st_mode & 0o777) == 0o644
