# tests/unit/test_probe.py
import importlib
import os
import stat
import subprocess

from pare_firmware_mcp import probe


def _fake(tmp_path, name: str, version_text: str) -> str:
    p = tmp_path / name
    p.write_text(f"#!/bin/sh\necho {version_text}\n")
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p)


def test_present_tool_is_reported_with_version(tmp_path, monkeypatch):
    _fake(tmp_path, "jffs2reader", "jffs2reader 2.1.1")
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    found = {t.name: t for t in probe.probe()}
    assert found["jffs2reader"].path.startswith(str(tmp_path))
    assert found["jffs2reader"].version == "2.1.1"
    assert found["jffs2reader"].error is None


def test_absent_tool_is_named_absent_not_guessed(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))       # empty PATH
    found = {t.name: t for t in probe.probe()}
    assert all(t.path is None and "not found" in t.error for t in found.values())


def test_probe_runs_nothing_at_import(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("subprocess at import time")
    monkeypatch.setattr(subprocess, "run", refuse)
    importlib.reload(probe)


def test_version_command_failure_is_named_not_fatal(tmp_path, monkeypatch):
    p = tmp_path / "binwalk"
    p.write_text("#!/bin/sh\nexit 3\n")
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    found = {t.name: t for t in probe.probe()}
    assert found["binwalk"].path is not None
    assert found["binwalk"].version is None
    assert "version probe failed" in found["binwalk"].error
