# tests/unit/test_config.py
import os
from pathlib import Path

from pare_firmware_mcp.config import load_config


def test_defaults_without_env(monkeypatch, tmp_path):
    for k in ("PARE_FW_STORE", "PARE_FW_STORE_MAX_BYTES"):
        monkeypatch.delenv(k, raising=False)
    cfg = load_config()
    assert cfg.store_max_bytes == 268435456
    assert cfg.store_root.name == "pare-firmware-mcp"   # under ~/.local/state


def test_env_override(monkeypatch, tmp_path):
    monkeypatch.setenv("PARE_FW_STORE", str(tmp_path / "fwstore"))
    monkeypatch.setenv("PARE_FW_STORE_MAX_BYTES", "1048576")
    cfg = load_config()
    assert cfg.store_root == tmp_path / "fwstore"
    assert cfg.store_max_bytes == 1048576


def test_bad_quota_is_named(monkeypatch, tmp_path):
    monkeypatch.setenv("PARE_FW_STORE_MAX_BYTES", "-1")
    try:
        load_config()
    except ValueError as e:
        assert "PARE_FW_STORE_MAX_BYTES" in str(e)
    else:
        raise AssertionError("bad quota must raise naming the variable")


def test_artifact_root_is_unset_by_default_and_read_from_the_environment(monkeypatch):
    monkeypatch.delenv("PARE_FW_ARTIFACT_ROOT", raising=False)
    assert load_config().artifact_root is None
    monkeypatch.setenv("PARE_FW_ARTIFACT_ROOT", "/srv/made-up")
    assert load_config().artifact_root == "/srv/made-up"
