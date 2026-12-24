# tests/unit/test_session.py
from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from pare_firmware_mcp import session


def _image(tmp_path: Path, name: str = "img.bin", data: bytes = b"A" * 4096) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_identity_is_the_sha256_not_the_path(tmp_path):
    img = _image(tmp_path)
    store = session.SessionStore(tmp_path / "store", max_bytes=1 << 20)
    s1 = store.open(img)
    assert s1.session_id == hashlib.sha256(img.read_bytes()).hexdigest()
    assert s1.size == 4096
    # Re-opening the same bytes from a different path yields the SAME session id
    # and the same store dir (spec §1: identity is the sha256).
    img2 = _image(tmp_path, "copy.bin")
    s2 = store.open(img2)
    assert s2.session_id == s1.session_id
    assert s2.store_dir == s1.store_dir


def test_expected_sha256_mismatch_is_a_named_refusal(tmp_path):
    img = _image(tmp_path)
    store = session.SessionStore(tmp_path / "store", max_bytes=1 << 20)
    with pytest.raises(session.Sha256Mismatch) as exc:
        store.open(img, expected_sha256="0" * 64)
    msg = str(exc.value)
    assert "sha256 mismatch" in msg
    assert "0" * 64 in msg                       # the expected hash is named
    assert hashlib.sha256(img.read_bytes()).hexdigest() in msg   # and the actual one


def test_missing_image_is_named(tmp_path):
    store = session.SessionStore(tmp_path / "store", max_bytes=1 << 20)
    with pytest.raises(session.ImageNotFound):
        store.open(tmp_path / "nope.bin")


def test_the_loaded_image_is_never_written(tmp_path):
    # Spec §5 zone 1, promoted to an invariant: the worker never opens the
    # loaded path in write mode.
    img = _image(tmp_path)
    before = img.read_bytes(), img.stat().st_mtime_ns
    store = session.SessionStore(tmp_path / "store", max_bytes=1 << 20)
    store.open(img)
    assert (img.read_bytes(), img.stat().st_mtime_ns) == before


def test_store_dir_is_keyed_by_hash(tmp_path):
    img = _image(tmp_path)
    store = session.SessionStore(tmp_path / "store", max_bytes=1 << 20)
    s = store.open(img)
    assert s.store_dir == tmp_path / "store" / s.session_id
    assert s.store_dir.is_dir()


def test_get_rebuilds_a_session_after_a_restart(tmp_path):
    img = _image(tmp_path)
    sid = session.SessionStore(tmp_path / "store", max_bytes=1 << 20).open(img).session_id
    again = session.SessionStore(tmp_path / "store", max_bytes=1 << 20).get(sid)
    assert again.size == 4096
    assert again.read_image() == img.read_bytes()


def test_session_id_cannot_leave_the_store(tmp_path):
    store = session.SessionStore(tmp_path / "store", max_bytes=1 << 20)
    for bad in ("..", "../..", "/etc", "", "A" * 64):
        with pytest.raises(session.SessionError):
            store.get(bad)


def test_an_image_changed_after_load_is_refused(tmp_path):
    img = _image(tmp_path)
    s = session.SessionStore(tmp_path / "store", max_bytes=1 << 20).open(img)
    img.write_bytes(b"B" * 4096)
    with pytest.raises(session.Sha256Mismatch):
        s.read_image()
