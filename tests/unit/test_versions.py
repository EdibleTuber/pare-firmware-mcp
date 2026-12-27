# tests/unit/test_versions.py
import json

from pare_firmware_mcp import session, tools
from tests.fixtures import synth


def asyncio_run(coro):
    import asyncio
    return asyncio.run(coro)


def _loaded(tmp_path, monkeypatch):
    monkeypatch.setenv("PARE_FW_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("PARE_FW_STORE_MAX_BYTES", str(8 << 20))
    tools.STORE = session.SessionStore.from_config()
    tools.SESSIONS = {}
    img = tmp_path / "synth.bin"
    img.write_bytes(synth.build_image())
    return json.loads(asyncio_run(tools.load(str(img))))


def test_versions_finds_kernel_from_the_sound_uimage(tmp_path, monkeypatch):
    out = _loaded(tmp_path, monkeypatch)
    res = json.loads(asyncio_run(tools.versions(out["session"])))
    kernel = [v for v in res["versions"] if v["component"] == "kernel"]
    assert kernel and kernel[0]["version"].startswith("3.10.14")
    assert kernel[0]["source"].startswith("region:")     # found in the image window


def test_versions_finds_busybox_from_the_extracted_payload(tmp_path, monkeypatch):
    out = _loaded(tmp_path, monkeypatch)
    lzma_region = next(r for r in out["regions"] if r["name"] == "lzma-alone")
    asyncio_run(tools.extract(out["session"], lzma_region["region_id"]))
    res = json.loads(asyncio_run(tools.versions(out["session"])))
    bb = [v for v in res["versions"] if v["component"] == "busybox"]
    assert bb and bb[0]["version"] == "1.24.1"
    assert bb[0]["source"].startswith("extracted:")     # found in the payload file


def test_entropy_for_a_region_and_its_peaks(tmp_path, monkeypatch):
    out = _loaded(tmp_path, monkeypatch)
    pad = next(r for r in out["regions"] if r["name"] == "erase-run")
    res = json.loads(asyncio_run(tools.entropy(out["session"], region_id=pad["region_id"])))
    assert res["blocks"] and all(b["entropy"] < 0.1 for b in res["blocks"])
    assert res["peaks"] == []


def test_entropy_of_the_whole_image_is_bounded(tmp_path, monkeypatch):
    out = _loaded(tmp_path, monkeypatch)
    res = json.loads(asyncio_run(tools.entropy(out["session"], max_blocks=3)))
    assert len(res["blocks"]) == 3 and res["limit_applied"] == 3
    assert res["remaining"] == -(-out["size"] // 4096) - 3


def test_a_component_is_reported_once_per_source(tmp_path, monkeypatch):
    out = _loaded(tmp_path, monkeypatch)
    rows = json.loads(asyncio_run(tools.versions(out["session"])))["versions"]
    keys = [(r["component"], r["source"]) for r in rows]
    assert len(keys) == len(set(keys))
def test_prose_about_linux_versions_is_not_a_kernel_version():
    from pare_firmware_mcp import query
    text = b"works on any Linux version (version 2.4 or later). Linux version 3.10.14 (root@x)"
    assert [v["version"] for v in query.fingerprints(text, "x")] == ["3.10.14"]
