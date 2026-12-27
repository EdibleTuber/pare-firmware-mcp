# tests/unit/test_extract.py
import hashlib, json
from pathlib import Path

import pytest

from pare_firmware_mcp import extract, session, tools
from tests.fixtures import synth


@pytest.fixture
def loaded(tmp_path, monkeypatch):
    monkeypatch.setenv("PARE_FW_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("PARE_FW_STORE_MAX_BYTES", str(8 << 20))
    tools.STORE = session.SessionStore.from_config()
    tools.SESSIONS = {}
    img = tmp_path / "synth.bin"
    img.write_bytes(synth.build_image())
    out = json.loads(asyncio_run(tools.load(str(img))))
    return out


def asyncio_run(coro):
    import asyncio
    return asyncio.run(coro)


def _region(out, name):
    return next(r for r in out["regions"] if r["name"] == name)


def test_extract_lzma_region_recovers_the_exact_payload(loaded):
    r = _region(loaded, "lzma-alone")
    res = json.loads(asyncio_run(tools.extract(loaded["session"], r["region_id"])))
    assert res["extractor"].startswith("stdlib-lzma")
    # tree paths start with the region id, as the other tools take them:
    names = {f["path"] for f in res["tree"]}
    assert f"{r['region_id']}/payload.bin" in names
    p = tools.SESSIONS[loaded["session"]].store_dir / "extracted" / r["region_id"] / "payload.bin"
    assert hashlib.sha256(p.read_bytes()).hexdigest() == \
        hashlib.sha256(synth.LZMA_PAYLOAD).hexdigest()


def test_extract_is_idempotent_and_renames_its_extractor(loaded):
    r = _region(loaded, "lzma-alone")
    a = json.loads(asyncio_run(tools.extract(loaded["session"], r["region_id"])))
    b = json.loads(asyncio_run(tools.extract(loaded["session"], r["region_id"])))
    assert a["reused"] is False and b["reused"] is True
    assert a["tree"] == b["tree"]
    assert a["extractor"] == b["extractor"] and a["extractor"].startswith("stdlib-lzma")   # §4 rule 2: named


def test_missing_external_extractor_is_a_named_refusal(loaded, monkeypatch):
    r = _region(loaded, "7z")
    monkeypatch.setattr(tools.probe, "probe", lambda: [])   # host-agnostic: no tools found
    out = json.loads(asyncio_run(tools.extract(loaded["session"], r["region_id"])))
    assert "no 7z extractor on this host" in out["error"]   # refusal names the tool


def test_unknown_region_id_is_named(loaded):
    out = json.loads(asyncio_run(tools.extract(loaded["session"], "rdeadbeef")))
    assert "no region" in out["error"]


def test_extract_refuses_before_crossing_the_scratch_quota(loaded):
    sess = tools.SESSIONS[loaded["session"]]
    tools.STORE.max_bytes = sess.scratch_bytes() + 100     # payload is about 6.8 KB
    r = _region(loaded, "lzma-alone")
    res = json.loads(asyncio_run(tools.extract(loaded["session"], r["region_id"])))
    assert "scratch quota" in res["error"]
    assert not (sess.store_dir / "extracted" / r["region_id"]).exists()


def test_tree_lists_extracted_files_bounded(loaded):
    r = _region(loaded, "lzma-alone")
    asyncio_run(tools.extract(loaded["session"], r["region_id"]))
    t = json.loads(asyncio_run(tools.tree(loaded["session"])))
    assert any(f["path"].endswith("payload.bin") for f in t["entries"])
    assert t["limit_applied"] >= len(t["entries"]) - t["remaining"]


def test_tree_refuses_paths_outside_the_extracted_tree(loaded):
    r = _region(loaded, "lzma-alone")
    asyncio_run(tools.extract(loaded["session"], r["region_id"]))
    t = json.loads(asyncio_run(tools.tree(loaded["session"], path="../..")))
    assert "outside the extracted tree" in t["error"]


def test_status_lists_what_was_extracted(loaded):
    r = _region(loaded, "lzma-alone")
    asyncio_run(tools.extract(loaded["session"], r["region_id"]))
    st = json.loads(asyncio_run(tools.status(loaded["session"])))
    assert [e["region_id"] for e in st["extracted"]] == [r["region_id"]]


def test_squashfs_command_names_the_image(loaded, monkeypatch):
    seen = []
    monkeypatch.setattr(extract, "_external", lambda argv, tool, work, budget: seen.append(argv))
    monkeypatch.setattr(tools.probe, "probe", lambda: [
        tools.probe.ToolInfo("unsquashfs", "/x/unsquashfs", "4.6.1", None)])
    r = _region(loaded, "squashfs")
    res = json.loads(asyncio_run(tools.extract(loaded["session"], r["region_id"])))
    assert res["extractor_version"] == "4.6.1"
    assert seen[0][-1].endswith(f"{r['region_id']}.window")
