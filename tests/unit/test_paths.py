"""Paths in one tool's reply are paths the other tools accept, and a path
without its region id is answered with the full one."""
import json

import pytest

from pare_firmware_mcp import session, tools
from tests.fixtures import synth


@pytest.fixture
async def fs(tmp_path, monkeypatch):
    """(session id, region id, extract's reply) for one extracted JFFS2 region."""
    monkeypatch.setattr(tools, "STORE", session.SessionStore(tmp_path / "store", 8 << 20))
    monkeypatch.setattr(tools, "SESSIONS", {})
    return await _extracted(tmp_path, synth.jffs2_fs(), "jffs2")


async def _extracted(tmp_path, data, name):
    img = tmp_path / "img.bin"
    img.write_bytes(data)
    out = json.loads(await tools.load(str(img)))
    rid = next(r["region_id"] for r in out["regions"] if r["name"] == name)
    return out["session"], rid, json.loads(await tools.extract(out["session"], rid))


def _copy_region(sid, rid, other):
    """A second region holding the same file names."""
    base = tools.SESSIONS[sid].store_dir / "extracted"
    for p in list((base / rid).rglob("*")):
        if p.is_file():
            target = base / other / p.relative_to(base / rid)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(p.read_bytes())


async def _error(coro):
    return json.loads(await coro)["error"]


async def _all_open(sid, res):
    assert res["tree"]
    for f in res["tree"]:
        for call in (tools.read_file(sid, f["path"]), tools.strings(sid, path=f["path"]),
                     tools.hash(sid, path=f["path"])):
            assert "error" not in json.loads(await call), f["path"]


async def test_every_path_extract_returns_opens_unchanged(fs):
    sid, rid, res = fs
    await _all_open(sid, res)
    again = json.loads(await tools.extract(sid, rid))      # from the saved record
    assert again["reused"] is True and again["tree"] == res["tree"]


async def test_embedded_rootfs_paths_open_unchanged(fs, tmp_path):
    kernel = synth.kernel_with(synth.cpio_newc(synth.ROOTFS))
    sid, rid, res = await _extracted(
        tmp_path, b"\xff" * 0x10000 + kernel + b"\xff" * 0x10000, "lzma-alone")
    assert f"{rid}/rootfs/etc/inittab" in [f["path"] for f in res["tree"]]
    await _all_open(sid, res)


@pytest.mark.parametrize("given", ["plain.cfg", "/plain.cfg", "./plain.cfg"])
async def test_a_bare_file_name_is_answered_with_its_full_path(fs, given):
    sid, rid, _ = fs
    for call in (tools.read_file(sid, given), tools.strings(sid, path=given),
                 tools.hash(sid, path=given)):
        assert f"Did you mean {rid}/plain.cfg?" in await _error(call)


async def test_a_name_in_two_regions_lists_both_and_opens_neither(fs):
    sid, rid, _ = fs
    _copy_region(sid, rid, "rffffffff")
    err = await _error(tools.read_file(sid, "etc/in.cfg"))
    assert f"{rid}/etc/in.cfg" in err and "rffffffff/etc/in.cfg" in err


async def test_suggestions_are_limited_to_five_and_count_the_rest(fs):
    sid, rid, _ = fs
    for i in range(6):
        _copy_region(sid, rid, f"rfffffff{i}")
    err = await _error(tools.read_file(sid, "plain.cfg"))
    assert err.count("/plain.cfg") == 5 and "2 more" in err


async def test_only_whole_path_components_match(fs):
    sid, _, _ = fs
    err = await _error(tools.read_file(sid, "ain.cfg"))
    assert "Did you mean" not in err and "call tree" in err


async def test_tree_suggests_directories_only(fs):
    sid, rid, _ = fs
    assert f"Did you mean {rid}/etc?" in await _error(tools.tree(sid, path="etc"))
    assert "Did you mean" not in await _error(tools.tree(sid, path="plain.cfg"))


async def test_hash_suggests_directories_too(fs):
    sid, rid, _ = fs
    assert f"Did you mean {rid}/etc?" in await _error(tools.hash(sid, path="etc"))


@pytest.mark.parametrize("given", ["../plain.cfg", "../../etc"])
async def test_a_path_outside_the_tree_gets_no_suggestion(fs, given):
    sid, _, _ = fs
    for call in (tools.read_file(sid, given), tools.tree(sid, path=given)):
        err = await _error(call)
        assert "outside the extracted tree" in err and "Did you mean" not in err
