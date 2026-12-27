import bz2, gzip, json, lzma, os

import pytest

from pare_firmware_mcp import extract, limits, nested, session, tools
from pare_firmware_mcp.formats import cpio
from tests.fixtures import synth

PACKERS = {"cpio": lambda b: b, "gzip": gzip.compress, "bzip2": bz2.compress,
           "xz": lzma.compress, "lzma": synth._lzma_alone, "lzop": synth.lzop}


@pytest.fixture
def run(tmp_path, monkeypatch):
    """Extract the kernel region of an image holding the given archive."""
    monkeypatch.setattr(tools, "STORE", session.SessionStore(tmp_path / "store", 8 << 20))
    monkeypatch.setattr(tools, "SESSIONS", {})

    async def go(archive, quota=None):
        img = tmp_path / "img.bin"
        img.write_bytes(b"\xff" * 0x10000 + synth.kernel_with(archive) + b"\xff" * 0x10000)
        out = json.loads(await tools.load(str(img)))
        rid = next(r["region_id"] for r in out["regions"] if r["name"] == "lzma-alone")
        sess = tools.SESSIONS[out["session"]]
        if quota is not None:
            tools.STORE.max_bytes = sess.scratch_bytes() + quota
        res = json.loads(await tools.extract(out["session"], rid))
        return res, sess.store_dir / "extracted" / rid, out["session"], rid
    return go


@pytest.mark.parametrize("fmt", PACKERS)
async def test_embedded_rootfs_is_unpacked(run, fmt):
    res, root, sid, rid = await run(PACKERS[fmt](synth.cpio_newc(synth.ROOTFS)))
    [found] = res["embedded_rootfs"]
    payload = (root / "payload.bin").read_bytes()
    assert (found["format"], found["entries"], found["path"]) == (fmt, 8, f"{rid}/rootfs")
    assert payload[found["offset"]:].startswith(PACKERS[fmt](synth.cpio_newc(synth.ROOTFS))[:4])
    assert (root / "rootfs/etc/start").read_bytes() == b"#!/bin/sh\necho made up\n"
    assert os.readlink(root / "rootfs/init") == "bin/busybox"
    assert found["boot_files"] == [
        {"path": f"{rid}/rootfs/init", "link_to": "bin/busybox"},
        {"path": f"{rid}/rootfs/etc/inittab", "size": 21}]
    assert f"unpacked to {rid}/rootfs" in res["summary"]
    assert res["findings"] == ["rootfs: 1 device nodes or other special files not created"]
    hits = json.loads(await tools.grep(sid, "sysinit"))["hits"]
    # A stored archive is also readable inside the kernel itself.
    assert f"{rid}/rootfs/etc/inittab" in [h["file"] for h in hits]
    entries = json.loads(await tools.tree(sid))["entries"]
    assert {"path": f"{rid}/rootfs/init", "kind": "symlink", "size": 11,
            "link_to": "bin/busybox"} in entries
    assert json.loads(await tools.extract(sid, rid))["reused"] is True


async def test_a_kernel_without_an_archive_reports_none(run):
    res, root, _, _ = await run(b"")
    assert (res["embedded_rootfs"], res["findings"]) == ([], [])
    assert [p.name for p in root.iterdir()] == ["payload.bin"]


async def test_lz4_archive_is_named_not_unpacked(run):
    res, root, _, rid = await run(b"\x02\x21\x4c\x18\x00\x10\x00\x00\xf0\x20070701" + b"0" * 200)
    assert res["embedded_rootfs"][0]["path"] is None
    assert "NOT unpacked" in res["summary"]
    assert "lz4 cpio archive at 0x" in res["findings"][0] and "no LZ4 extractor" in res["findings"][0]
    assert (root / "payload.bin").is_file()


async def test_archive_over_the_quota_keeps_the_kernel_and_says_so(run):
    big = synth.lzop(synth.cpio_newc([("big", 0o100644, bytes(1 << 20))]))
    res, root, _, _ = await run(big, quota=(1 << 20) + 200_000)
    assert "scratch quota" in res["findings"][0]
    assert [p.name for p in root.iterdir()] == ["payload.bin"]


async def test_damaged_archive_is_reported(run):
    bad = bytearray(synth.lzop(synth.cpio_newc(synth.ROOTFS), block=256))
    bad[-30] ^= 1
    res, _, _, _ = await run(bytes(bad))
    assert "checksum mismatch" in res["findings"][0]


async def test_truncated_cpio_keeps_what_was_read(run):
    whole = synth.cpio_newc(synth.ROOTFS, trailer=False)
    res, root, _, _ = await run(gzip.compress(whole))
    assert "incomplete" in res["findings"][-1] or "incomplete" in res["findings"][0]
    assert (root / "rootfs/etc/inittab").is_file()


async def test_hostile_names_and_links_stay_inside(run, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    res, root, sid, rid = await run(synth.cpio_newc([
        ("../../up", 0o100644, b"x"), (f"{outside}/abs", 0o100644, b"x"),
        ("esc", 0o120777, str(outside).encode()), ("esc/through", 0o100644, b"x"),
        ("esc2", 0o120777, str(outside).encode()), ("esc2/link", 0o120777, b"y"),
        ("passwd", 0o120777, b"/etc/passwd"),
        ("etc", 0o040755, b""), ("etc", 0o100644, b"file over a directory")]))
    assert list(outside.iterdir()) == []
    assert not list(tmp_path.rglob("up"))
    assert (root / f"rootfs/{str(outside).lstrip('/')}/abs").is_file()
    assert (root / "rootfs/esc").is_dir() and not (root / "rootfs/esc").is_symlink()
    text = " ".join(res["findings"])
    assert "leaves the archive" in text and "esc: link not created" in text
    out = json.loads(await tools.read_file(sid, f"{rid}/rootfs/passwd"))
    assert "outside the extracted tree" in out["error"]


async def test_reply_stays_short_for_a_large_rootfs(run):
    names = [(f"lib/some/long/directory/file-{i:04}.so", 0o100644, b"x") for i in range(700)]
    res, _, _, _ = await run(synth.lzop(synth.cpio_newc(names)))
    assert len(json.dumps(res)) < 8000
    assert len(res["tree"]) == limits.EXTRACT_TREE_ENTRIES
    assert res["remaining"] == 701 - limits.EXTRACT_TREE_ENTRIES


def test_hard_links_share_the_data_of_the_last_one():
    def entry(name, data):
        raw = synth.cpio_newc([(name, 0o100755, data)], trailer=False)
        return raw[:38] + b"00000002" + raw[46:]            # nlink
    entries, _, problem = cpio.parse(entry("a", b"") + entry("b", b"same") + synth.cpio_newc([]))
    assert problem is None
    assert [(e.name, e.data) for e in entries] == [("a", b"same"), ("b", b"same")]


def test_two_archives_are_both_found():
    one = synth.cpio_newc(synth.ROOTFS)
    blob = b"pad" + one + bytes(64) + synth.lzop(one)
    assert [(a.format, len(a.entries)) for a in nested.find(blob, 1 << 20)] == [
        ("cpio", 8), ("lzop", 8)]


async def test_records_from_before_embedded_archives_are_redone(run, monkeypatch):
    archive = synth.lzop(synth.cpio_newc(synth.ROOTFS))
    monkeypatch.setattr(extract, "EXTRACT_VERSION", 1)
    _, _, sid, rid = await run(archive)
    monkeypatch.setattr(extract, "EXTRACT_VERSION", 2)
    assert json.loads(await tools.extract(sid, rid))["reused"] is False
