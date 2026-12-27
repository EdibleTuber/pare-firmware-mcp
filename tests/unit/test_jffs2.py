# tests/unit/test_jffs2.py
import struct

from pare_firmware_mcp.formats import jffs2


def node(nodetype: int, totlen: int, *, break_crc: bool = False,
         obsolete: bool = False) -> bytes:
    crc = jffs2.crc32(struct.pack("<HHI", jffs2.MAGIC, nodetype, totlen))
    if break_crc:
        crc ^= 0xBEEF
    if obsolete:
        nodetype &= ~jffs2.ACCURATE                # cleared in place; CRC untouched
    return struct.pack("<HHII", jffs2.MAGIC, nodetype, totlen, crc) + b"\x00" * (totlen - 12)


def test_cleanmarker_matches_the_bytes_on_real_flash():
    # The 12-byte cleanmarker every little-endian JFFS2 erase block starts with.
    assert node(jffs2.TYPE_CLEANMARKER, 12) == bytes.fromhex("851903200c000000b1b01ee4")


def test_chain_walks_across_erased_gaps():
    data = (node(jffs2.TYPE_CLEANMARKER, 12) + node(jffs2.TYPE_DIRENT, 41) + b"\xff" * 3
            + b"\xff" * 64 + node(jffs2.TYPE_DIRENT, 40))
    nodes = jffs2.walk_nodes(data, 0, len(data))
    assert [n.nodetype for n in nodes] == [0x2003, 0xE001, 0xE001]
    assert all(n.hdr_crc_ok and not n.obsolete for n in nodes)


def test_obsolete_node_keeps_a_valid_crc():
    (n,) = jffs2.walk_nodes(node(jffs2.TYPE_INODE, 68, obsolete=True), 0, 68)
    assert n.obsolete is True and n.hdr_crc_ok is True
    assert n.nodetype == jffs2.TYPE_INODE


def test_node_crc_mismatch_is_low_confidence_and_named():
    data = node(jffs2.TYPE_DIRENT, 40, break_crc=True)
    (n,) = jffs2.walk_nodes(data, 0, len(data))
    assert n.hdr_crc_ok is False                   # named by the flag, kept not dropped


def test_magic_with_an_unknown_type_is_not_a_node():
    assert jffs2.walk_nodes(b"\x85\x19\x34\x12" + b"\x00" * 60, 0, 64) == []


def test_cleanmarker_alignment_names_the_erase_size():
    one = node(jffs2.TYPE_CLEANMARKER, 12)
    data = (one + b"\xff" * (0x10000 - 12)) * 3
    nodes = jffs2.walk_nodes(data, 0, len(data))
    assert len(nodes) == 3
    assert jffs2.erase_size_evidence(nodes) == 0x10000
    assert jffs2.extent(data, nodes, len(data)) == len(data)


import asyncio
import json

from pare_firmware_mcp import session, tools
from tests.fixtures import synth

FILES = {"/plain.cfg": b"AAA\n", "/zlib.cfg": b"BBB " * 100,
         "/rewritten.cfg": b"new", "/etc/in.cfg": b"nested"}


def test_read_files_reassembles_names_contents_and_versions():
    data = synth.jffs2_fs()
    files, findings = jffs2.read_files(data, 0, len(data))
    assert dict(files) == FILES                    # deleted.cfg and ghost.cfg absent
    assert findings == ["dirent /ghost.cfg v7: no inode 8"]


def test_data_nodes_are_applied_at_their_offsets():
    data = (synth.dirent("a", 2, 1) + synth.inode(2, 1, b"0123456789")
            + synth.inode(2, 2, b"XY", offset=4, isize=10))
    files, _ = jffs2.read_files(data, 0, len(data))
    assert files == [("/a", b"0123XY6789")]


def test_corrupt_data_is_a_finding_not_content():
    good = synth.dirent("a", 2, 1) + synth.inode(2, 1, b"0123456789")
    data = good.replace(b"0123456789", b"0123456780")
    files, findings = jffs2.read_files(data, 0, len(data))
    assert files == []
    assert any("CRC mismatch" in f for f in findings)


def test_extract_dispatches_jffs2_regions_to_the_own_reader(tmp_path, monkeypatch):
    monkeypatch.setenv("PARE_FW_STORE", str(tmp_path / "store"))
    tools.STORE = session.SessionStore.from_config()
    tools.SESSIONS = {}
    img = tmp_path / "fs.bin"
    img.write_bytes(synth.jffs2_fs())
    out = json.loads(asyncio.run(tools.load(str(img))))
    (r,) = [r for r in out["regions"] if r["name"] == "jffs2"]
    res = json.loads(asyncio.run(tools.extract(out["session"], r["region_id"])))
    assert res["extractor"] == "pare-firmware-mcp own JFFS2 reader"
    assert {f["path"] for f in res["tree"]} == {r["region_id"] + n for n in FILES}
    assert any("ghost.cfg" in f for f in res["findings"])
