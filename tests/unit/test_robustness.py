"""Damaged, hostile and stale input. Each case gave a wrong or silent answer in
the first build (code review, 2026-12-23)."""
import asyncio
import gzip
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import time
import tracemalloc
import zlib

import pytest

from pare_firmware_mcp import layout, limits, query, scan, server, session, tools
from pare_firmware_mcp.formats import jffs2
from tests.fixtures import synth

CLEAN = synth.jffs2_node(jffs2.TYPE_CLEANMARKER, 12)


def run(coro):
    return json.loads(asyncio.run(coro))


@pytest.fixture
def load(tmp_path):
    """load(data, table=None): a fresh store per test, one image file."""
    tools.STORE = session.SessionStore(tmp_path / "store", max_bytes=64 << 20)
    tools.SESSIONS = {}

    def _load(data, table=None):
        (tmp_path / "image").write_bytes(data)
        if table is None:
            return run(tools.load(str(tmp_path / "image")))
        (tmp_path / "log").write_text(table)
        return run(tools.load(str(tmp_path / "image"), layout_path=str(tmp_path / "log")))
    return _load


def region(out, name):
    return next(r["region_id"] for r in out["regions"] if r["name"] == name)


def store(out):
    return tools.SESSIONS[out["session"]].store_dir


def extract(out, name):
    return run(tools.extract(out["session"], region(out, name)))


def paths(res):
    """The listed paths within the region, without the region id they start with."""
    prefix = res["region_id"] + "/"
    assert all(f["path"].startswith(prefix) for f in res["tree"])
    return [f["path"].removeprefix(prefix) for f in res["tree"]]


def fs(*nodes, size=0x10000):
    body = CLEAN + b"".join(nodes)
    return body + b"\xff" * (size - len(body))


def one_file(name, content, ino=2):
    # Entry versions are unique within a directory, so use the inode number.
    return synth.dirent(name, ino, ino) + synth.inode(ino, 1, content)


def table(*rows, dev="nor", declared=None):
    head = f'Creating {declared or len(rows)} MTD partitions on "{dev}":\n'
    return head + "".join(f'0x{a:012x}-0x{b:012x} : "{n}"\n' for a, b, n in rows)


# --- JFFS2 -------------------------------------------------------------------

def test_a_damaged_node_does_not_end_the_filesystem():
    data = fs(one_file("a", b"A") + b"\x85\x19\x02\xe0garbage!") + fs(one_file("b", b"B", 3))
    files, findings = jffs2.read_files(data, 0, len(data))
    assert dict(files) == {"/a": b"A", "/b": b"B"}
    # The erased bytes after the damage are not part of the range.
    assert findings == ["0x80-0x8c: not JFFS2 nodes, skipped"]


def test_a_bad_header_length_is_not_trusted():
    bad = bytearray(synth.jffs2_node(jffs2.TYPE_INODE, 68))
    bad[4:8] = (0x8000).to_bytes(4, "little")       # would jump over the next file
    data = fs(bytes(bad) + one_file("b", b"B"))
    files, findings = jffs2.read_files(data, 0, len(data))
    assert dict(files) == {"/b": b"B"}
    assert any("hdr_crc mismatch" in f for f in findings)


@pytest.mark.parametrize("bad, words", ids=["inode", "dirent", "dot", "slash", "dotdot"], argvalues=[
    (synth.jffs2_node(jffs2.TYPE_INODE, 12), "too short"),
    (synth.jffs2_node(jffs2.TYPE_DIRENT, 12), "too short"),
    (synth.dirent(".", 9, 1), "unusable name"),
    (synth.dirent("a/b", 9, 1), "unusable name"),
    (synth.dirent("..", 9, 1, dtype=4), "unusable name"),
])
def test_one_bad_entry_does_not_block_the_good_files(load, bad, words):
    res = extract(load(CLEAN + one_file("ok", b"x") + bad), "jffs2")
    assert paths(res) == ["ok"]
    assert any(words in f for f in res["findings"])


def test_rtime_data_is_decoded():
    # Data nodes written by mkfs.jffs2 with zlib and lzo disabled.
    assert jffs2.rtime(bytes.fromhex("4113"), 20) == b"A" * 20
    raw = bytes.fromhex("610062006321582461055831")
    text = (b"abc" * 12 + b"Xabcabc") * 3
    assert jffs2.rtime(raw, len(text)) == text
    with pytest.raises(ValueError):
        jffs2.rtime(raw[:5], len(text))


def test_declared_sizes_are_checked_against_the_budget_before_allocating(load):
    import tracemalloc
    nodes = [n for i in range(2, 10) for n in
             (synth.dirent(f"f{i}", i, i), synth.inode(i, 1, b"", isize=32 << 20))]
    out = load(fs(*nodes, size=0x1000))
    tools.STORE.max_bytes = 1 << 20
    tracemalloc.start()
    res = extract(out, "jffs2")
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert "scratch quota" in res["error"]
    assert peak < 16 << 20


def test_two_filesystems_in_one_scanned_region_are_not_mixed(load):
    a = fs(one_file("a.cfg", b"AAAA"))
    b = fs(one_file("b.cfg", b"BB"))                 # same inode number and version
    res = extract(load(a + b), "jffs2")
    assert "more than one filesystem" in res["error"] and "layout_path" in res["error"]
    out = load(a + b, table((0, 0x10000, "Data1"), (0x10000, 0x20000, "Data2")))
    res = extract(out, "jffs2")
    assert "Data1" in res["error"] and "Data2" in res["error"]
    assert paths(extract(out, "Data1")) == ["a.cfg"]
    assert paths(extract(out, "Data2")) == ["b.cfg"]


def test_an_inferred_filesystem_boundary_is_stated(load):
    res = extract(load(fs(one_file("a", b"A"))), "jffs2")
    assert any("inferred" in f and "layout_path" in f for f in res["findings"])


# --- extraction --------------------------------------------------------------

def test_a_moved_partition_is_extracted_again(load):
    data = fs(one_file("one", b"1")) + fs(one_file("two", b"2"))
    assert paths(extract(load(data, table((0, 0x10000, "Data1"))), "Data1")) == ["one"]
    res = extract(load(data, table((0x10000, 0x20000, "Data1"))), "Data1")
    assert res["reused"] is False and paths(res) == ["two"]


def test_leftovers_of_a_killed_extraction_are_not_reported(load):
    out = load(synth.build_image())
    d = store(out) / "extracted" / region(out, "lzma-alone")
    d.mkdir(parents=True)
    (d / "stale").write_text("x")
    assert paths(extract(out, "lzma-alone")) == ["payload.bin"]


def test_a_firmware_file_named_like_our_metadata_survives(load):
    out = load(CLEAN + one_file("extract.json", b"mine") + one_file("q", b"y", 3))
    assert paths(extract(out, "jffs2")) == ["extract.json", "q"]
    hits = run(tools.grep(out["session"], "mine"))["hits"]
    assert [h["file"].split("/")[1] for h in hits] == ["extract.json"]


def test_damaged_uimage_is_refused_or_flagged(load):
    good = synth._uimage("K", b"\x11" * 4096, wrong_crc=False)
    bad = bytearray(good)
    bad[40] ^= 1
    assert "header CRC" in extract(load(bytes(bad)), "uimage")["error"]
    cut = extract(load(good[:2000]), "uimage")
    assert any("truncated" in f for f in cut["findings"])
    wrong = extract(load(synth._uimage("K", b"\x11" * 4096, wrong_crc=True)), "uimage")
    assert any("data CRC" in f for f in wrong["findings"])


@pytest.mark.skipif(not (shutil.which("mksquashfs") and shutil.which("unsquashfs"))
                    or os.geteuid() == 0, reason="needs squashfs-tools and a normal user")
def test_a_rootfs_with_a_device_node_extracts(load, tmp_path):
    root = tmp_path / "root"
    (root / "locked").mkdir(parents=True)
    (root / "file").write_text("hi")
    subprocess.run(["mksquashfs", root, tmp_path / "fs", "-quiet", "-no-progress",
                    "-p", "console c 622 0 0 5 1", "-p", "secret f 000 0 0 echo s",
                    "-p", "locked d 555 0 0"], check=True, capture_output=True)
    out = load((tmp_path / "fs").read_bytes())
    res = extract(out, "squashfs")
    assert "squashfs-root/file" in paths(res)
    assert any("console" in f for f in res["findings"])
    assert not any(str(tmp_path) in f for f in res["findings"])


def test_symlinks_are_not_charged_at_their_targets_size(load):
    out = load(synth.build_image())
    sess = tools.SESSIONS[out["session"]]
    d = sess.store_dir / "extracted" / "x"
    d.mkdir(parents=True)
    before = sess.scratch_bytes()
    (d / "busybox").write_bytes(b"x" * 10000)
    for i in range(50):
        (d / f"l{i}").symlink_to("busybox")
    assert sess.scratch_bytes() - before == 10000


# --- caches ------------------------------------------------------------------

def test_a_cut_off_cache_is_rebuilt(load):
    data = synth.build_image()
    first = load(data, table((0, 0x10000, "Boot")))
    for name in ("carve.json", "layout.json"):
        p = store(first) / name
        p.write_text(p.read_text()[:50])
    assert "error" in run(tools.regions(first["session"]))      # named, not a traceback
    assert load(data)["map_source"] == "scan"


def test_a_new_scanner_version_rescans_and_keeps_the_layout(load, monkeypatch):
    data = synth.build_image()
    first = load(data, table((0, 0x10000, "Boot")))
    monkeypatch.setattr(scan, "SCAN_VERSION", scan.SCAN_VERSION + 1)
    again = load(data)
    assert again["map_source"] == "scan"
    assert again["regions"] == first["regions"]
    assert load(data)["map_source"] == "cache"


def test_a_cut_off_session_file_is_a_named_refusal(load):
    out = load(b"\xff" * 4096)
    (store(out) / "session.json").write_text("{")
    tools.SESSIONS.clear()
    assert "load the image again" in run(tools.status(out["session"]))["error"]


# --- console log -------------------------------------------------------------

def test_a_header_without_rows_keeps_the_earlier_table():
    ev = layout.parse_console_layout(table((0, 0x1000, "A"), (0x1000, 0x2000, "B"))
                                     + 'Creating 2 MTD partitions on "nor":\n')
    assert [p.name for p in ev.partitions] == ["A", "B"]


def test_two_flash_devices_are_told_apart_by_the_image_size():
    text = table((0, 0x1000, "A"), dev="nor") + table((0, 0x8000, "N"), dev="nand")
    ev = layout.parse_console_layout(text, image_size=0x1000)
    assert ev.device == "nor" and [p.name for p in ev.partitions] == ["A"]
    with pytest.raises(layout.NotAPartitionTable, match="nor.*nand"):
        layout.parse_console_layout(text, image_size=0x5000)


# --- bounded answers ---------------------------------------------------------

def test_tree_says_what_lies_below_the_depth_limit(load):
    out = load(synth.build_image())
    d = store(out) / "extracted/r/a/b/c"
    d.mkdir(parents=True)
    (d / "deep").write_text("x")
    t = run(tools.tree(out["session"]))
    assert t["depth_applied"] == 4 and t["below_depth"] == 1
    t = run(tools.tree(out["session"], depth=5))
    assert t["below_depth"] == 0 and t["entries"][-1]["path"] == "r/a/b/c/deep"


def test_gap_lists_are_bounded(load):
    out = load(b"".join(gzip.compress(bytes([i % 256, i // 256])) + b"zz" for i in range(400)))
    assert len(out["coverage"]["gaps"]) == 200 and out["coverage"]["gaps_remaining"] == 200
    cov = run(tools.regions(out["session"], max_regions=1))["coverage"]
    assert len(cov["gaps"]) == 1 and cov["gaps_remaining"] == 399


def test_findings_are_bounded(load):
    bad = b"".join(synth.dirent(".", 9, i) for i in range(10, 310))
    res = extract(load(CLEAN + one_file("ok", b"x") + bad), "jffs2")
    assert len(res["findings"]) == 200 and res["findings_remaining"] > 0


# Found by the opencode reviewer, 2026-12-24.

def cut(data, keep):
    return b"\x00" * 64 + data[:keep]


NOISE = bytes(random.Random(3).randbytes(20000))


@pytest.mark.parametrize("name, data", [
    ("lzma-alone-truncated", cut(synth._lzma_alone(NOISE), 9000)),
    ("gzip-truncated", cut(gzip.compress(NOISE), 9000)),
    ("gzip-truncated", cut(gzip.compress(NOISE), 20020)),              # inside the trailer
    ("uimage-truncated", cut(synth._uimage("K", b"x" * 100, wrong_crc=False), 40)),
    ("7z-truncated", cut(synth._7z_empty(), 20)),
])
def test_structure_cut_off_by_the_image_end_is_named(name, data):
    hits = [r for r in scan.scan_bytes(data).regions if r.offset == 64]
    assert [(r.name, r.confidence) for r in hits] == [(name, "low")]
    assert "runs past the image end" in hits[0].evidence[0]


def test_7z_archive_longer_than_the_image_is_named_truncated():
    start = struct.pack("<QQI", 5000, 100, 0)
    archive = b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start
    r, = scan.scan_bytes(archive + b"\x01" * 200).regions
    assert (r.name, r.confidence) == ("7z-truncated", "low")


def test_truncated_container_is_a_named_refusal_on_extract(load):
    out = load(cut(gzip.compress(NOISE), 9000))
    assert "no extractor" in extract(out, "gzip-truncated")["error"]


def test_scan_that_runs_too_long_is_refused_by_name(load, monkeypatch):
    # Every header here claims, and its CRC confirms, data to the image end.
    n = 200_000
    body = synth._uimage("K", b"", wrong_crc=False)
    hdr = bytearray(body[:64])
    struct.pack_into(">I", hdr, 12, 64 * (n // 2))
    struct.pack_into(">I", hdr, 4, 0)
    struct.pack_into(">I", hdr, 4, zlib.crc32(hdr))
    monkeypatch.setattr(limits, "SCAN_TIMEOUT", 2)
    started = time.monotonic()
    out = load(bytes(hdr) * n)
    assert "did not finish in 2 s" in out["error"]
    assert time.monotonic() - started < 10


def test_scan_that_needs_too_much_memory_is_refused_by_name(load, monkeypatch):
    monkeypatch.setattr(limits, "SCAN_MEMORY", 64 << 20)
    assert "scan failed" in load(b"\x00" * (80 << 20))["error"]


def test_external_extractor_is_stopped_when_it_passes_the_quota(load, tmp_path, monkeypatch):
    # Stands in for unsquashfs: 1 MiB files at argv[3] (-dest) for about a minute.
    tool = tmp_path / "unsquashfs"
    tool.write_text(f"""#!{sys.executable}
import os, sys, time
os.makedirs(sys.argv[3])
for i in range(3000):
    open(os.path.join(sys.argv[3], str(i)), "wb").write(bytes(1 << 20))
    time.sleep(0.02)
""")
    tool.chmod(0o700)
    monkeypatch.setattr(tools.probe, "probe", lambda: [
        tools.probe.ToolInfo("unsquashfs", str(tool), "4.6.1", None)])
    monkeypatch.setattr(tools.STORE, "max_bytes", 8 << 20)
    out = load(synth.squashfs_block())
    started = time.monotonic()
    assert "quota" in extract(out, "squashfs")["error"]
    assert time.monotonic() - started < 20
    assert not (store(out) / "partial").exists()


# Found by the second opencode review, 2026-12-24.

def test_grep_with_nothing_extracted_is_refused(load):
    out = load(synth.build_image())
    err = run(tools.grep(out["session"], "Linux"))["error"]
    assert "nothing extracted" in err


def test_grep_says_how_many_files_it_searched(load):
    out = load(synth.build_image())
    extract(out, "lzma-alone")
    res = run(tools.grep(out["session"], "no such text"))
    assert res["files_searched"] == 1 and res["summary"] == "0 hits in 1 files"
    res = run(tools.grep(out["session"], "BusyBox", glob="*.cfg"))
    assert "no extracted file matches glob '*.cfg'" in res["error"]


def test_versions_says_what_it_searched(load):
    out = load(synth.build_image())
    res = run(tools.versions(out["session"]))
    assert res["files_searched"] == 0 and "0 extracted files" in res["summary"]


def test_console_log_over_the_size_limit_is_refused(load, monkeypatch):
    text = table((0, 0x1000, "A"), (0x1000, 0x2000, "B"))
    monkeypatch.setattr(limits, "MAX_LAYOUT_BYTES", len(text))
    assert "error" not in load(b"\xff" * 0x2000, text)
    err = load(b"\xff" * 0x2000, text + "\n")["error"]
    assert "over the" in err and "partition table" in err


@pytest.mark.parametrize("damage", [
    lambda d: d["regions"][0].update(candidate=1),
    lambda d: d["regions"][0].pop("evidence"),
    lambda d: d["regions"][0].update(size=1 << 30),
    lambda d: d["regions"][0].update(offset="0"),
    lambda d: d["regions"].append(7),
    lambda d: d.update(regions=None),
    lambda d: d.update(image_size=5),
    lambda d: d.pop("coverage"),
    lambda d: d["coverage"].update(explained=1),
    lambda d: d.pop("entropy_peaks"),
    lambda d: d.pop("scan_version"),
])
def test_a_map_with_wrong_contents_is_refused_then_rebuilt(load, damage):
    data = synth.build_image()
    first = load(data, table((0, 0x10000, "Boot")))
    p = store(first) / "carve.json"
    d = json.loads(p.read_text())
    damage(d)
    p.write_text(json.dumps(d))
    s = first["session"]
    for call in (tools.regions(s), tools.hash(s), tools.versions(s), tools.extract(s, "r0")):
        assert "call load" in run(call)["error"]
    assert run(tools.status(s))["map_cached"] is False
    again = load(data)
    assert again["map_source"] == "scan"
    assert (again["regions"], again["coverage"]) == (first["regions"], first["coverage"])


@pytest.mark.parametrize("content", [
    '{}', '{"partitions": [1]}', '{"partitions": [{"name": "A"}], "disagreements": []}'])
def test_a_layout_file_with_wrong_contents_is_ignored(load, content):
    data = synth.build_image()
    first = load(data, table((0, 0x10000, "Boot")))
    (store(first) / "layout.json").write_text(content)
    assert load(data)["layout"] is None
    (store(first) / "carve.json").unlink()
    assert load(data)["map_source"] == "scan"


def test_a_session_file_with_wrong_contents_is_a_named_refusal(load):
    out = load(b"\xff" * 4096)
    p = store(out) / "session.json"
    for content in ('{}', '{"image_path": 5, "size": "x"}'):
        p.write_text(content)
        tools.SESSIONS.clear()
        assert "load the image again" in run(tools.status(out["session"]))["error"]


def test_an_extraction_record_with_wrong_contents_is_not_reused(load):
    out = load(synth.build_image())
    first = extract(out, "lzma-alone")
    p, = (store(out) / "extract-records").glob("*.json")
    d = json.loads(p.read_text())
    del d["tree"]
    p.write_text(json.dumps(d))
    assert run(tools.status(out["session"]))["extracted"] == []
    again = extract(out, "lzma-alone")
    assert again["reused"] is False and again["tree"] == first["tree"]


def test_all_is_never_a_region_and_an_odd_one_is_reported(load):
    out = load(b"\xff" * 0x3000, table((0x1000, 0x2000, "ALL"), (0x2000, 0x3000, "boot")))
    assert [r["name"] for r in out["regions"] if r["kind"] == "partition"] == ["boot"]
    assert [d["console"]["name"] for d in out["disagreements"]] == ["ALL"]


def _read_file_reference(path, from_line, cap):
    """read_file as first written: simple, but it holds any line whole."""
    out, cut_at, remaining = b"", None, 0
    with path.open("rb") as f:
        for number, line in enumerate(f, 1):
            if number < from_line:
                continue
            if remaining or cut_at is not None or len(out) + len(line) > cap:
                if not out:
                    out, cut_at = line[:cap], cap
                else:
                    remaining += 1
            else:
                out += line
    return out.decode("utf-8", "replace"), remaining, cut_at


def test_read_file_gives_the_same_windows_as_the_simple_version(tmp_path, monkeypatch):
    monkeypatch.setattr(query, "CHUNK", 7)
    rnd = random.Random(1)
    p = tmp_path / "f"
    for _ in range(4000):
        p.write_bytes(bytes(rnd.choices(b"ab\n", (4, 4, rnd.choice((0, 1, 4))),
                                        k=rnd.randrange(40))))
        line, cap = rnd.randrange(-1, 9), rnd.randrange(1, 30)
        got = query.read_file(p, line, cap)
        assert (got["text"], got["remaining_lines"], got["truncated_at_byte"]) == \
            _read_file_reference(p, line, cap), (p.read_bytes(), line, cap)


def test_read_file_does_not_hold_a_huge_line_in_memory(tmp_path):
    p = tmp_path / "f"
    p.write_bytes(b"\xff" * (64 << 20))
    tracemalloc.start()
    got = query.read_file(p, 1, 100)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert got["truncated_at_byte"] == 100 and got["remaining_lines"] == 0
    assert peak < 8 << 20


# First live run through PARE, 2026-12-24: the model sent ~ paths and the word
# None for the options it did not want.

def call(name, **args):
    """A call through the MCP server, as a client makes it."""
    out = asyncio.run(server.build_server().call_tool(name, args))
    blocks = out[0] if isinstance(out, tuple) else out
    return json.loads(blocks[0].text)


@pytest.fixture
def home(load, tmp_path, monkeypatch):
    load(b"\xff" * 0x2000, table((0, 0x1000, "A"), (0x1000, 0x2000, "B")))
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def test_load_accepts_paths_under_the_home_directory(home):
    out = call("load", image_path="~/image", layout_path="~/log")
    assert out["image_path"] == str(home / "image")
    assert [p["name"] for p in out["layout"]["partitions"]] == ["A", "B"]


@pytest.mark.parametrize("word", ["None", "null", "", " none "])
def test_the_word_none_means_an_option_was_not_given(home, word):
    out = call("load", image_path=str(home / "image"), layout_path=word, expected_sha256=word)
    assert "error" not in out
    s = out["session"]
    assert call("regions", session=s, region_id=word, kind=word, max_regions=word)["regions"]
    assert "nothing extracted" in call("grep", session=s, pattern="x", glob=word,
                                       ignore_case=word, max_hits=word)["error"]


def test_the_word_none_is_kept_in_a_required_argument(home):
    out = call("load", image_path="None")
    assert "no such image file" in out["error"]


def test_a_wrong_checksum_is_still_refused(home):
    assert "mismatch" in call("load", image_path="~/image", expected_sha256="0" * 64)["error"]


def test_missing_files_are_all_named_with_the_path_that_was_tried(home, monkeypatch):
    monkeypatch.chdir(home)
    err = call("load", image_path="~/gone.bin", layout_path="gone.log")["error"]
    assert f"no such image file: {home}/gone.bin" in err
    assert f"no such layout file: {home}/gone.log" in err
    assert "'gone.log' is a relative path: give the full path" in err


def test_a_layout_that_is_not_a_boot_log_says_what_is_wanted(home):
    (home / "log").write_text('{"partitions": [{"name": "boot", "offset": 0}]}')
    err = call("load", image_path="~/image", layout_path="~/log")["error"]
    assert "not a partition table" in err and "Creating" in err
