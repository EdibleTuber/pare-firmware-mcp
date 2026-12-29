import hashlib, json, random

import pytest

from pare_firmware_mcp import limits, nested, repack
from pare_firmware_mcp.formats import cpio, pack
from tests.fixtures import synth, synth_slot

RECORDS, _ = cpio.records(synth.cpio_newc(synth.ROOTFS))


def edit(*raw, records=RECORDS):
    recs, report = repack.apply(records, repack.read_edits(list(raw), {"r00050140"}))
    return {r.name: r for r in recs}, report


def test_replace_keeps_mode_owner_and_exact_text():
    recs, [row] = edit({"op": "replace", "path": "/etc/start", "text": "#!/bin/sh\r\nexit 0"})
    assert recs["etc/start"].data == b"#!/bin/sh\r\nexit 0"
    assert recs["etc/start"].mode == 0o100755
    assert (row["old_size"], row["new_size"], row["mode"]) == (23, 17, "0755")
    assert row["new_sha256"] == hashlib.sha256(b"#!/bin/sh\r\nexit 0").hexdigest()


def test_untouched_entries_keep_their_bytes_and_order():
    recs, _ = repack.apply(RECORDS, repack.read_edits(
        [{"op": "replace", "path": "etc/start", "text": "x"}]))
    assert [r.name for r in recs] == [r.name for r in RECORDS]
    assert [r for r in recs if r.name != "etc/start"] == \
        [r for r in RECORDS if r.name != "etc/start"]


def test_path_from_another_tools_reply_is_accepted():
    recs, [row] = edit({"op": "remove", "path": "r00050140/rootfs/etc/start"})
    assert "etc/start" not in recs and row["path"] == "etc/start"
    assert row["new_size"] is None


def test_archive_names_with_a_leading_dot_are_matched():
    dotted, _ = cpio.records(synth.cpio_newc([("./" + n, m, d) for n, m, d in synth.ROOTFS]))
    recs, _ = edit({"op": "replace", "path": "etc/start", "text": "x"},
                   {"op": "add", "path": "etc/new", "text": "y", "mode": "0644"}, records=dotted)
    assert recs["./etc/start"].data == b"x" and recs["etc/new"].data == b"y"


def test_add_from_a_file(tmp_path):
    (tmp_path / "prog").write_bytes(b"\x7fELF new")
    recs, [row] = edit({"op": "add", "path": "bin/prog", "mode": "0755",
                        "source_path": str(tmp_path / "prog")})
    r = recs["bin/prog"]
    assert (r.data, r.mode, r.fields[2], r.fields[3]) == (b"\x7fELF new", 0o100755, 0, 0)
    assert r.ino not in {v.ino for k, v in recs.items() if k != "bin/prog"}
    assert row["old_sha256"] is None and row["source"] == str(tmp_path / "prog")


def test_removing_a_symlink_works():
    recs, _ = edit({"op": "remove", "path": "init"})
    assert "init" not in recs


def test_patch_bytes_is_reported_without_its_values():
    recs, [row] = edit({"op": "patch_bytes", "path": "etc/start",
                        "find": "made up", "replace": "hex:6d616465202121"})
    assert recs["etc/start"].data == b"#!/bin/sh\necho made !!\n"
    assert row["length"] == 7 and "made" not in json.dumps(row)


def test_options_sent_as_null_are_ignored():
    recs, _ = edit({"op": "remove", "path": "etc/start", "text": None, "mode": None})
    assert "etc/start" not in recs


@pytest.mark.parametrize("raw,reason", [
    ({"op": "replace", "path": "etc/none", "text": ""}, "no file"),
    ({"op": "replace", "path": "init", "text": ""}, "symlink"),
    ({"op": "remove", "path": "dev/console"}, "special"),
    ({"op": "remove", "path": "etc"}, "directory"),
    ({"op": "add", "path": "etc/start", "text": "", "mode": "0644"}, "already exists"),
    ({"op": "add", "path": "opt/x", "text": "", "mode": "0644"}, "parent"),
    ({"op": "add", "path": "init/x", "text": "", "mode": "0644"}, "parent"),
    ({"op": "add", "path": "etc/x", "text": ""}, "mode"),
    ({"op": "add", "path": "etc/x", "text": "", "mode": "4755"}, "mode"),
    ({"op": "replace", "path": "etc/start", "text": "", "mode": "0644"}, "mode"),
    ({"op": "add", "path": "../x", "text": "", "mode": "0644"}, "outside"),
    ({"op": "remove", "path": "/"}, "path"),
    ({"op": "remove"}, "path"),
    ({"op": "replace", "path": "etc/start"}, "source_path or text"),
    ({"op": "replace", "path": "etc/start", "text": "", "source_path": "/x"},
     "source_path or text"),
    ({"op": "replace", "path": "etc/start", "source_path": "/no/such"}, "/no/such"),
    ({"op": "replace", "path": "etc/start", "source_path": "/dev/zero"}, "/dev/zero"),
    ({"op": "replace", "path": "etc/start", "text": "x" * (limits.MAX_EDIT_TEXT + 1)}, "65536"),
    ({"op": "replace", "path": "etc/start", "text": 5}, "text"),
    ({"op": "patch_bytes", "path": "etc/start", "find": "made", "replace": "m"}, "same length"),
    ({"op": "patch_bytes", "path": "etc/start", "find": "", "replace": ""}, "find"),
    ({"op": "patch_bytes", "path": "etc/start", "find": "hex:zz", "replace": "a"}, "hex"),
    ({"op": "patch_bytes", "path": "etc/start", "find": "zzz", "replace": "yyy"}, "occurs 0"),
    ({"op": "patch_bytes", "path": "etc/start", "find": "e", "replace": "f"}, "occurs 2"),
    ({"op": "replace", "path": "etc/start", "text": "\ud800"}, "valid text"),
    ({"op": "chmod", "path": "etc/start"}, "op"),
    ({"op": "remove", "path": "etc/start", "force": True}, "force")])
def test_bad_edits_are_refused_by_name(raw, reason):
    with pytest.raises(repack.RepackError, match=reason):
        edit(raw)


def test_source_over_the_limit_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "MAX_EDIT_FILE", 10)
    (tmp_path / "big").write_bytes(bytes(11))
    with pytest.raises(repack.RepackError, match="10 B"):
        edit({"op": "replace", "path": "etc/start", "source_path": str(tmp_path / "big")})


def test_two_edits_of_one_path_and_too_many_are_refused():
    e = {"op": "remove", "path": "etc/start"}
    with pytest.raises(repack.RepackError, match="more than once"):
        edit(e, {**e, "path": "./etc/start"})
    with pytest.raises(repack.RepackError, match="64"):
        repack.read_edits([e] * 65)


def test_hard_linked_and_duplicate_entries_are_refused():
    start = next(r for r in RECORDS if r.name == "etc/start")
    linked = cpio.make("etc/linked", (*start.fields[:4], 2, *start.fields[5:]), b"x")
    with pytest.raises(repack.RepackError, match="hard link"):
        edit({"op": "remove", "path": "etc/linked"}, records=[*RECORDS, linked])
    with pytest.raises(repack.RepackError, match="twice"):
        edit({"op": "remove", "path": "etc/start"}, records=[*RECORDS, start])


def rebuilt(*raw, **slot):
    o = repack.open_slot(synth_slot.build(**slot))
    recs, _ = repack.apply(o.records, repack.read_edits(list(raw)))
    stream, _ = repack.pack_archive(o, recs)
    return o, recs, stream, repack.build(o, recs, stream)


def test_smaller_archive_is_padded_and_nothing_else_moves():
    o, recs, stream, out = rebuilt({"op": "remove", "path": "bin/busybox"})
    p, q = o.slot.payload, pack.parse(out).payload
    end = o.offset + o.room
    assert len(stream) < o.room and len(q) == len(p)
    assert q[:o.offset] == p[:o.offset] and q[end:] == p[end:]
    assert q[o.offset + len(stream):end].strip(b"\0") == b""
    [found] = nested.find(q, 1 << 24)
    assert [e.name for e in found.entries] == [r.name for r in recs]


def test_archive_that_is_too_large_is_refused():
    noise = random.Random(1).randbytes(4000).hex()
    with pytest.raises(repack.RepackError, match=r"over by \d+ B"):
        rebuilt({"op": "add", "path": "etc/big", "text": noise, "mode": "0644"})


def test_a_rebuilt_slot_can_be_edited_again():
    _, _, _, out = rebuilt({"op": "remove", "path": "bin/busybox"})
    assert "bin/busybox" not in [r.name for r in repack.open_slot(out).records]


def test_a_build_that_reads_back_wrong_is_refused(monkeypatch):
    real = pack.build
    monkeypatch.setattr(pack, "build", lambda s, p: real(s, p[:-1] + bytes([p[-1] ^ 1])))
    with pytest.raises(repack.RepackError, match="read back"):
        rebuilt({"op": "remove", "path": "etc/start"})


def test_a_region_id_inside_a_path_is_part_of_the_path():
    with pytest.raises(repack.RepackError, match="etc/r00050140/rootfs/start: no file"):
        edit({"op": "remove", "path": "etc/r00050140/rootfs/start"})


def test_an_entry_that_does_not_parse_back_is_refused():
    o = repack.open_slot(synth_slot.build())
    bad = o.records[-1]
    # A 9-digit header field shifts everything after it.
    raw = bad.raw[:6] + b"100000000" + bad.raw[14:]
    recs = [*o.records[:-1], cpio.Record(bad.name, bad.fields, bad.data, raw)]
    recs = [r for r in recs if r.name != "bin/busybox"]
    stream, _ = repack.pack_archive(o, recs)
    with pytest.raises(repack.RepackError):
        repack.build(o, recs, stream)


def test_a_name_that_ends_the_archive_is_refused():
    with pytest.raises(repack.RepackError, match="TRAILER"):
        edit({"op": "add", "path": "TRAILER!!!", "text": "", "mode": "0644"})


def test_header_numbers_over_32_bits_are_refused():
    f = RECORDS[0].fields
    last = cpio.make("etc/last", (0xFFFFFFFF, *f[1:]), b"")
    with pytest.raises(repack.RepackError, match="32 bits"):
        edit({"op": "add", "path": "etc/x", "text": "", "mode": "0644"}, records=[*RECORDS, last])
