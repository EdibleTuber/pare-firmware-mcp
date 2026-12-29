import gzip

import pytest

from pare_firmware_mcp import repack
from pare_firmware_mcp.formats import lzo, lzop
from tests.fixtures import synth, synth_slot


def test_open_slot_finds_the_archive():
    blob = synth_slot.build()
    o = repack.open_slot(blob)
    assert [r.name for r in o.records] == [e[0] for e in synth.ROOTFS]
    assert o.slot.payload[o.offset:o.offset + o.room] == o.stream
    assert o.raw_size == len(synth.cpio_newc(synth.ROOTFS))


def test_archive_that_cannot_be_reproduced_is_refused():
    # Stored blocks: valid lzop, but not what the packer writes.
    cpio_blob = synth.cpio_newc(synth.ROOTFS)
    with pytest.raises(repack.RepackError, match="does not reproduce"):
        repack.open_slot(synth_slot.build(archive=synth.lzop(cpio_blob)))


def test_other_archive_formats_are_refused_by_name():
    with pytest.raises(repack.RepackError, match="gzip"):
        repack.open_slot(synth_slot.build(archive=gzip.compress(synth.cpio_newc(synth.ROOTFS))))


def test_no_archive_and_two_archives_are_refused():
    one = synth_slot.packed_rootfs()
    for archive, found in ((b"nothing here", "0"), (one + bytes(8) + one, "2")):
        with pytest.raises(repack.RepackError, match=f"found {found}"):
            repack.open_slot(synth_slot.build(archive=archive))


def test_a_slot_of_another_format_is_refused():
    with pytest.raises(repack.RepackError, match="PACK"):
        repack.open_slot(synth.build_image())


def test_missing_lzo_is_a_repack_error(monkeypatch):
    blob = synth_slot.build()

    def missing(raw):
        raise lzo.LzoUnavailable("liblzo2.so.2 is not installed")
    monkeypatch.setattr(lzo, "compress_block", missing)
    with pytest.raises(repack.RepackError, match="liblzo2"):
        repack.open_slot(blob)


def test_a_second_archive_behind_the_first_is_refused():
    # The kernel would unpack both, and the second could undo an edit.
    blob = synth.cpio_newc(synth.ROOTFS)
    archive = lzop.pack(blob * 2, synth.lzop(blob))
    with pytest.raises(repack.RepackError, match="after the end of the cpio archive"):
        repack.open_slot(synth_slot.build(archive=archive))
