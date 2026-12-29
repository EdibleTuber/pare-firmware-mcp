import pytest

from pare_firmware_mcp.formats import cpio
from tests.fixtures import synth


def test_untouched_archive_is_identical():
    blob = synth.cpio_newc(synth.ROOTFS) + bytes(300)
    recs, tail = cpio.records(blob)
    assert [r.name for r in recs] == [e[0] for e in synth.ROOTFS]
    assert cpio.join(recs, tail) == blob
    assert next(r for r in recs if r.name == "dev/console").mode == 0o020600


def test_make_reproduces_an_entry():
    recs, _ = cpio.records(synth.cpio_newc(synth.ROOTFS))
    for r in recs:
        assert cpio.make(r.name, r.fields, r.data) == r


def test_make_sets_the_sizes():
    r = next(r for r in cpio.records(synth.cpio_newc(synth.ROOTFS))[0] if r.name == "etc/start")
    new = cpio.make(r.name, r.fields, b"longer than it was before\n" * 9)
    assert (new.mode, new.ino, new.fields[6]) == (r.mode, r.ino, 26 * 9)
    assert len(new.raw) % 4 == 0


@pytest.mark.parametrize("cut", [50, 300])
def test_damaged_archive_is_refused(cut):
    with pytest.raises(cpio.CpioError):
        cpio.records(synth.cpio_newc(synth.ROOTFS)[:cut])


def test_checksum_format_is_refused():
    with pytest.raises(cpio.CpioError, match="070702"):
        cpio.records(synth.cpio_newc(synth.ROOTFS).replace(b"070701", b"070702"))


def test_name_that_is_not_utf8_is_refused():
    blob = synth.cpio_newc(synth.ROOTFS).replace(b"etc/start", b"etc/st\xffrt")
    with pytest.raises(cpio.CpioError, match="name"):
        cpio.records(blob)
