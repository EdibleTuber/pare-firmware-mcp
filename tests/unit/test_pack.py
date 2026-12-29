import random, struct

import pytest

from pare_firmware_mcp.formats import pack
from tests.fixtures import synth_slot


def test_parse_gives_the_payload():
    blob = synth_slot.build()
    slot = pack.parse(blob)
    assert slot.size == len(blob) and slot.header == blob[:0x100]
    assert b"\x89LZO" in slot.payload


def test_build_updates_sizes_and_carries_unknown_fields():
    blob = synth_slot.build()
    slot = pack.parse(blob)
    payload = slot.payload[:-1] + b"Z"
    out = pack.build(slot, payload)
    again = pack.parse(out)
    assert again.payload == payload and len(out) == len(blob)
    for a, b in ((0x08, 0x40), (0xFC, 0x100), (0x108, 0x10C), (0x110, 0x118), (0x11C, 0x140)):
        assert out[a:b] == blob[a:b]
    size = struct.unpack_from(">I", out, 0x10C)[0]
    assert struct.unpack_from("<I", out, 4)[0] == 64 + size
    assert struct.unpack_from("<Q", out, 0x145)[0] == len(payload)
    assert out[0x140 + size:].strip(b"\xff") == b""


@pytest.mark.parametrize("offset,reason", [
    (0, "PACK"), (4, "length"), (0x104, "header CRC"), (0x160, "data CRC"), (-1, "0xFF")])
def test_damage_is_refused_by_name(offset, reason):
    blob = bytearray(synth_slot.build())
    blob[offset] ^= 0x55
    with pytest.raises(pack.PackError, match=reason):
        pack.parse(bytes(blob))


@pytest.mark.parametrize("cut", [0, 3, 0x100, 0x13F, 0x200])
def test_truncated_slot_is_refused(cut):
    with pytest.raises(pack.PackError):
        pack.parse(synth_slot.build()[:cut])


def test_payload_that_does_not_fit_is_refused():
    slot = pack.parse(synth_slot.build())
    with pytest.raises(pack.PackError, match="does not fit"):
        pack.build(slot, random.Random(1).randbytes(slot.size * 2))
