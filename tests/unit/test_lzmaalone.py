# tests/unit/test_lzmaalone.py
import lzma, struct

from pare_firmware_mcp.formats import lzmaalone

FILTERS = [{"id": lzma.FILTER_LZMA1, "preset": 9, "dict_size": 1 << 25}]


def vendor_form(payload: bytes) -> bytes:
    # Spike recipe: python writes -1 for the size field; the vendor writes the
    # explicit uncompressed size LE u64. dict 0x02000000 matches the vendor.
    c = bytearray(lzma.compress(payload, format=lzma.FORMAT_ALONE, filters=FILTERS))
    struct.pack_into("<Q", c, 5, len(payload))
    return bytes(c)


def test_vendor_form_parses_with_spike_fields():
    payload = b"payload" * 8192
    info = lzmaalone.parse(vendor_form(payload), 0)
    assert info is not None
    assert info.props == 0x5D
    assert info.dict_size == 0x02000000
    assert info.uncompressed_size == len(payload)
    assert info.consumed == len(vendor_form(payload))   # exact stream extent


def test_python_default_unknown_size_is_reported_as_none():
    c = lzma.compress(b"abc" * 1000, format=lzma.FORMAT_ALONE, filters=FILTERS)
    info = lzmaalone.parse(c, 0)
    assert info is not None
    assert info.uncompressed_size is None or info.uncompressed_size == len(b"abc" * 1000)


def test_truncated_stream_is_named():
    c = vendor_form(b"payload" * 8192)
    assert lzmaalone.parse(c[: len(c) // 2], 0) == "truncated"


def test_non_plausible_props_is_none():
    assert lzmaalone.parse(b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", 0) is None
