# tests/unit/test_magic.py
from pare_firmware_mcp.formats import magic


def test_gzip_hit_requires_stream_plausibility_not_just_1f8b():
    # The 531507.gz false positive (spike Q1): 1f8b inside a compressed stream.
    fake = b"\x1f\x8b\x08\x99" + b"\x00" * 64          # bad FLG: not a real member
    assert magic.check_gzip(fake, 0) is False
    import gzip
    real = gzip.compress(b"hello" * 100)
    assert magic.check_gzip(real, 0) is True
    assert magic.gzip_extent(real + b"tail", 0) == len(real)
    assert magic.gzip_extent(real[:-4], 0) == "truncated"      # short trailer
    assert magic.check_gzip(real[:-4], 0) is False


def test_zlib_header_rule():
    import zlib
    c = zlib.compress(b"z" * 100)
    assert magic.check_zlib(c, 0) is True
    assert magic.check_zlib(b"\x78\x05" + b"\x00" * 16, 0) is False   # bad FCHECK


def test_magic_table_has_the_shapes_the_core_claims_to_read():
    assert magic.MAGICS["7z"] == b"7z\xbc\xaf\x27\x1c"
    assert magic.MAGICS["pack"] == b"PACK"
    assert magic.MAGICS["uimage"] == bytes.fromhex("27051956")
    assert magic.MAGICS["jffs2"] == b"\x85\x19"         # 0x1985 LE
    assert magic.MAGICS["squashfs"] == b"hsqs"
