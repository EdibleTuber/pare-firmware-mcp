import ctypes, random, struct, zlib

import pytest

from pare_firmware_mcp.formats import lzop
from tests.fixtures import synth

TEXT = b"".join(b"line %d of a made-up file\n" % i for i in range(40)) + bytes(900) + b"tail"
# TEXT packed by liblzo2's lzo1x_999_compress.
VECTOR = bytes.fromhex(
    "2a6c696e652030206f662061206d6164652d75702066696c650a810331366100323661003336610034366100353661003636610037366100383661003937800338e80337ed033137f1033137f5033137f9033137fd0331370104313705043137090431370d0432370d043238fc07370d0432370d0432370d0432370d0432370d0432370d0432370d0432370d0433370d0433370d043338100c370d0433370d0433370d0433370d0433370d0433370d0433320d040020000000650200746104e2110000")


def _reference():
    try:
        return ctypes.CDLL("liblzo2.so.2")
    except OSError:
        pytest.skip("liblzo2 is not on this host")


def test_block_packed_by_the_reference_library():
    assert lzop.decompress_block(VECTOR, len(TEXT)) == TEXT


@pytest.mark.parametrize("cut", range(0, len(VECTOR), 7))
def test_a_short_block_is_an_error(cut):
    with pytest.raises(lzop.LzoError):
        lzop.decompress_block(VECTOR[:cut], len(TEXT))


@pytest.mark.parametrize("size", [0, 10, len(TEXT) - 1, len(TEXT) + 1])
def test_a_block_that_does_not_give_the_stated_size_is_an_error(size):
    with pytest.raises(lzop.LzoError):
        lzop.decompress_block(VECTOR, size)


def test_agrees_with_the_reference_library_on_generated_blocks():
    lib, rng = _reference(), random.Random(7)
    work = ctypes.create_string_buffer(1 << 20)
    for _ in range(400):
        data = bytearray()
        for _ in range(rng.randrange(1, 60)):
            if data and rng.random() < .5:
                at = rng.randrange(len(data))
                data += data[at:at + rng.randrange(1, 400)]
            else:
                data += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 40)))
        data = bytes(data)
        out, n = ctypes.create_string_buffer(len(data) * 2 + 128), ctypes.c_ulong()
        lib.lzo1x_1_compress(data, ctypes.c_ulong(len(data)), out, ctypes.byref(n), work)
        assert lzop.decompress_block(out.raw[:n.value], len(data)) == data


def _stream(block: bytes, size: int) -> bytes:
    plain = synth.lzop(b"")
    return (plain[:-4] + struct.pack(">IIII", size, len(block), zlib.adler32(TEXT),
                                     zlib.adler32(block)) + block + bytes(4))


def test_stream_with_packed_and_stored_blocks():
    s = _stream(VECTOR, len(TEXT))
    assert lzop.decompress(b"xx" + s + b"after", 2, 1 << 20) == (TEXT, 2 + len(s))
    stored = synth.lzop(TEXT, block=100)
    assert lzop.decompress(stored, 0, 1 << 20) == (TEXT, len(stored))


def test_stream_refusals():
    s = _stream(VECTOR, len(TEXT))
    with pytest.raises(lzop.OverBudget):
        lzop.decompress(s, 0, len(TEXT) - 1)
    with pytest.raises(lzop.LzoError, match="truncated"):
        lzop.decompress(s[:-10], 0, 1 << 20)
    bad = bytearray(synth.lzop(TEXT)); bad[-20] ^= 1
    with pytest.raises(lzop.LzoError, match="block checksum"):
        lzop.decompress(bytes(bad), 0, 1 << 20)
    bad = bytearray(s); bad[12] ^= 1
    with pytest.raises(lzop.LzoError, match="header checksum"):
        lzop.decompress(bytes(bad), 0, 1 << 20)
