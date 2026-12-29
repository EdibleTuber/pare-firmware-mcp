import random, shutil, struct, subprocess

import pytest

from pare_firmware_mcp.formats import lzo, lzop
from tests.fixtures import synth

DATA = b"".join(b"line %d of made up text\n" % (i * 7919 % 1000) for i in range(40_000))


def test_block_round_trips():
    raw = DATA[:262144]
    packed = lzo.compress_block(raw)
    assert len(packed) < len(raw)
    assert lzop.decompress_block(packed, len(raw)) == raw


def test_pack_keeps_the_header_and_block_size():
    like = synth.lzop(DATA, block=65536)
    out = lzop.pack(DATA, like)
    _, first = lzop._header(like, 0)
    assert out[:first] == like[:first]
    assert struct.unpack_from(">I", out, first)[0] == 65536
    assert lzop.decompress(out, 0, 1 << 24) == (DATA, len(out))


def test_incompressible_block_is_stored():
    raw = random.Random(1).randbytes(65536)
    out = lzop.pack(raw, synth.lzop(raw, block=65536))
    assert lzop.decompress(out, 0, 1 << 20)[0] == raw


@pytest.mark.skipif(shutil.which("lzop") is None, reason="lzop not installed")
def test_matches_lzop_level_9(tmp_path):
    src = tmp_path / "data"
    src.write_bytes(DATA)
    want = subprocess.run(["lzop", "-9", "-c", str(src)], capture_output=True, check=True).stdout
    assert lzop.pack(DATA, want) == want


def test_missing_library_is_named(monkeypatch):
    def missing(name):
        raise OSError("not found")
    monkeypatch.setattr(lzo.ctypes, "CDLL", missing)
    lzo._load.cache_clear()
    with pytest.raises(lzo.LzoUnavailable, match="liblzo2"):
        lzo.compress_block(b"x" * 100)
    lzo._load.cache_clear()


def test_version_is_reported():
    assert lzo.version().startswith("2.")
