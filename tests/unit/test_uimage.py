# tests/unit/test_uimage.py
import struct, zlib

from pare_firmware_mcp.formats import uimage


def build(name: str, payload: bytes, *, wrong_crc: bool = False) -> bytes:
    data_crc = zlib.crc32(payload) & 0xFFFFFFFF
    if wrong_crc:
        data_crc ^= 0xDEAD
    hdr = struct.pack(">7I4B32s", 0x27051956, 0, 0x65000000, len(payload),
                      0x80000000, 0x802ECB00, data_crc, 5, 5, 2, 3, name.encode())
    hdr_crc = zlib.crc32(hdr) & 0xFFFFFFFF
    hdr = hdr[:4] + struct.pack(">I", hdr_crc) + hdr[8:]
    return hdr + payload


def test_parses_the_spike_shape():
    payload = b"k" * 4096
    blob = build("Linux Kernel Image", payload)
    h = uimage.parse(blob, 0)
    assert h is not None
    assert h.name == "Linux Kernel Image"
    assert h.data_size == 4096 and h.load == 0x80000000 and h.entry == 0x802ECB00
    assert (h.os, h.arch, h.type_, h.comp) == (5, 5, 2, 3)   # linux, mips, kernel, lzma
    assert uimage.hdr_crc_ok(blob, 0) is True
    assert uimage.data_crc_ok(blob, 0) is True          # data CRC over the payload


def test_deliberately_wrong_data_crc_is_named_not_silent():
    blob = build("Kernel", b"k" * 4096, wrong_crc=True)
    assert uimage.hdr_crc_ok(blob, 0) is True           # header self-consistent
    assert uimage.data_crc_ok(blob, 0) is False         # but payload CRC disagrees


def test_truncated_payload_reports_truncated():
    blob = build("Kernel", b"k" * 4096)[:4096 + 40]    # cut payload short
    assert uimage.data_crc_ok(blob, 0) is None          # overrun = truncated


def test_absent_magic_is_none():
    assert uimage.parse(b"\x00" * 64, 0) is None
