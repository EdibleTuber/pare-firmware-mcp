"""The target's firmware slot: a 256-byte PACK header, a legacy uImage header,
an LZMA-alone stream, and 0xFF to the end of the slot (Phase 0 findings, Q1 and
Q3). Three header fields are not understood; build carries them unchanged.
"""
from __future__ import annotations

import lzma, struct, zlib
from dataclasses import dataclass

from pare_firmware_mcp.formats import uimage

MAGIC = b"PACK"
UIMAGE_OFF = 0x100
STREAM_OFF = UIMAGE_OFF + uimage.HDR_LEN
MAX_PAYLOAD = 128 << 20
_COMP_LZMA = 3


class PackError(Exception):
    pass


@dataclass(frozen=True)
class Slot:
    header: bytes                       # the 256 PACK header bytes
    uimage: bytes                       # the 64 uImage header bytes
    dict_size: int
    payload: bytes                      # unpacked kernel image
    size: int                           # whole slot, padding included


def _unpack(stream: bytes) -> bytes:
    d = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    try:
        payload = d.decompress(stream, MAX_PAYLOAD + 1)
    except lzma.LZMAError as exc:
        raise PackError(f"the kernel is not an LZMA stream: {exc}") from None
    if len(payload) > MAX_PAYLOAD:
        raise PackError(f"the kernel unpacks to more than {MAX_PAYLOAD} B")
    if not d.eof or d.unused_data:
        raise PackError("the LZMA stream does not end where the uImage header says")
    return payload


def parse(slot: bytes) -> Slot:
    if slot[:4] != MAGIC:
        raise PackError("not a PACK firmware slot")
    h = uimage.parse(slot, UIMAGE_OFF)
    if h is None:
        raise PackError(f"no uImage header at 0x{UIMAGE_OFF:x}")
    end = STREAM_OFF + h.data_size
    length = struct.unpack_from("<I", slot, 4)[0]
    if length != uimage.HDR_LEN + h.data_size:
        raise PackError(f"PACK length {length} does not match the uImage data size {h.data_size}")
    if not uimage.hdr_crc_ok(slot, UIMAGE_OFF):
        raise PackError("uImage header CRC mismatch")
    if end > len(slot):
        raise PackError("the slot is truncated")
    if not uimage.data_crc_ok(slot, UIMAGE_OFF):
        raise PackError("uImage data CRC mismatch")
    if h.comp != _COMP_LZMA:
        raise PackError(f"uImage compression type {h.comp} is not LZMA")
    if slot[end:].strip(b"\xff"):
        raise PackError("the bytes after the kernel are not all 0xFF")
    stream = slot[STREAM_OFF:end]
    payload = _unpack(stream)
    return Slot(slot[:UIMAGE_OFF], slot[UIMAGE_OFF:STREAM_OFF],
                struct.unpack_from("<I", stream, 1)[0], payload, len(slot))


def build(slot: Slot, payload: bytes) -> bytes:
    """The slot with another payload."""
    stream = bytearray(lzma.compress(payload, format=lzma.FORMAT_ALONE, filters=[
        {"id": lzma.FILTER_LZMA1, "preset": 9, "dict_size": slot.dict_size}]))
    struct.pack_into("<Q", stream, 5, len(payload))     # Python writes "unknown" here
    over = STREAM_OFF + len(stream) - slot.size
    if over > 0:
        raise PackError(f"the compressed kernel does not fit the slot: over by {over} B")
    head, image = bytearray(slot.header), bytearray(slot.uimage)
    struct.pack_into("<I", head, 4, uimage.HDR_LEN + len(stream))
    struct.pack_into(">I", image, 12, len(stream))
    struct.pack_into(">I", image, 24, zlib.crc32(stream))
    struct.pack_into(">I", image, 4, 0)
    struct.pack_into(">I", image, 4, zlib.crc32(image))
    return bytes(head + image + stream).ljust(slot.size, b"\xff")
