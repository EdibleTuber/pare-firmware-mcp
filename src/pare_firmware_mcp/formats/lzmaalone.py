# src/pare_firmware_mcp/formats/lzmaalone.py
"""LZMA-alone header: props byte | dict size LE u32 | uncompressed size LE u64.

Vendor form (spike Q1): props 0x5D, dict 0x02000000, explicit size. python's
FORMAT_ALONE writer may leave the size field as -1 (all FF); parse reports
that as None, not as 18446744073709551615. The consumed-stream extent is the
decompressor's own unused_data, the exact boundary the spike measured.
"""
from __future__ import annotations

import lzma, struct
from dataclasses import dataclass

UNKNOWN_SIZE = (1 << 64) - 1


@dataclass(frozen=True)
class AloneInfo:
    props: int
    dict_size: int
    uncompressed_size: int | None
    consumed: int


def parse(data: bytes, offset: int) -> AloneInfo | None | str:
    if offset + 13 > len(data) or data[offset] != 0x5D:
        return None
    dict_size = struct.unpack_from("<I", data, offset + 1)[0]
    if dict_size < 0x1000 or (dict_size & (dict_size - 1)) != 0:
        return None
    size_field = struct.unpack_from("<Q", data, offset + 5)[0]
    d = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    try:
        # Output is discarded in 1 MiB steps: only the stream extent is wanted.
        d.decompress(data[offset:], 1 << 20)
        while not d.eof and not d.needs_input:
            d.decompress(b"", 1 << 20)
    except lzma.LZMAError:
        return None                                # not an LZMA stream after all
    if not d.eof:
        return "truncated"                         # liblzma does not raise on a short stream
    consumed = (len(data) - offset) - len(d.unused_data)
    size = None if size_field == UNKNOWN_SIZE else size_field
    return AloneInfo(props=0x5D, dict_size=dict_size,
                     uncompressed_size=size, consumed=consumed)
