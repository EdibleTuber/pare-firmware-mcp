"""Root filesystems embedded in an extracted kernel.

A kernel can carry its initramfs inside its own image, so the carve map has no
region for it. This finds cpio archives, plain or compressed, by unpacking the
first bytes behind each signature: a signature alone is not evidence.
"""
from __future__ import annotations

import bz2, lzma, re, zlib
from dataclasses import dataclass

from pare_firmware_mcp.formats import cpio, lzop

PROBE = 64 << 10                        # compressed bytes tried behind a signature
_SIGNATURES = {
    "gzip": re.compile(rb"\x1f\x8b\x08[\x00-\x1f]"),
    "bzip2": re.compile(rb"BZh[1-9]1AY&SY"),
    "xz": re.compile(rb"\xfd7zXZ\x00"),
    "lzma": re.compile(rb"\x5d\x00\x00[\x00-\xff]{2}(?:[\x00-\xff]{5}\x00{3}|\xff{8})"),
    "lzop": re.compile(re.escape(lzop.MAGIC)),
    # LZ4 legacy frame. The first literals of a cpio archive are its magic.
    "lz4": re.compile(rb"\x02\x21\x4c\x18[\x00-\xff]{4}[\x00-\xff]{1,4}07070[12]"),
    "cpio": cpio.HEADER,
}
_STREAMS = {
    "gzip": lambda: zlib.decompressobj(16 + zlib.MAX_WBITS),
    "bzip2": bz2.BZ2Decompressor,
    "xz": lambda: lzma.LZMADecompressor(format=lzma.FORMAT_XZ),
    "lzma": lambda: lzma.LZMADecompressor(format=lzma.FORMAT_ALONE),
}


@dataclass(frozen=True)
class Archive:
    offset: int
    format: str
    size: int | None                    # packed bytes; None when not unpacked
    entries: list[cpio.Entry]
    problem: str | None                 # why it is missing or incomplete


def _is_cpio(data, offset: int, fmt: str) -> bool:
    if fmt in ("cpio", "lz4"):          # the signature already includes the magic
        return True
    try:
        if fmt == "lzop":
            head, _ = lzop.decompress(data, offset, lzop.MAX_BLOCK, stop_after=cpio.HDR_LEN)
        else:
            head = _STREAMS[fmt]().decompress(bytes(data[offset:offset + PROBE]), cpio.HDR_LEN)
    except (lzop.LzoError, lzma.LZMAError, zlib.error, OSError, EOFError):
        return False
    return cpio.HEADER.match(head) is not None


def _unpack(data, offset: int, fmt: str, budget: int) -> Archive:
    if fmt == "lz4":
        return Archive(offset, fmt, None, [], "this worker has no LZ4 extractor")
    if fmt == "cpio":
        entries, end, problem = cpio.parse(data, offset)
        return Archive(offset, fmt, end - offset, entries, problem)
    over = f"scratch quota: it needs more than the {budget} B left"
    try:
        if fmt == "lzop":
            raw, end = lzop.decompress(data, offset, budget)
        else:
            d = _STREAMS[fmt]()
            raw = d.decompress(bytes(data[offset:]), budget + 1)
            if len(raw) > budget:
                return Archive(offset, fmt, None, [], over)
            if not d.eof:
                return Archive(offset, fmt, None, [], "the stream is truncated")
            end = len(data) - len(d.unused_data)
    except lzop.OverBudget:
        return Archive(offset, fmt, None, [], over)
    except (lzop.LzoError, lzma.LZMAError, zlib.error, OSError) as exc:
        return Archive(offset, fmt, None, [], f"the stream does not decode: {exc}")
    entries, _, problem = cpio.parse(raw)
    return Archive(offset, fmt, end - offset, entries, problem)


def find(blob: bytes, budget: int) -> list[Archive]:
    """Every embedded cpio archive in blob, in offset order. budget caps the
    file bytes of all of them together."""
    data = memoryview(blob)
    hits = sorted((m.start(), fmt) for fmt, pattern in _SIGNATURES.items()
                  for m in pattern.finditer(blob))
    out: list[Archive] = []
    end = 0
    for offset, fmt in hits:
        if offset < end or not _is_cpio(data, offset, fmt):
            continue
        a = _unpack(data, offset, fmt, budget)
        used = sum(len(e.data) for e in a.entries)
        if used > budget:
            a = Archive(offset, fmt, a.size, [],
                        f"scratch quota: it needs more than the {budget} B left")
        else:
            budget -= used
        out.append(a)
        end = offset + (a.size or 1)
    return out
