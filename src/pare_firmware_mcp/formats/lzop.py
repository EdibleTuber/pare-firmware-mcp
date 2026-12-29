"""lzop container and LZO1X decompression, in pure Python.

A MIPS kernel built with CONFIG_INITRAMFS_COMPRESSION_LZO carries its root
filesystem as an lzop stream. The stdlib has no LZO, and lzop is often not
installed, so the decoder is here. Block layout and instruction encoding follow
the Linux kernel's lib/decompress_unlzo.c and Documentation/lzo.txt.
"""
from __future__ import annotations

import struct, zlib
from concurrent.futures import ThreadPoolExecutor

from pare_firmware_mcp.formats import lzo

MAGIC = b"\x89LZO\x00\r\n\x1a\n"
MAX_BLOCK = 64 << 20                    # lzop's own upper limit
_ADLER32_D, _ADLER32_C = 0x1, 0x2
_EXTRA_FIELD, _CRC32_D, _CRC32_C = 0x40, 0x100, 0x200
_FILTER, _HEADER_CRC32 = 0x800, 0x1000


class LzoError(Exception):
    pass


class OverBudget(LzoError):
    pass


def decompress_block(src: bytes, out_len: int) -> bytes:
    """One raw LZO1X block that must expand to exactly out_len bytes."""
    out = bytearray()
    ip, state = 0, 0                    # state: literals copied by the last instruction

    def literals(n: int) -> None:
        nonlocal ip
        if ip + n > len(src) or len(out) + n > out_len:
            raise LzoError("LZO literal run leaves the block")
        out.extend(src[ip:ip + n])
        ip += n

    def extended(base: int) -> int:
        nonlocal ip
        n = base
        while src[ip] == 0:
            n += 255
            ip += 1
        n += src[ip]
        ip += 1
        return n

    try:
        if src[0] > 17:
            n = src[0] - 17
            ip = 1
            literals(n)
            state = min(n, 4)
        while True:
            t = src[ip]
            ip += 1
            if t >= 64:
                dist = ((t >> 2) & 7) + (src[ip] << 3) + 1
                ip += 1
                length, tail = (t >> 5) + 1, t & 3
            elif t >= 16:
                if t >= 32:
                    length = (t & 31) + 2 if t & 31 else extended(31) + 2
                    dist = 1
                else:
                    length = (t & 7) + 2 if t & 7 else extended(7) + 2
                    dist = (t & 8) << 11
                word = src[ip] | src[ip + 1] << 8
                ip += 2
                dist += word >> 2
                tail = word & 3
                if t < 32:
                    if dist == 0:       # end marker
                        break
                    dist += 0x4000
            elif state == 0:
                literals((t or extended(15)) + 3)
                state = 4
                continue
            else:
                dist = (t >> 2) + (src[ip] << 2) + (0x801 if state == 4 else 1)
                ip += 1
                length, tail = 3 if state == 4 else 2, t & 3
            start = len(out) - dist
            if start < 0 or len(out) + length > out_len:
                raise LzoError("LZO match leaves the block")
            if dist >= length:
                out += out[start:start + length]
            else:                       # the match overlaps its own output
                out += (out[start:] * (length // dist + 1))[:length]
            if tail:
                literals(tail)
            state = tail
    except IndexError:
        raise LzoError("LZO block ends early") from None
    if ip != len(src) or len(out) != out_len:
        raise LzoError(f"LZO block gave {len(out)} of {out_len} B")
    return bytes(out)


def _u32(data, p: int) -> int:
    try:
        return struct.unpack_from(">I", data, p)[0]
    except struct.error:
        raise LzoError("lzop stream is truncated") from None


def _header(data, p: int) -> tuple[int, int]:
    """(flags, offset of the first block). The header checksum must match."""
    start = p = p + len(MAGIC)
    try:
        version = struct.unpack_from(">H", data, p)[0]
        new = version >= 0x0940
        p += 6 if new else 4                            # version, lib version, needed
        method = data[p]
        p += 2 if new else 1                            # method, level
        flags = _u32(data, p)
        p += 8 if flags & _FILTER else 4
        p += 12 if new else 8                           # mode, mtime
        p += 1 + data[p]                                # original name
    except (struct.error, IndexError):
        raise LzoError("lzop header is truncated") from None
    check = zlib.crc32 if flags & _HEADER_CRC32 else zlib.adler32
    if check(data[start:p]) != _u32(data, p):
        raise LzoError("lzop header checksum mismatch")
    if method not in (1, 2, 3):
        raise LzoError(f"lzop method {method} is not LZO1X")
    if flags & _FILTER:
        raise LzoError("lzop filters are not supported")
    p += 4
    if flags & _EXTRA_FIELD:
        p += 8 + _u32(data, p)
    return flags, p


def decompress(data, offset: int, budget: int, stop_after: int | None = None) -> tuple[bytes, int]:
    """(unpacked bytes, offset just past the stream). With stop_after, only the
    blocks needed for that many bytes. Block checksums are verified."""
    if bytes(data[offset:offset + len(MAGIC)]) != MAGIC:
        raise LzoError("not an lzop stream")
    flags, p = _header(data, offset)
    out = bytearray()
    while size := _u32(data, p):
        packed = _u32(data, p + 4)
        p += 8
        if size > MAX_BLOCK or not 0 < packed <= size:
            raise LzoError("lzop block sizes are not valid")
        if len(out) + size > budget:
            raise OverBudget("lzop stream needs more than the space left")
        sums = [(f, zlib.adler32 if f == _ADLER32_D else zlib.crc32)
                for f in (_ADLER32_D, _CRC32_D) if flags & f]
        want = []
        for _, check in sums:
            want.append((check, _u32(data, p)))
            p += 4
        if packed < size:                               # packed-data checksums
            p += 4 * sum(bool(flags & f) for f in (_ADLER32_C, _CRC32_C))
        raw = bytes(data[p:p + packed])
        if len(raw) < packed:
            raise LzoError("lzop stream is truncated")
        p += packed
        block = raw if packed == size else decompress_block(raw, size)
        if any(check(block) != value for check, value in want):
            raise LzoError("lzop block checksum mismatch")
        out += block
        if stop_after is not None and len(out) >= stop_after:
            break
    else:
        p += 4                                          # the zero that ends the stream
    return bytes(out), p


def pack(raw: bytes, like: bytes) -> bytes:
    """raw as an lzop stream with the header, block size and checksum kinds of
    the stream `like`. Blocks are packed as `lzop -9` packs them."""
    flags, first = _header(like, 0)
    size = _u32(like, first)
    if not 0 < size <= MAX_BLOCK:
        raise LzoError("lzop block sizes are not valid")

    def sums(data: bytes, adler: int, crc: int) -> bytes:
        return b"".join(struct.pack(">I", check(data)) for f, check in
                        ((adler, zlib.adler32), (crc, zlib.crc32)) if flags & f)

    blocks = [raw[i:i + size] for i in range(0, len(raw), size)]
    with ThreadPoolExecutor(4) as pool:
        packed = list(pool.map(lambda b: lzo.compress_block(b), blocks))
    out = bytearray(like[:first])
    for block, small in zip(blocks, packed):
        stored = len(small) >= len(block)
        body = block if stored else small
        out += struct.pack(">II", len(block), len(body)) + sums(block, _ADLER32_D, _CRC32_D)
        if not stored:
            out += sums(small, _ADLER32_C, _CRC32_C)
        out += body
    return bytes(out + bytes(4))
