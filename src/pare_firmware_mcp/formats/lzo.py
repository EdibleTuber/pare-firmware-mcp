"""LZO1X compression through the system's liblzo2.

The library is opened on first use, so a host without it keeps every other
tool. A block is packed the way `lzop -9` does it.
"""
from __future__ import annotations

import ctypes
from ctypes import byref, c_char_p, c_int, c_size_t, c_void_p
from functools import lru_cache

LIBRARY = "liblzo2.so.2"
_WORK = 1 << 20                         # LZO1X_999_MEM_COMPRESS is 448 KiB


class LzoUnavailable(Exception):
    pass


@lru_cache(maxsize=1)
def _load():
    try:
        lib = ctypes.CDLL(LIBRARY)
    except OSError as exc:
        raise LzoUnavailable(f"{LIBRARY} cannot be loaded (Debian package liblzo2-2): "
                             f"{exc}") from None
    lib.lzo1x_999_compress_level.argtypes = [
        c_char_p, c_size_t, c_void_p, c_void_p, c_void_p, c_void_p, c_size_t, c_void_p, c_int]
    lib.lzo1x_optimize.argtypes = [c_void_p, c_size_t, c_void_p, c_void_p, c_void_p]
    lib.lzo1x_999_compress_level.restype = lib.lzo1x_optimize.restype = c_int
    lib.lzo_version_string.restype = c_char_p
    return lib


def version() -> str:
    return _load().lzo_version_string().decode()


def compress_block(raw: bytes) -> bytes:
    """One raw LZO1X block. The result can be longer than raw."""
    lib = _load()
    out = ctypes.create_string_buffer(len(raw) + len(raw) // 16 + 67)
    work, n = ctypes.create_string_buffer(_WORK), c_size_t(0)
    rc = lib.lzo1x_999_compress_level(raw, len(raw), out, byref(n), work, None, 0, None, 9)
    # lzop runs this after compressing. It rewrites `out` in place, same length.
    if rc == 0 and n.value < len(raw):
        back, m = ctypes.create_string_buffer(len(raw)), c_size_t(len(raw))
        rc = lib.lzo1x_optimize(out, n.value, back, byref(m), None)
    if rc != 0:
        raise RuntimeError(f"liblzo2 returned error {rc}")
    return ctypes.string_at(out, n.value)
