"""Rebuild a firmware slot with files changed in its root filesystem.

Opening a slot repacks its archive with no edits. Unless that gives the original
bytes, the slot is refused, so an edited archive differs only by its edits.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass

from pare_firmware_mcp import nested
from pare_firmware_mcp.formats import cpio, lzo, lzop, pack

MAX_UNPACKED = 128 << 20


class RepackError(Exception):
    pass


@contextmanager
def _named():
    """The format modules' refusals, as this module's."""
    try:
        yield
    except (pack.PackError, cpio.CpioError, lzop.LzoError, lzo.LzoUnavailable) as exc:
        raise RepackError(str(exc)) from exc


@dataclass(frozen=True)
class Opened:
    slot: pack.Slot
    offset: int                         # of the archive in the payload
    room: int                           # bytes the original archive takes
    stream: bytes                       # the original archive, packed
    raw_size: int                       # and unpacked
    records: list[cpio.Record]
    tail: bytes


def open_slot(data: bytes) -> Opened:
    with _named():
        slot = pack.parse(data)
        found = nested.find(slot.payload, MAX_UNPACKED)
        if len(found) != 1:
            raise RepackError("expected one root filesystem archive in the kernel, "
                              f"found {len(found)}")
        [a] = found
        if a.format != "lzop":
            raise RepackError(f"the root filesystem is packed with {a.format}: only lzop "
                              "can be rebuilt")
        if a.problem or a.size is None:
            raise RepackError(f"the root filesystem archive is damaged: {a.problem}")
        stream = slot.payload[a.offset:a.offset + a.size]
        raw, _ = lzop.decompress(stream, 0, MAX_UNPACKED)
        if lzop.pack(raw, stream) != stream:
            raise RepackError("repacking the archive with no edits does not reproduce the "
                              "original bytes, so an edited one cannot be trusted")
        records, tail = cpio.records(raw)
    return Opened(slot, a.offset, a.size, stream, len(raw), records, tail)
