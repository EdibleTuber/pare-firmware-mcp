"""Rebuild a firmware slot with files changed in its root filesystem.

Opening a slot repacks its archive with no edits. Unless that gives the original
bytes, the slot is refused, so an edited archive differs only by its edits.
"""
from __future__ import annotations

import hashlib, os, platform, re, stat
from collections.abc import Collection
from contextlib import contextmanager
from dataclasses import dataclass
from importlib.metadata import version

from pare_firmware_mcp import limits, nested
from pare_firmware_mcp.formats import cpio, lzo, lzop, pack

MAX_UNPACKED = 128 << 20
# Stated in every manifest: what the round trip on this host cannot show.
NOT_UNDERSTOOD = (
    "PACK field at 0x08: meaning unknown, carried unchanged",
    "PACK field at 0x10 (16 B): checksum of unknown algorithm, carried unchanged",
    "PACK field at 0xFC (4 B): checksum of unknown algorithm, carried unchanged",
    "whether U-Boot accepts this LZMA stream has not been tested on the device",
    "whether the kernel accepts zero padding after the archive has not been tested on the device",
    "how U-Boot chooses and copies slots is not known",
)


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


@dataclass(frozen=True)
class Edit:
    op: str
    path: str
    content: bytes | None = None        # replace and add
    mode: int | None = None             # add
    find: bytes | None = None           # patch_bytes
    replace: bytes | None = None
    source: str | None = None           # the file content was read from


_FIELDS = {"replace": {"source_path", "text"}, "add": {"source_path", "text", "mode"},
           "remove": set(), "patch_bytes": {"find", "replace"}}
# The other tools' paths start with the region id and the archive's directory.
_TOOL_PREFIX = re.compile(r"/*(r[0-9a-f]{8}|c\d{2,}_[^/]*)/rootfs(?=/)")


def _path(given: str, region_ids: Collection[str]) -> str:
    inner = given
    if m := _TOOL_PREFIX.match(given):
        if m[1] not in region_ids:
            raise RepackError(f"path {given!r} is in another region ({m[1]}), not in this slot")
        inner = given[m.end():]
    parts = [p for p in inner.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise RepackError(f"path {given!r} is outside the root filesystem")
    if not parts or "\0" in given:
        raise RepackError(f"path {given!r} does not name a file")
    if parts == [cpio.TRAILER]:
        raise RepackError(f"path {given!r} is the name that ends a cpio archive")
    return "/".join(parts)


def _content(op: str, raw: dict) -> tuple[bytes, str | None]:
    text, source = raw.get("text"), raw.get("source_path")
    if (text is None) == (source is None):
        raise RepackError(f"{op} {raw['path']}: give one of source_path or text")
    if text is not None:
        data = text.encode()
        if len(data) > limits.MAX_EDIT_TEXT:
            raise RepackError(f"{op} {raw['path']}: text is over the {limits.MAX_EDIT_TEXT} B "
                              "limit: use source_path")
        return data, None
    source = os.path.expanduser(source)
    if not os.path.isfile(source):
        raise RepackError(f"{op} {raw['path']}: {source} is not a regular file")
    try:
        with open(source, "rb") as f:
            data = f.read(limits.MAX_EDIT_FILE + 1)
    except OSError as exc:
        raise RepackError(f"{op} {raw['path']}: cannot read {source}: {exc.strerror}") from None
    if len(data) > limits.MAX_EDIT_FILE:
        raise RepackError(f"{op} {raw['path']}: {source} is over the "
                          f"{limits.MAX_EDIT_FILE} B limit")
    return data, source


def _pattern(raw: dict, field: str) -> bytes:
    value = raw.get(field)
    if not value:
        raise RepackError(f"patch_bytes {raw['path']}: {field} is missing")
    if not value.startswith("hex:"):
        return value.encode()
    try:
        return bytes.fromhex(value[4:])
    except ValueError:
        raise RepackError(f"patch_bytes {raw['path']}: {field} is not valid hex") from None


def _read_edit(raw: dict, region_ids: Collection[str]) -> Edit:
    raw = {k: v for k, v in raw.items() if v is not None}
    op = raw.get("op")
    if op not in _FIELDS:
        raise RepackError(f"op must be one of {', '.join(_FIELDS)}, not {op!r}")
    if extra := sorted(raw.keys() - _FIELDS[op] - {"op", "path"}):
        raise RepackError(f"{op} does not take {', '.join(extra)}")
    if bad := sorted(k for k, v in raw.items() if not isinstance(v, str)):
        raise RepackError(f"{op}: {', '.join(bad)} must be a string")
    try:
        "".join(raw.values()).encode()
    except UnicodeEncodeError:
        raise RepackError(f"{op}: the edit holds characters that are not valid text") from None
    if "path" not in raw:
        raise RepackError(f"{op}: path is missing")
    path = _path(raw["path"], region_ids)
    if op == "remove":
        return Edit(op, path)
    if op == "patch_bytes":
        find, new = _pattern(raw, "find"), _pattern(raw, "replace")
        if len(find) != len(new):
            raise RepackError(f"patch_bytes {path}: find ({len(find)} B) and replace "
                              f"({len(new)} B) must have the same length")
        return Edit(op, path, find=find, replace=new)
    mode = None
    if op == "add":
        if not re.fullmatch(r"0?[0-7]{3}", raw.get("mode", "")):
            raise RepackError(f"add {path}: mode must be given as octal, such as 0755")
        mode = int(raw["mode"], 8)
    content, source = _content(op, raw)
    return Edit(op, path, content=content, mode=mode, source=source)


def read_edits(raw: list[dict], region_ids: Collection[str] = ()) -> list[Edit]:
    """The edits, checked on their own, with their source files read. region_ids
    are the regions of this slot: a path may start with one, as other tools give it."""
    if len(raw) > limits.MAX_EDITS:
        raise RepackError(f"{len(raw)} edits: at most {limits.MAX_EDITS} fit one plan")
    edits = [_read_edit(r, region_ids) for r in raw]
    seen: set[str] = set()
    for e in edits:
        if e.path in seen:
            raise RepackError(f"{e.path} is edited more than once")
        seen.add(e.path)
    return edits


def _kind(mode: int) -> str:
    return ("file" if stat.S_ISREG(mode) else "directory" if stat.S_ISDIR(mode)
            else "symlink" if stat.S_ISLNK(mode) else "special file")


def _count(data: bytes, find: bytes) -> int:
    """Occurrences, overlapping ones included."""
    n, at = 0, data.find(find)
    while at >= 0:
        n, at = n + 1, data.find(find, at + 1)
    return n


def _sha(data: bytes | None) -> str | None:
    return None if data is None else hashlib.sha256(data).hexdigest()


def _row(e: Edit, old: bytes | None, new: bytes | None, mode: int) -> dict:
    row = {"op": e.op, "path": e.path,
           "old_size": None if old is None else len(old),
           "new_size": None if new is None else len(new),
           "old_sha256": _sha(old), "new_sha256": _sha(new),
           "mode": f"{stat.S_IMODE(mode):04o}"}
    if e.op == "patch_bytes":
        row |= {"length": len(e.find), "find_sha256": _sha(e.find),
                "replace_sha256": _sha(e.replace)}
    if e.source is not None:
        row["source"] = e.source
    return row


@_named()
def apply(records: list[cpio.Record], edits: list[Edit]) -> tuple[list[cpio.Record], list[dict]]:
    """(the edited entries, one report row per edit). Untouched entries are the
    same objects, in the same order; added ones come last."""
    out: list[cpio.Record | None] = list(records)
    at: dict[str, list[int]] = {}
    for i, r in enumerate(records):
        key = "/".join(p for p in r.name.split("/") if p not in ("", "."))
        at.setdefault(key, []).append(i)
    ino = max((r.ino for r in records), default=0)
    report = []
    for e in edits:
        what, found = f"{e.op} {e.path}", at.get(e.path, [])
        if e.op == "add":
            if found:
                raise RepackError(f"{what}: it already exists")
            parent = e.path.rpartition("/")[0]
            if parent and not any(stat.S_ISDIR(records[i].mode) for i in at.get(parent, [])):
                raise RepackError(f"{what}: its parent {parent} is not a directory in the "
                                  "archive")
            ino += 1
            mode = stat.S_IFREG | e.mode
            out.append(cpio.make(e.path, (ino, mode, 0, 0, 1, *[0] * 8), e.content))
            report.append(_row(e, None, e.content, mode))
            continue
        if not found:
            raise RepackError(f"{what}: no file at that path in the root filesystem")
        if len(found) > 1:
            raise RepackError(f"{what}: the archive holds this path twice or more")
        old = records[found[0]]
        kind = _kind(old.mode)
        if kind != "file" and not (e.op == "remove" and kind == "symlink"):
            raise RepackError(f"{what}: it is a {kind}")
        if kind == "file" and old.nlink > 1:
            raise RepackError(f"{what}: it is a hard link, which is not supported")
        if e.op == "remove":
            new = None
        elif e.op == "replace":
            new = e.content
        else:
            n = _count(old.data, e.find)
            if n != 1:
                raise RepackError(f"{what}: find occurs {n} times, it must occur once")
            new = old.data.replace(e.find, e.replace)
        out[found[0]] = None if new is None else cpio.make(old.name, old.fields, new)
        report.append(_row(e, old.data, new, old.mode))
    return [r for r in out if r is not None], report


def pack_archive(o: Opened, records: list[cpio.Record]) -> tuple[bytes, int]:
    """(the packed archive, its unpacked size). It can be larger than o.room."""
    raw = cpio.join(records, o.tail)
    with _named():
        return lzop.pack(raw, o.stream), len(raw)


def build(o: Opened, records: list[cpio.Record], stream: bytes) -> bytes:
    """The finished slot, read back and compared before it is returned."""
    if len(stream) > o.room:
        raise RepackError(f"the packed archive does not fit: over by {len(stream) - o.room} B")
    old, end = o.slot.payload, o.offset + o.room
    # Zero padding keeps every kernel byte after the archive where it was.
    payload = old[:o.offset] + stream.ljust(o.room, b"\0") + old[end:]
    with _named():
        out = pack.build(o.slot, payload)
        got = pack.parse(out).payload
        # Parsed again, not compared with the bytes that were packed: an entry
        # written wrongly would be equal there and still not be readable.
        entries, tail = cpio.records(lzop.decompress(got, o.offset, MAX_UNPACKED)[0])
        same = (len(out) == o.slot.size and len(got) == len(old)
                and got[:o.offset] == old[:o.offset] and got[end:] == old[end:]
                and entries == records and tail == o.tail)
    if not same:
        raise RepackError("the finished slot does not read back as planned")
    return out


def manifest(sess, plan, o: Opened, rows: list[dict], packed_size: int, image: bytes) -> dict:
    """What the finished image is made of. File contents are not included."""
    return {
        "manifest_version": 1,
        "source": {"sha256": sess.sha256, "size": sess.size},
        "region": plan.region, "plan_id": plan.plan_id, "edits": rows,
        "noop_archive_identical": True,             # open_slot refuses otherwise
        "packed_size": packed_size, "packed_room": o.room,
        "tools": {"pare-firmware-mcp": version("pare-firmware-mcp"),
                  "python": platform.python_version(), "liblzo2": lzo.version()},
        "output": {"sha256": _sha(image), "size": len(image)},
        "not_understood": list(NOT_UNDERSTOOD),
    }
