# src/pare_firmware_mcp/extract.py
"""Per-region extraction with dispatch the map justifies, idempotency, and a
quota wall. A region type with no available extractor gets a NAMED refusal,
never a silent carve (spec §4 rule 2)."""
from __future__ import annotations

import errno, hashlib, lzma, os, shutil, stat, subprocess, sys, threading, time, zlib
from pathlib import Path

from pare_firmware_mcp import nested
from pare_firmware_mcp.formats import jffs2, uimage
from pare_firmware_mcp.probe import ToolInfo
from pare_firmware_mcp.session import read_json, write_json

# Records live outside the extracted tree, where a firmware file of any name
# can be written. Raise EXTRACT_VERSION when the same region can extract to a
# different tree; older records are then not reused.
META_DIR = "extract-records"
EXTRACT_VERSION = 2
_LOCK = threading.Lock()               # handlers run in threads
EXTERNAL_TIMEOUT = 120                 # seconds
POLL_SECONDS = 0.1                     # how often an extractor's output is measured
_BAD_PATH = {errno.EEXIST, errno.ENOTDIR, errno.EISDIR, errno.ENAMETOOLONG}
STDLIB_VERSION = f"python {sys.version.split()[0]}"
JFFS2_READER = "pare-firmware-mcp own JFFS2 reader"
ROOTFS_DIR = "rootfs"
# What a Linux init reads first. /init is what the kernel runs from an initramfs.
BOOT_FILES = ("init", "linuxrc", "sbin/init", "etc/init", "etc/inittab", "etc/rc",
              "etc/rcS", "etc/rc.local", "etc/init.d/rcS", "etc_ro/inittab", "etc_ro/rcS")


class ExtractError(Exception):
    pass


class NoExtractor(ExtractError):
    pass


class QuotaExceeded(ExtractError):
    pass


def _quota(budget: int) -> QuotaExceeded:
    return QuotaExceeded(f"scratch quota: extraction needs more than the {budget} B left")


def _inflate(d, stream: bytes, budget: int) -> bytes:
    """Decompress with the output capped at the remaining quota."""
    try:
        out = d.decompress(stream, budget + 1)
    except (lzma.LZMAError, zlib.error) as exc:
        raise ExtractError(f"stream does not decode: {exc}") from None
    if len(out) > budget:
        raise _quota(budget)
    if not d.eof:
        raise ExtractError("stream ends before its end marker (truncated)")
    return out


def _lzma(stream: bytes, budget: int) -> bytes:
    return _inflate(lzma.LZMADecompressor(format=lzma.FORMAT_ALONE), stream, budget)


def resolve_format(region: dict, window: bytes) -> tuple[str, int]:
    """(format name, offset in the window). A console partition is named by the
    vendor, so its format comes from the structure at its start: JFFS2 at 0, or
    a uImage at 0 or behind a 256-byte vendor header (spike Q1)."""
    if region["kind"] != "partition":
        return region["name"], 0
    node = jffs2.parse_node(window, 0, len(window))
    if node is not None and node.hdr_crc_ok:
        return "jffs2", 0
    for off in (0, 0x100):
        if uimage.parse(window, off) is not None and uimage.hdr_crc_ok(window, off):
            return "uimage", off
    raise NoExtractor(f"no known format at the start of partition {region['name']}")


def _used(root: Path) -> int:
    """Bytes in the regular files under root, while another process writes them."""
    total = 0
    for d, _, names in os.walk(root):
        for name in names:
            try:
                st = os.lstat(os.path.join(d, name))
            except OSError:
                continue                               # renamed or removed meanwhile
            if stat.S_ISREG(st.st_mode):
                total += st.st_size
    return total


def _external(argv: list[str], tool: str, work: Path, budget: int) -> list[str]:
    """Run an extractor that writes to work, and stop it once it has written
    more than budget. Returns what it complained about when it still
    finished: unsquashfs exits 2 for errors that did not stop it, such as a
    device node that only root can create."""
    deadline = time.monotonic() + EXTERNAL_TIMEOUT
    # Leaving the with block waits for the process, so it is killed first.
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, text=True, errors="replace") as p:
        try:
            while True:
                try:
                    _, stderr = p.communicate(timeout=POLL_SECONDS)
                    break
                except subprocess.TimeoutExpired:
                    if _used(work) > budget:
                        raise _quota(budget) from None
                    if time.monotonic() > deadline:
                        raise ExtractError(
                            f"{tool} timed out after {EXTERNAL_TIMEOUT} s") from None
        except BaseException:
            p.kill()
            raise
    if p.returncode != 0 and not (tool == "unsquashfs" and p.returncode == 2):
        raise ExtractError(f"{tool} exit {p.returncode}: {stderr.strip()[-300:]}")
    return [line for line in stderr.splitlines() if line.strip()] if p.returncode else []


def _tool(caps: list[ToolInfo], name: str, what: str) -> ToolInfo:
    tool = next((c for c in caps if c.name == name and c.path), None)
    if tool is None:
        raise NoExtractor(f"no {what} extractor on this host: {name} not found on PATH")
    return tool


def _listing(region_dir: Path) -> list[dict]:
    # Symlinks are skipped: a rootfs link such as /etc/passwd would otherwise
    # read the host's file.
    return [{"path": str(p.relative_to(region_dir)), "size": p.stat().st_size,
             "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in sorted(region_dir.rglob("*"))
            if p.is_file() and not p.is_symlink()]


def _safe_target(region_dir: Path, name: str) -> Path:
    target = region_dir / name.lstrip("/")
    if not target.resolve().is_relative_to(region_dir.resolve()):
        raise ExtractError(f"file name {name!r} leaves the region directory")
    return target


def _write_new(work: Path, name: str, blob: bytes, findings: list[str]) -> None:
    path = _safe_target(work, name)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as f:
            f.write(blob)
    except OSError as exc:
        if exc.errno not in _BAD_PATH:
            raise
        findings.append(f"{name}: cannot be written here: {exc.strerror}")


def _write_rootfs(work: Path, name: str, entries: list, findings: list[str]) -> None:
    """Write one archive under work/name. Symlinks come last and are never
    followed, so no entry can be written through one to somewhere else."""
    root = work / name
    root.mkdir()
    links, special = [], 0
    for e in entries:
        parts = [p for p in e.name.split("/") if p not in ("", ".")]
        if not parts:
            continue
        if ".." in parts:
            findings.append(f"{name}: entry {e.name!r} leaves the archive: skipped")
        elif e.kind == "special":
            special += 1
        elif e.kind == "symlink":
            links.append((parts, e.data))
        elif e.kind == "file":
            _write_new(work, "/".join([name, *parts]), e.data, findings)
        else:
            try:
                root.joinpath(*parts).mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                if exc.errno not in _BAD_PATH:
                    raise
                findings.append(f"{name}/{'/'.join(parts)}: cannot be created: {exc.strerror}")
    for parts, target in links:
        path = root.joinpath(*parts)
        try:
            if not path.parent.resolve().is_relative_to(root.resolve()):
                raise OSError(errno.ENOTDIR, "its directory is a link out of the archive")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(os.fsdecode(target.split(b"\0", 1)[0]))
        except (OSError, RuntimeError) as exc:
            findings.append(f"{name}/{'/'.join(parts)}: link not created: {exc}")
    if special:
        findings.append(f"{name}: {special} device nodes or other special files not created")


def _boot_files(work: Path, name: str) -> list[dict]:
    """The boot files present, with a link's target as the archive states it."""
    out = []
    for f in BOOT_FILES:
        p = work / name / f
        if p.is_symlink():
            out.append({"path": f"{name}/{f}", "link_to": os.readlink(p)})
        elif p.is_file():
            out.append({"path": f"{name}/{f}", "size": p.stat().st_size})
    return out


def _open_up(root: Path) -> None:
    """Give the worker access to a tree unpacked with the firmware's modes."""
    for d, dirs, names in os.walk(root):               # top down, links not followed
        for name in dirs + names:
            p = Path(d, name)
            mode = p.lstat().st_mode
            if stat.S_ISDIR(mode):
                p.chmod(0o700)
            elif stat.S_ISREG(mode):
                p.chmod(0o600)


def _remove(path: Path) -> None:
    """Delete this worker's own output."""
    if path.is_dir():
        _open_up(path)
        shutil.rmtree(path)


_RECORD_KEYS = {"region_id", "offset", "size", "extract_version", "extractor",
                "extractor_version", "findings", "total_bytes", "file_count", "tree"}


def read_record(path: Path) -> dict | None:
    """A finished extraction's record, or None when it is missing or damaged."""
    d = read_json(path)
    return d if d is not None and _RECORD_KEYS <= d.keys() else None


def extract_region(sess, region: dict, caps: list[ToolInfo],
                   store_max_bytes: int) -> dict:
    with _LOCK:
        try:
            return _extract(sess, region, caps, store_max_bytes)
        except OSError as exc:
            raise ExtractError(f"cannot write the extraction: {exc.strerror}") from exc


def _extract(sess, region: dict, caps: list[ToolInfo], store_max_bytes: int) -> dict:
    rid = region["region_id"]
    region_dir = sess.store_dir / "extracted" / rid
    record = sess.store_dir / META_DIR / f"{rid}.json"
    # A region id does not state its range: a corrected layout can move it.
    identity = {"offset": region["offset"], "size": region["size"],
                "extract_version": EXTRACT_VERSION}
    known = read_record(record)
    if known is not None and region_dir.is_dir() and \
            all(known.get(k) == v for k, v in identity.items()):
        return {**known, "reused": True}
    image = sess.read_image()
    window = image[region["offset"]: region["offset"] + region["size"]]
    # Work in a directory of its own and move it into place when complete, so
    # an extraction that was killed leaves nothing that looks like a result.
    partial_root = sess.store_dir / "partial"
    record.unlink(missing_ok=True)
    _remove(region_dir)
    _remove(partial_root)
    work = partial_root / rid
    budget = store_max_bytes - sess.scratch_bytes()
    if budget <= 0:
        raise _quota(0)
    name, off = resolve_format(region, window)
    outputs: list[tuple[str, bytes]] = []
    findings: list[str] = []
    argv_for = None
    kernel = False                              # the last output may embed a root filesystem

    if name == "lzma-alone":
        outputs.append(("payload.bin", _lzma(window, budget)))
        kernel = True
        extractor, version = "stdlib-lzma FORMAT_ALONE", STDLIB_VERSION
    elif name == "uimage":
        if not uimage.hdr_crc_ok(window, off):
            raise ExtractError("uImage header CRC mismatch: its size field cannot be trusted")
        h = uimage.parse(window, off)
        body = off + uimage.HDR_LEN
        payload = window[body: body + h.data_size]
        if len(payload) < h.data_size:
            findings.append(f"payload truncated: {len(payload)} of {h.data_size} B are present")
        elif not uimage.data_crc_ok(window, off):
            findings.append("uImage data CRC mismatch: the payload is damaged")
        outputs.append(("payload-raw.bin", payload))
        kernel = True
        extractor, version = "stdlib-uimage-unwrap", STDLIB_VERSION
        if payload[:1] == b"\x5d":
            try:
                outputs.append(("payload-lzma.bin", _lzma(payload, budget)))
                extractor = "stdlib-uimage-unwrap + stdlib-lzma"
            except QuotaExceeded:
                raise
            except ExtractError as exc:
                findings.append(f"payload not decompressed: {exc}")
    elif name == "gzip":
        outputs.append(("decompressed.bin", _inflate(
            zlib.decompressobj(16 + zlib.MAX_WBITS), window, budget)))
        kernel = True
        extractor, version = "stdlib-zlib", STDLIB_VERSION
    elif name == "erase-run":
        outputs.append(("region.bin", window))
        extractor, version = "byte-copy", STDLIB_VERSION
    elif name in ("jffs2", "jffs2-node"):
        try:
            outputs, findings = jffs2.read_files(window, 0, len(window), budget)
        except jffs2.OverBudget:
            raise _quota(budget) from None
        except jffs2.MixedFilesystems as exc:
            raise ExtractError(
                f"this range holds more than one filesystem ({exc}). Load the image with "
                "layout_path and extract each partition") from None
        if region["kind"] != "partition":
            findings.insert(0, "the end of this filesystem is inferred: an adjacent JFFS2 "
                               "partition would be read as part of it. Load with "
                               "layout_path to extract by partition")
        extractor, version = JFFS2_READER, STDLIB_VERSION
    elif name == "7z":
        tool = _tool(caps, "7z", "7z")
        extractor, version = "7z", tool.version
        argv_for = lambda src: [tool.path, "x", "-y", f"-o{work}", str(src)]
    elif name == "squashfs":
        tool = _tool(caps, "unsquashfs", "squashfs")
        extractor, version = "unsquashfs", tool.version
        argv_for = lambda src: [tool.path, "-no-xattrs", "-dest",
                                str(work / "squashfs-root"), str(src)]
    else:
        raise NoExtractor(f"no extractor for region type {name!r}")

    # Checked before anything is written. An external tool's output is measured
    # while it runs and again afterwards.
    if sum(len(b) for _, b in outputs) > budget or (argv_for and len(window) > budget):
        raise _quota(budget)
    archives = nested.find(outputs[-1][1], budget - sum(len(b) for _, b in outputs)) \
        if kernel else []
    embedded: list[dict] = []
    try:
        work.mkdir(parents=True)
        for out_name, blob in outputs:
            _write_new(work, out_name, blob, findings)
        for a in archives:
            where = f"{a.format} cpio archive at 0x{a.offset:x} in {outputs[-1][0]}"
            row = {"file": outputs[-1][0], "offset": a.offset, "format": a.format,
                   "packed_size": a.size, "entries": len(a.entries), "path": None,
                   "boot_files": []}
            if a.problem:
                findings.append(f"{where}: {'incomplete' if a.entries else 'not unpacked'}: "
                                f"{a.problem}")
            if a.entries:
                n = sum(e["path"] is not None for e in embedded)
                sub = f"{ROOTFS_DIR}-{n + 1}" if n else ROOTFS_DIR
                _write_rootfs(work, sub, a.entries, findings)
                row.update(path=f"{rid}/{sub}", boot_files=[
                    {**b, "path": f"{rid}/{b['path']}"} for b in _boot_files(work, sub)])
            embedded.append(row)
        if argv_for:
            src = partial_root / f"{rid}.window"
            src.write_bytes(window)
            findings += [line.replace(f"{work}/", "")
                         for line in _external(argv_for(src), extractor, work, budget) or []]
            _open_up(work)
        files_out = _listing(work)
        total = sum(f["size"] for f in files_out)
        if total > budget:
            raise _quota(budget)
        region_dir.parent.mkdir(exist_ok=True)
        work.rename(region_dir)
    finally:
        _remove(partial_root)
    meta = {"region_id": rid, **identity, "extractor": extractor,
            "extractor_version": version, "reused": False, "findings": findings,
            "total_bytes": total, "file_count": len(files_out), "tree": files_out,
            "embedded_rootfs": embedded,
            "region_sha256": hashlib.sha256(window).hexdigest()}
    record.parent.mkdir(exist_ok=True)
    write_json(record, meta)                    # last: marks the extraction complete
    return meta
