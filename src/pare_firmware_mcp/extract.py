# src/pare_firmware_mcp/extract.py
"""Per-region extraction with dispatch the map justifies, idempotency, and a
quota wall. A region type with no available extractor gets a NAMED refusal,
never a silent carve (spec §4 rule 2)."""
from __future__ import annotations

import hashlib, json, lzma, shutil, subprocess, sys, zlib
from pathlib import Path

from pare_firmware_mcp.formats import jffs2, uimage
from pare_firmware_mcp.probe import ToolInfo

META = "extract.json"
STDLIB_VERSION = f"python {sys.version.split()[0]}"
JFFS2_READER = "pare-firmware-mcp own JFFS2 reader"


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


def _external(argv: list[str], tool: str) -> None:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=120,
                           stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise ExtractError(f"{tool} timed out after 120 s") from None
    if r.returncode != 0:
        raise ExtractError(f"{tool} exit {r.returncode}: {r.stderr.strip()[-300:]}")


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
            if p.is_file() and not p.is_symlink() and p != region_dir / META]


def _safe_target(region_dir: Path, name: str) -> Path:
    target = region_dir / name.lstrip("/")
    if not target.resolve().is_relative_to(region_dir.resolve()):
        raise ExtractError(f"file name {name!r} leaves the region directory")
    return target


def extract_region(sess, region: dict, caps: list[ToolInfo],
                   store_max_bytes: int) -> dict:
    region_dir = sess.store_dir / "extracted" / region["region_id"]
    meta_path = region_dir / META
    if meta_path.is_file():
        return {**json.loads(meta_path.read_text()), "reused": True}
    image = sess.read_image()
    window = image[region["offset"]: region["offset"] + region["size"]]
    budget = store_max_bytes - sess.scratch_bytes()
    if budget <= 0:
        raise _quota(0)
    name, off = resolve_format(region, window)
    outputs: dict[str, bytes] = {}
    findings: list[str] = []
    argv_for = None

    if name == "lzma-alone":
        outputs["payload.bin"] = _lzma(window, budget)
        extractor, version = "stdlib-lzma FORMAT_ALONE", STDLIB_VERSION
    elif name == "uimage":
        h = uimage.parse(window, off)
        body = off + uimage.HDR_LEN
        payload = window[body: body + h.data_size]
        outputs["payload-raw.bin"] = payload
        extractor, version = "stdlib-uimage-unwrap", STDLIB_VERSION
        if payload[:1] == b"\x5d":
            outputs["payload-lzma.bin"] = _lzma(payload, budget)
            extractor = "stdlib-uimage-unwrap + stdlib-lzma"
    elif name == "gzip":
        outputs["decompressed.bin"] = _inflate(
            zlib.decompressobj(16 + zlib.MAX_WBITS), window, budget)
        extractor, version = "stdlib-zlib", STDLIB_VERSION
    elif name == "erase-run":
        outputs["region.bin"] = window
        extractor, version = "byte-copy", STDLIB_VERSION
    elif name in ("jffs2", "jffs2-node"):
        files, findings = jffs2.read_files(window, 0, len(window))
        outputs = dict(files)
        extractor, version = JFFS2_READER, STDLIB_VERSION
    elif name == "7z":
        tool = _tool(caps, "7z", "7z")
        extractor, version = "7z", tool.version
        argv_for = lambda src: [tool.path, "x", "-y", f"-o{region_dir}", str(src)]
    elif name == "squashfs":
        tool = _tool(caps, "unsquashfs", "squashfs")
        extractor, version = "unsquashfs", tool.version
        argv_for = lambda src: [tool.path, "-no-xattrs", "-dest",
                                str(region_dir / "squashfs-root"), str(src)]
    else:
        raise NoExtractor(f"no extractor for region type {name!r}")

    # Checked before anything is written. An external tool's output size is not
    # known until it has run, so that path is checked again afterwards.
    if sum(map(len, outputs.values())) > budget or (argv_for and len(window) > budget):
        raise _quota(budget)
    targets = {_safe_target(region_dir, n): b for n, b in outputs.items()}
    region_dir.mkdir(parents=True, exist_ok=True)
    try:
        for path, blob in targets.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(blob)
        if argv_for:
            src = sess.store_dir / f"{region['region_id']}.window"
            src.write_bytes(window)
            try:
                _external(argv_for(src), extractor)
            finally:
                src.unlink()
        files_out = _listing(region_dir)
        total = sum(f["size"] for f in files_out)
        if total > budget:
            raise _quota(budget)
    except BaseException:
        shutil.rmtree(region_dir, ignore_errors=True)     # only this region's own output
        raise
    meta = {"region_id": region["region_id"], "extractor": extractor,
            "extractor_version": version, "reused": False, "findings": findings,
            "total_bytes": total, "file_count": len(files_out), "tree": files_out,
            "region_sha256": hashlib.sha256(window).hexdigest()}
    meta_path.write_text(json.dumps(meta))     # last: the idempotency marker
    return meta
