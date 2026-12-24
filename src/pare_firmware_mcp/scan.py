"""Deterministic core segmentation (spec §3 source 2).

Two views of the same bytes: 0xFF erase runs (SPI NOR erased state) and a
Shannon entropy profile. Both are pure functions over a buffer; the map
driver is added in Task 7.
"""
from __future__ import annotations

import json
import math
import re
import resource
import subprocess
import sys
from collections import Counter
from pathlib import Path

from pare_firmware_mcp import limits
from pare_firmware_mcp.carve import CarveMap, Region, make_region
from pare_firmware_mcp.formats import jffs2, lzmaalone, magic, squashfs, uimage

# Raise this whenever scan_bytes can give a different map for the same bytes:
# maps cached by an older version are then rebuilt.
SCAN_VERSION = 2
ERASE_RUN_MIN = 0x10000      # the spike-confirmed erase size on this target
_NOT_FF = re.compile(rb"[^\xff]")


def find_ff_runs(data: bytes, min_len: int = ERASE_RUN_MIN) -> list[tuple[int, int]]:
    runs: list[tuple[int, int]] = []
    needle = b"\xff" * min_len
    i = data.find(needle)
    while i != -1:
        m = _NOT_FF.search(data, i + min_len)
        end = m.start() if m else len(data)
        runs.append((i, end - i))
        i = data.find(needle, end)
    return runs


def entropy_profile(data: bytes, block: int = 4096) -> list[dict]:
    out: list[dict] = []
    n = len(data)
    for off in range(0, n, block):
        chunk = data[off:off + block]
        counts = Counter(chunk)
        h = 0.0
        ln = len(chunk)
        for c in counts.values():
            p = c / ln
            h -= p * math.log2(p)
        out.append({"offset": off, "size": ln, "entropy": round(h, 4)})
    return out


def entropy_peaks(profile: list[dict], *, threshold: float = 7.5,
                  max_peaks: int = 50) -> list[dict]:
    peaks = [p for p in profile if p["entropy"] >= threshold]
    peaks.sort(key=lambda p: -p["entropy"])
    return peaks[:max_peaks]


class ScanError(Exception):
    pass


def _truncated(name: str, size: int, what: str, kind: str = "container") -> dict:
    """A structure the image ends inside. Its contents were not verified, so
    only its header is claimed."""
    return dict(size=size, kind=kind, name=f"{name}-truncated", confidence="low",
                evidence=[f"{what} runs past the image end (truncated)"])


def _uimage(data: bytes, off: int) -> dict | None:
    if len(data) - off < uimage.HDR_LEN:
        return _truncated("uimage", len(data) - off, "uImage header", "header")
    h = uimage.parse(data, off)
    if h is None:
        return None
    hdr_ok = uimage.hdr_crc_ok(data, off)
    dcrc = uimage.data_crc_ok(data, off)
    ev = [f"name={h.name!r} load=0x{h.load:x} entry=0x{h.entry:x}"]
    if not hdr_ok:
        ev.insert(0, "uImage hdr CRC mismatch")
    if dcrc is None:
        ev.insert(0, f"uImage declared data {h.data_size} B runs past end (truncated)")
    elif not dcrc:
        ev.insert(0, f"uImage data CRC mismatch (declared {h.data_crc:#010x})")
    if hdr_ok and dcrc:
        ev.insert(0, f"uImage hdr CRC ok; data CRC ok ({h.data_size} B)")
    # A size from a header whose own CRC fails is not a fact: claim the header only.
    size = uimage.HDR_LEN + (h.data_size if hdr_ok else 0)
    return dict(size=size, kind="header", name="uimage",
                confidence="high" if hdr_ok and dcrc else "low", evidence=ev)


def _lzma(data: bytes, off: int) -> dict | None:
    info = lzmaalone.parse(data, off)
    if info == "truncated":
        return _truncated("lzma-alone", 13, "LZMA-alone stream")
    if not isinstance(info, lzmaalone.AloneInfo):
        return None
    return dict(size=info.consumed, kind="container", name="lzma-alone",
                confidence="high",
                evidence=[f"LZMA-alone props 5d dict {info.dict_size:#x} "
                          f"uncompressed {info.uncompressed_size} "
                          f"consumed {info.consumed} B"])


def _gzip(data: bytes, off: int) -> dict | None:
    size = magic.gzip_extent(data, off)
    if size is None:
        return None
    if size == "truncated":
        return _truncated("gzip", 10, "gzip member")
    return dict(size=size, kind="container", name="gzip", confidence="high",
                evidence=[f"gzip member of {size} B decodes to its trailer"])


def _7z(data: bytes, off: int) -> dict | None:
    if len(data) - off < 32:
        return _truncated("7z", len(data) - off, "7z start header")
    size = magic.seven_zip_extent(data, off)
    if size is None:
        return dict(size=6, kind="container", name="7z", confidence="low",
                    evidence=["7z magic; start header CRC mismatch"])
    if off + size > len(data):
        return _truncated("7z", 32, f"7z archive of {size} B")
    return dict(size=size, kind="container", name="7z", confidence="inferred",
                evidence=[f"7z start header CRC ok; archive is {size} B"])


def _squashfs(data: bytes, off: int) -> dict | None:
    verdict, sb = squashfs.parse(data, off)
    if verdict == "present":
        return dict(size=sb.bytes_used, kind="filesystem", name="squashfs",
                    confidence="inferred",
                    evidence=[f"squashfs superblock: {sb.inode_count} inodes, "
                              f"block {sb.block_size}, {sb.compression}, "
                              f"{sb.bytes_used} B"])
    if verdict == "truncated":
        return dict(size=squashfs.SB_SIZE, kind="filesystem",
                    name="squashfs-truncated", confidence="low",
                    evidence=[f"squashfs superblock truncated at 0x{off:x}, or "
                              "its bytes_used runs past the image end"])
    return None


def _jffs2(data: bytes, off: int) -> dict | None:
    nodes = jffs2.walk_nodes(data, off, len(data))
    if not nodes:
        return None
    bad = [x for x in nodes if not x.hdr_crc_ok]
    ev = [f"JFFS2 chain of {len(nodes)} nodes, "
          f"{sum(x.obsolete for x in nodes)} obsolete"]
    ev += [f"node at 0x{x.offset:x} hdr_crc mismatch" for x in bad[:5]]
    erase = jffs2.erase_size_evidence(nodes)
    if erase:
        ev.append(f"erase size {erase:#x} (cleanmarker spacing); adjacent JFFS2 "
                  "partitions read as one region without layout evidence")
    return dict(size=jffs2.extent(data, nodes, len(data)), kind="filesystem",
                name="jffs2" if len(nodes) >= 3 else "jffs2-node",
                confidence="low" if bad else "inferred", evidence=ev)


_PROBES = ((magic.MAGICS["uimage"], _uimage), (b"\x5d\x00\x00", _lzma),
           (magic.MAGICS["gzip"], _gzip), (magic.MAGICS["7z"], _7z),
           (magic.MAGICS["squashfs"], _squashfs), (magic.MAGICS["jffs2"], _jffs2))


def scan_bytes(data: bytes) -> CarveMap:
    """Deterministic scan: erase runs plus magic dispatch. Every region names
    the evidence that produced it; confidence never reaches 'high' without a
    verified stream or CRC."""
    n = len(data)
    regions: list[Region] = [
        make_region(offset=off, size=size, kind="padding", name="erase-run",
                    confidence="high", provenance="inference",
                    evidence=(f"0xFF run {size} B at 0x{off:x}",), image_size=n)
        for off, size in find_ff_runs(data)]
    for needle, probe in _PROBES:
        off = data.find(needle)
        while off != -1:
            hit = probe(data, off)
            step = 1
            if hit is not None:
                hit["size"] = min(hit["size"], n - off)
                hit["evidence"] = tuple(hit["evidence"])
                regions.append(make_region(offset=off, provenance="inference",
                                           image_size=n, **hit))
                if probe is _jffs2:
                    step = hit["size"]         # its inner nodes are not new regions
            off = data.find(needle, off + step)
    return CarveMap(n, regions)


def scan_image(path: Path) -> tuple[CarveMap, list[dict]]:
    data = Path(path).read_bytes()
    return scan_bytes(data), entropy_profile(data)


def scan_in_child(path: Path) -> dict:
    """scan_image in a child process, as a dict ready to cache. A crafted image
    can make the probes decompress or CRC the same bytes many thousands of
    times, so the scan has a time and a memory limit."""
    try:
        r = subprocess.run([sys.executable, "-I", "-m", "pare_firmware_mcp.scan"],
                           input=json.dumps({"path": str(path), "memory": limits.SCAN_MEMORY}),
                           capture_output=True, text=True, timeout=limits.SCAN_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise ScanError(f"scan of {path} did not finish in {limits.SCAN_TIMEOUT} s: "
                        "no map was made") from None
    if r.returncode != 0:
        raise ScanError(f"scan failed (exit {r.returncode}), no map was made: "
                        f"{r.stderr.strip()[-300:]}")
    return {**json.loads(r.stdout), "scan_version": SCAN_VERSION}


if __name__ == "__main__":
    request = json.load(sys.stdin)
    resource.setrlimit(resource.RLIMIT_AS, (request["memory"],) * 2)
    try:
        carve_map, profile = scan_image(Path(request["path"]))
        result = {**carve_map.to_dict(),
                  "entropy_peaks": entropy_peaks(profile, max_peaks=20)}
    except MemoryError:
        sys.exit(f"needs more than {request['memory'] >> 20} MiB of memory")
    json.dump(result, sys.stdout)
