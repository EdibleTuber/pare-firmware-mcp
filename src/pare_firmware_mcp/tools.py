"""Handlers: one function per contract tool, by contract name.

server.py getattr-matches these names. Every handler returns a JSON string;
_ok carries a summary line plus structured fields, _err carries a NAMED
refusal (the spec's refusals are always named: mismatch, not found, refused).
Disk work is real I/O over 32 MB buffers: run it off the event loop with
asyncio.to_thread when a call is more than a dict lookup.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from dataclasses import asdict
from pathlib import Path

from pare_worker_kit import (
    ArtifactPathError, ArtifactWriteError, artifact_path, open_artifact,
)

from pare_firmware_mcp import extract as extract_mod
from pare_firmware_mcp import layout, limits, plans, probe, query, repack, scan
from pare_firmware_mcp.carve import CarveMap, RegionOutOfRange
from pare_firmware_mcp.config import load_config
from pare_firmware_mcp.formats import lzo
from pare_firmware_mcp.session import (
    ImageSession, SessionError, SessionStore, read_json, write_json,
)

STORE = SessionStore.from_config()
ARTIFACT_ROOT = load_config().artifact_root
SESSIONS: dict[str, ImageSession] = {}
CACHE_NAME = "carve.json"
LAYOUT_NAME = "layout.json"


def _ok(summary: str, **kw) -> str:
    return json.dumps({"summary": summary, **kw})


def _err(message: str) -> str:
    return json.dumps({"summary": message, "error": message})


def _read_layout(layout_path: str, image_path: str) -> layout.LayoutEvidence:
    p, image = Path(layout_path), Path(image_path)
    with p.open("rb") as f:
        raw = f.read(limits.MAX_LAYOUT_BYTES + 1)
    if len(raw) > limits.MAX_LAYOUT_BYTES:
        raise SessionError(f"layout file {p} is over the {limits.MAX_LAYOUT_BYTES} B limit: pass "
                           "only the part of the log that holds the partition table")
    text = raw.decode("utf-8", "replace")
    return layout.parse_console_layout(text, image.stat().st_size if image.is_file() else None)


def _known_layout(path: Path) -> tuple[layout.LayoutEvidence, list[dict]] | None:
    """The stored layout and its disagreements, or None when missing or damaged."""
    d = read_json(path) or {}
    try:
        parts = tuple(layout.ConsolePartition(**p) for p in d["partitions"])
        return layout.LayoutEvidence(parts, d["declared_count"], d["source"],
                                     d["device"]), list(d["disagreements"])
    except (KeyError, TypeError):
        return None


def _cached_map(sess: ImageSession) -> dict | None:
    """The stored map, or None when it is missing, damaged, or from another
    version of the scanner."""
    d = read_json(sess.store_dir / CACHE_NAME)
    try:
        fresh = json.loads(json.dumps(CarveMap.from_dict(d).to_dict()))
        ok = (d["image_size"] == sess.size and d["scan_version"] == scan.SCAN_VERSION
              and isinstance(d["entropy_peaks"], list)
              and all(d[k] == v for k, v in fresh.items()))
    except (KeyError, TypeError, RegionOutOfRange):
        return None
    return d if ok else None


def _capped(d: dict, key: str, cap: int) -> dict:
    """d with its list at key cut to cap, and key_remaining saying by how much."""
    return {**d, key: d[key][:cap], f"{key}_remaining": max(0, len(d[key]) - cap)}


def _coverage(data: dict, cap: int) -> dict:
    return _capped(_capped(data["coverage"], "gaps", cap), "overlaps", cap)


def _map(sess: ImageSession) -> dict:
    data = _cached_map(sess)
    if data is None:
        raise SessionError("no usable carve map for this session: call load first")
    return data


def _find(image_path: str, layout_path: str | None) -> tuple[str, str | None]:
    """Both paths with ~ expanded, or one refusal naming every missing file."""
    found, missing = [], []
    for what, given in (("image", image_path), ("layout", layout_path)):
        p = os.path.expanduser(given) if given else None
        found.append(p)
        if p and not os.path.isfile(p):
            hint = "" if os.path.isabs(p) else \
                f" ({given!r} is a relative path: give the full path)"
            missing.append(f"no such {what} file: {os.path.abspath(p)}{hint}")
    if missing:
        raise SessionError("; ".join(missing))
    return found[0] or image_path, found[1]


def _load_compute(image_path: str, layout_path: str | None,
                  expected_sha256: str | None) -> dict:
    image_path, layout_path = _find(image_path, layout_path)
    evidence = _read_layout(layout_path, image_path) if layout_path else None
    sess = STORE.open(image_path, expected_sha256=expected_sha256)
    SESSIONS[sess.session_id] = sess
    cache = sess.store_dir / CACHE_NAME
    layout_cache = sess.store_dir / LAYOUT_NAME
    data = _cached_map(sess)
    used_cache = data is not None
    if not used_cache:
        data = scan.scan_in_child(sess.image_path)
        if evidence is None and (stored := _known_layout(layout_cache)):
            evidence = stored[0]
    if evidence is not None:
        m, found = layout.merge_carve_with_console(CarveMap.from_dict(data), evidence)
        data.update(m.to_dict())
        write_json(layout_cache, {**asdict(evidence), "disagreements": found})
    if evidence is not None or not used_cache:
        write_json(cache, data)
    known, found = _known_layout(layout_cache) or (None, [])
    cap = limits.DEFAULT_MAX_REGIONS
    out = {"session": sess.session_id, "sha256": sess.sha256, "size": sess.size,
           "image_path": str(sess.image_path), "regions": data["regions"][:cap],
           "limit_applied": cap, "remaining": max(0, len(data["regions"]) - cap),
           "coverage": _coverage(data, cap), "entropy_peaks": data["entropy_peaks"],
           "layout": _capped(asdict(known), "partitions", cap) if known else None,
           "disagreements": found, "map_source": "cache" if used_cache else "scan",
           "scratch_bytes": sess.scratch_bytes()}
    return _capped(out, "disagreements", cap)


async def load(image_path: str, layout_path: str | None = None,
               expected_sha256: str | None = None) -> str:
    try:
        d = await asyncio.to_thread(_load_compute, image_path, layout_path, expected_sha256)
    except (SessionError, scan.ScanError, layout.NotAPartitionTable) as exc:
        return _err(str(exc))
    return _ok(f"loaded {d['size']} B image, identity {d['sha256'][:16]}…", **d)


def _session(session_id: str) -> ImageSession:
    """The live session, or one rebuilt from the store. Raises SessionError."""
    if session_id not in SESSIONS:
        SESSIONS[session_id] = STORE.get(session_id)
    return SESSIONS[session_id]


def _lzo_info() -> probe.ToolInfo:
    try:
        return probe.ToolInfo("liblzo2", lzo.LIBRARY, lzo.version(), None)
    except lzo.LzoUnavailable as exc:
        return probe.ToolInfo("liblzo2", None, None, str(exc))


def _status_compute(session_id: str) -> dict:
    sess = _session(session_id)
    d = _cached_map(sess)
    records = [m for p in sorted(sess.store_dir.glob(f"{extract_mod.META_DIR}/*.json"))
               if (m := extract_mod.read_record(p)) is not None]
    cap = limits.DEFAULT_MAX_REGIONS
    return _capped({
        "session": sess.session_id, "sha256": sess.sha256, "map_cached": d is not None,
        "region_count": len(d["regions"]) if d else 0,
        "coverage": _coverage(d, cap) if d else None,
        "scratch_bytes": sess.scratch_bytes(), "scratch_limit": STORE.max_bytes,
        "extracted": [{"region_id": m["region_id"], "extractor": m["extractor"],
                       "extractor_version": m["extractor_version"],
                       "total_bytes": m["total_bytes"], "path": m["region_id"]}
                      for m in records],
        "artifact_root": ARTIFACT_ROOT,
        "capabilities": [vars(t) for t in [*probe.probe(), _lzo_info()]]}, "extracted", cap)


async def status(session: str) -> str:
    try:
        d = await asyncio.to_thread(_status_compute, session)
    except SessionError as exc:
        return _err(str(exc))
    return _ok("session state", **d)


async def regions(session: str, region_id: str | None = None,
                  kind: str | None = None,
                  max_regions: int | None = None) -> str:
    try:
        sess = _session(session)
        if region_id is not None:
            return _ok("one region", region=_region(sess, region_id))
        d = _map(sess)
    except SessionError as exc:
        return _err(str(exc))
    rs = [r for r in d["regions"] if kind is None or r["kind"] == kind]
    cap = query.clamp(max_regions, limits.DEFAULT_MAX_REGIONS, limits.MAX_REGIONS)
    return _ok(f"{len(rs)} regions", regions=rs[:cap], limit_applied=cap,
               remaining=max(0, len(rs) - cap), coverage=_coverage(d, cap))


def _region(sess: ImageSession, region_id: str) -> dict:
    for r in _map(sess)["regions"]:
        if r["region_id"] == region_id:
            return r
    raise SessionError(f"no region {region_id!r} in this session's map")


def _extract_compute(session_id: str, region_id: str) -> dict:
    sess = _session(session_id)
    region = _region(sess, region_id)
    if region["name"] in ("jffs2", "jffs2-node") and region["kind"] != "partition":
        start, end = region["offset"], region["offset"] + region["size"]
        inside = [p for p in _map(sess)["regions"] if p["kind"] == "partition"
                  and p["offset"] < end and p["offset"] + p["size"] > start]
        if any(start < edge < end for p in inside
               for edge in (p["offset"], p["offset"] + p["size"])):
            names = ", ".join(f"{p['name']} ({p['region_id']})" for p in inside[:20])
            raise SessionError(f"region {region_id} crosses a partition boundary and may hold "
                               f"more than one filesystem: extract {names} instead")
    return extract_mod.extract_region(sess, region, probe.probe(), STORE.max_bytes)


async def extract(session: str, region_id: str) -> str:
    try:
        meta = await asyncio.to_thread(_extract_compute, session, region_id)
    except (SessionError, extract_mod.ExtractError) as exc:
        return _err(str(exc))
    cap = limits.EXTRACT_TREE_ENTRIES
    # The record's paths are relative to the region; the other tools take them
    # with the region id in front.
    listed = [{**f, "path": f"{region_id}/{f['path']}"} for f in meta["tree"][:cap]]
    found = "".join(
        f". Root filesystem embedded in {e['file']} at 0x{e['offset']:x} ({e['format']}), "
        + (f"{e['entries']} entries, unpacked to {e['path']}" if e["path"]
           else "NOT unpacked, see findings")
        for e in meta["embedded_rootfs"][:5])
    return _ok(f"extracted region {region_id}: {meta['file_count']} files, "
               f"{meta['total_bytes']} B, {len(meta['findings'])} findings, "
               f"reused={meta['reused']}{found}",
               **{**_capped(meta, "findings", limits.DEFAULT_MAX_ENTRIES), "tree": listed,
                  "limit_applied": cap, "remaining": max(0, len(meta["tree"]) - cap)})


def _inside(base: Path, path: str) -> Path:
    """path under base, or a named refusal. Resolving also refuses a symlink in
    an extracted rootfs that points at the host."""
    p = (base / path.lstrip("/")).resolve()
    if not p.is_relative_to(base.resolve()):
        raise SessionError(f"path {path!r} is outside the extracted tree")
    return p


def _not_found(what: str, base: Path, path: str, *, files: bool = True,
               dirs: bool = False) -> SessionError:
    """A refusal naming the extracted paths that end with the one given. They are
    only suggested: the same name can exist in more than one region."""
    parts = tuple(p for p in path.split("/") if p not in ("", "."))
    close = [str(rel) for p in sorted(base.rglob("*"))
             if parts and not p.is_symlink() and (files and p.is_file() or dirs and p.is_dir())
             and (rel := p.relative_to(base)).parts[-len(parts):] == parts]
    if not close:
        return SessionError(f"{what} at {path}: call tree without a path to list what "
                            "was extracted")
    more = f" ({len(close) - 5} more match)" if len(close) > 5 else ""
    return SessionError(f"{what} at {path}. Did you mean {' or '.join(close[:5])}?{more}")


def _tree_compute(session_id: str, path: str | None, depth: int | None,
                  max_entries: int | None) -> dict:
    base = (_session(session_id).store_dir / "extracted").resolve()
    root = _inside(base, path) if path else base
    if not root.is_dir():
        if not path or root == base:
            raise SessionError("nothing extracted at /")
        raise _not_found("nothing extracted", base, path, files=False, dirs=True)
    cap = max(1, min(max_entries or limits.DEFAULT_MAX_ENTRIES, limits.MAX_ENTRIES))
    maxdepth = max(1, depth or 4)
    entries, total, deeper = [], 0, 0
    for p in sorted(root.rglob("*")):
        if len(p.relative_to(root).parts) > maxdepth:
            deeper += 1
            continue
        total += 1
        if len(entries) < cap:
            kind = "symlink" if p.is_symlink() else "dir" if p.is_dir() else "file"
            entries.append({"path": str(p.relative_to(base)), "kind": kind,
                            "size": p.lstat().st_size,
                            **({"link_to": os.readlink(p)} if p.is_symlink() else {})})
    return {"entries": entries, "limit_applied": cap, "remaining": total - len(entries),
            "depth_applied": maxdepth, "below_depth": deeper}


async def tree(session: str, path: str | None = None,
               depth: int | None = None, max_entries: int | None = None) -> str:
    try:
        d = await asyncio.to_thread(_tree_compute, session, path, depth, max_entries)
    except SessionError as exc:
        return _err(str(exc))
    return _ok(f"extracted tree, {d['below_depth']} entries below depth "
               f"{d['depth_applied']} not listed", **d)


def _extracted(session_id: str) -> Path:
    return (_session(session_id).store_dir / "extracted").resolve()


def _file(base: Path, path: str, *, dirs: bool = False) -> Path:
    """The file at path, or a refusal. dirs: the caller also takes directories."""
    p = _inside(base, path)
    if not p.is_file():
        raise _not_found("no extracted file", base, path, dirs=dirs)
    return p


def _grep_compute(session_id: str, pattern: str, **options) -> dict:
    base = _extracted(session_id)
    d = query.grep_with_timeout(base, pattern, **options)
    # No hits in no files is not an answer about the image.
    if not d["files_searched"]:
        if options["glob"] is not None and query.files(base):
            raise SessionError(f"no extracted file matches glob {options['glob']!r}: "
                               "nothing was searched")
        raise SessionError("nothing extracted in this session, so nothing was searched: "
                           "grep reads extracted files only. Call extract first")
    return d


async def grep(session: str, pattern: str, glob: str | None = None,
               ignore_case: bool = False, max_hits: int | None = None) -> str:
    try:
        d = await asyncio.to_thread(_grep_compute, session, pattern,
                                    glob=glob, ignore_case=ignore_case, max_hits=max_hits)
    except (SessionError, query.QueryError) as exc:
        return _err(str(exc))
    return _ok(f"{len(d['hits']) + d['remaining']} hits in {d['files_searched']} files", **d)


async def read_file(session: str, path: str, from_line: int = 1,
                    max_bytes: int | None = None) -> str:
    try:
        target = await asyncio.to_thread(_file, _extracted(session), path)
        d = await asyncio.to_thread(query.read_file, target, from_line, max_bytes)
    except SessionError as exc:
        return _err(str(exc))
    return _ok(f"window of {path}", **d)


def _hash_compute(session_id: str, path: str | None, max_entries: int | None) -> dict:
    base = _extracted(session_id)
    cap = query.clamp(max_entries, limits.DEFAULT_MAX_ENTRIES, limits.MAX_ENTRIES)
    rows: list[dict] = []
    regions_found: list[dict] = []
    if path is None:
        sess = _session(session_id)
        image = memoryview(sess.read_image())
        regions_found = _map(sess)["regions"]
        rows = [{"path": f"region:{r['region_id']}", "size": r["size"],
                 "sha256": hashlib.sha256(
                     image[r["offset"]:r["offset"] + r["size"]]).hexdigest()}
                for r in regions_found[:cap]]
        found = query.files(base)
    else:
        target = _inside(base, path)
        found = query.files(base, target) if target.is_dir() else [_file(base, path, dirs=True)]
    rows += [query.hash_file(base, p) for p in found[:cap - len(rows)]]
    return {"entries": rows, "limit_applied": cap,
            "remaining": len(regions_found) + len(found) - len(rows)}


async def hash(session: str, path: str | None = None,
               max_entries: int | None = None) -> str:
    try:
        d = await asyncio.to_thread(_hash_compute, session, path, max_entries)
    except SessionError as exc:
        return _err(str(exc))
    return _ok(f"{len(d['entries'])} hashes", **d)


def _strings_compute(session_id: str, region_id: str | None, path: str | None,
                     offset: int, max_strings: int | None) -> dict:
    if (region_id is None) == (path is None):
        raise SessionError("strings needs exactly one of region_id or path")
    offset = max(0, offset)
    if path is not None:
        target = _file(_extracted(session_id), path)
        size = target.stat().st_size
        with target.open("rb") as f:
            f.seek(offset)
            data = f.read(limits.DEFAULT_WINDOW)
    else:
        sess = _session(session_id)
        r = _region(sess, region_id)
        size = r["size"]
        start = r["offset"] + min(offset, size)
        data = sess.read_image()[start:min(start + limits.DEFAULT_WINDOW,
                                           r["offset"] + size)]
    end = offset + len(data)
    return {**query.strings(data, base_offset=offset, max_strings=max_strings),
            "window": [offset, end], "size": size,
            "next_offset": end if end < size else None}


async def strings(session: str, region_id: str | None = None, path: str | None = None,
                  offset: int = 0, max_strings: int | None = None) -> str:
    try:
        d = await asyncio.to_thread(_strings_compute, session, region_id, path,
                                    offset, max_strings)
    except SessionError as exc:
        return _err(str(exc))
    return _ok(f"{len(d['strings'])} strings", **d)


def _entropy_compute(session_id: str, region_id: str | None,
                     max_blocks: int | None) -> dict:
    sess = _session(session_id)
    data, start = sess.read_image(), 0
    if region_id is not None:
        r = _region(sess, region_id)
        start = r["offset"]
        data = data[start:start + r["size"]]
    profile = scan.entropy_profile(data)
    cap = query.clamp(max_blocks, limits.DEFAULT_MAX_ENTRIES, limits.MAX_ENTRIES)
    return {"start": start, "blocks": profile[:cap],
            "peaks": scan.entropy_peaks(profile, max_peaks=20),
            "limit_applied": cap, "remaining": max(0, len(profile) - cap)}


async def entropy(session: str, region_id: str | None = None,
                  max_blocks: int | None = None) -> str:
    try:
        d = await asyncio.to_thread(_entropy_compute, session, region_id, max_blocks)
    except SessionError as exc:
        return _err(str(exc))
    return _ok("entropy in bits per byte; offsets count from start", **d)


def _versions_compute(session_id: str) -> dict:
    sess = _session(session_id)
    image = memoryview(sess.read_image())
    rows: list[dict] = []
    regions_found = _map(sess)["regions"]
    for r in regions_found:
        window = image[r["offset"]:r["offset"] + min(r["size"], limits.MAX_WINDOW)]
        rows += query.fingerprints(window, f"region:{r['region_id']}")
    base = _extracted(session_id)
    found = query.files(base)
    for p in found:
        rows += query.fingerprints(query.read_capped(p, limits.SCAN_FILE_CAP),
                                   f"extracted:{p.relative_to(base)}")
    cap = limits.DEFAULT_MAX_ENTRIES
    return {"versions": rows[:cap], "limit_applied": cap,
            "remaining": max(0, len(rows) - cap),
            "regions_searched": len(regions_found), "files_searched": len(found)}


async def versions(session: str) -> str:
    try:
        d = await asyncio.to_thread(_versions_compute, session)
    except SessionError as exc:
        return _err(str(exc))
    return _ok(f"{len(d['versions'])} version strings in {d['regions_searched']} regions "
               f"and {d['files_searched']} extracted files", **d)


def _slot_window(sess: ImageSession, region_id: str) -> tuple[dict, bytes]:
    """The partition and its bytes. A slot's end is only known from the
    device's own partition table, so other regions are refused."""
    region = _region(sess, region_id)
    if region["kind"] != "partition":
        parts = [r for r in _map(sess)["regions"] if r["kind"] == "partition"]
        if not parts:
            raise SessionError("no partitions are known for this image: call load again with "
                               "layout_path, a console log holding the partition table")
        around = [r for r in parts if r["offset"] <= region["offset"]
                  and region["offset"] + region["size"] <= r["offset"] + r["size"]]
        hint = ""
        if around:
            p = min(around, key=lambda r: r["size"])
            hint = f": use {p['name']} ({p['region_id']}), which holds it"
        raise SessionError(f"region {region_id} is not a partition{hint}")
    return region, sess.read_image()[region["offset"]:region["offset"] + region["size"]]


def _plan_compute(session_id: str, region_id: str, raw: list[dict]) -> dict:
    if not raw:
        raise SessionError("give at least one edit")
    sess = _session(session_id)
    region, window = _slot_window(sess, region_id)
    end = region["offset"] + region["size"]
    edits = repack.read_edits(raw, {
        r["region_id"] for r in _map(sess)["regions"]
        if region["offset"] <= r["offset"] and r["offset"] + r["size"] <= end})
    opened = repack.open_slot(window)
    records, rows = repack.apply(opened.records, edits)
    stream, unpacked = repack.pack_archive(opened, records)
    over = max(0, len(stream) - opened.room)
    report = {"fits": not over, "over_by": over, "packed_size": len(stream),
              "packed_room": opened.room, "unpacked_change": unpacked - opened.raw_size,
              "edits": rows}
    saved = None if over else plans.save(sess, region, edits, report, STORE.max_bytes)
    return {"plan_id": saved and saved.plan_id, **report}


async def plan(session: str, region_id: str, edits: list[dict]) -> str:
    try:
        d = await asyncio.to_thread(_plan_compute, session, region_id, edits)
    except (SessionError, repack.RepackError) as exc:
        return _err(str(exc))
    if not d["fits"]:
        return _ok(f"does NOT fit: over by {d['over_by']} B packed. Nothing was saved. Remove "
                   "files or make them smaller", **d)
    return _ok(f"plan {d['plan_id']}: {len(d['edits'])} edits, {d['packed_size']} of "
               f"{d['packed_room']} B packed. No image was built", **d)


def _candidate_compute(session_id: str, plan_id: str, name: str, slug: str | None,
                       drive_id: str | None) -> dict:
    if ARTIFACT_ROOT is None:
        raise SessionError("no artifact root on this worker: set PARE_FW_ARTIFACT_ROOT in its "
                           "environment, and artifact_root in workers.yaml")
    if not slug or not drive_id:
        raise SessionError("the daemon did not inject the reserved artifact arguments (slug, "
                           "expected drive id): this worker was reached without artifact wiring")
    sess = _session(session_id)
    todo = plans.load(sess, plan_id)
    # The kit refuses a taken name too, but only after the build, and it leaves
    # the file it was writing behind.
    for taken in (name, f"{name}.manifest.json"):
        if os.path.lexists(artifact_path(ARTIFACT_ROOT, slug, taken)):
            raise SessionError(f"an artifact named {taken} already exists and is unchanged: "
                               "choose another name")
    start = todo.region["offset"]
    opened = repack.open_slot(sess.read_image()[start:start + todo.region["size"]])
    records, rows = repack.apply(opened.records, todo.edits)
    stream, _ = repack.pack_archive(opened, records)
    image = repack.build(opened, records, stream)
    about = json.dumps(repack.manifest(sess, todo, opened, rows, len(stream), image),
                       indent=2).encode()

    def write(as_name: str, data: bytes, media_type: str) -> dict:
        with open_artifact(ARTIFACT_ROOT, slug, as_name, media_type=media_type,
                           expect_drive_id=drive_id, expected_size=len(data)) as art:
            art.write(data)
        return art.descriptor

    # The manifest goes first, so there is never an image without one.
    write(f"{name}.manifest.json", about, "application/json")
    try:
        return write(name, image, "application/octet-stream")
    except (ArtifactWriteError, ArtifactPathError) as exc:
        raise SessionError(f"{exc}. {name}.manifest.json was written but the image was not: "
                           "call candidate again with another name") from exc


async def candidate(session: str, plan_id: str, name: str, project_slug: str | None = None,
                    expected_drive_id: str | None = None) -> str:
    try:
        d = await asyncio.to_thread(_candidate_compute, session, plan_id, name, project_slug,
                                    expected_drive_id)
    except (SessionError, repack.RepackError, ArtifactWriteError, ArtifactPathError) as exc:
        return _err(str(exc))
    return _ok(f"built {name}, not tested on a device. Read {name}.manifest.json beside it "
               "before flashing", **d)
