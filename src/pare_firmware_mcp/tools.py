"""Handlers: one function per contract tool, by contract name.

server.py getattr-matches these names. Every handler returns a JSON string;
_ok carries a summary line plus structured fields, _err carries a NAMED
refusal (the spec's refusals are always named: mismatch, not found, refused).
Disk work is real I/O over 32 MB buffers: run it off the event loop with
asyncio.to_thread when a call is more than a dict lookup.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from pare_firmware_mcp import extract as extract_mod
from pare_firmware_mcp import limits, probe, scan
from pare_firmware_mcp.session import ImageSession, SessionError, SessionStore

STORE = SessionStore.from_config()
SESSIONS: dict[str, ImageSession] = {}
CACHE_NAME = "carve.json"


def _ok(summary: str, **kw) -> str:
    return json.dumps({"summary": summary, **kw})


def _err(message: str) -> str:
    return json.dumps({"summary": message, "error": message})


def _load_compute(image_path: str, expected_sha256: str | None) -> dict:
    sess = STORE.open(image_path, expected_sha256=expected_sha256)
    SESSIONS[sess.session_id] = sess
    cache = sess.store_dir / CACHE_NAME
    used_cache = cache.is_file()
    if used_cache:
        data = json.loads(cache.read_text())
    else:
        m, profile = scan.scan_image(sess.image_path)
        data = m.to_dict()
        data["entropy_peaks"] = scan.entropy_peaks(profile, max_peaks=20)
        cache.write_text(json.dumps(data))
    return {"session": sess.session_id, "sha256": sess.sha256, "size": sess.size,
            "image_path": str(sess.image_path), "regions": data["regions"],
            "coverage": data["coverage"], "entropy_peaks": data["entropy_peaks"],
            "map_source": "cache" if used_cache else "scan",
            "scratch_bytes": sess.scratch_bytes()}


async def load(image_path: str, expected_sha256: str | None = None) -> str:
    try:
        d = await asyncio.to_thread(_load_compute, image_path, expected_sha256)
    except SessionError as exc:
        return _err(str(exc))
    capped = d["regions"][:limits.DEFAULT_MAX_REGIONS]
    return _ok(f"loaded {d['size']} B image, identity {d['sha256'][:16]}…",
               **{**d, "regions": capped,
                  "limit_applied": limits.DEFAULT_MAX_REGIONS,
                  "remaining": len(d["regions"]) - len(capped)})


def _session(session_id: str) -> ImageSession:
    """The live session, or one rebuilt from the store. Raises SessionError."""
    if session_id not in SESSIONS:
        SESSIONS[session_id] = STORE.get(session_id)
    return SESSIONS[session_id]


def _status_compute(session_id: str) -> dict:
    sess = _session(session_id)
    cache = sess.store_dir / CACHE_NAME
    d = json.loads(cache.read_text()) if cache.is_file() else None
    return {"session": sess.session_id, "sha256": sess.sha256,
            "map_cached": d is not None,
            "region_count": len(d["regions"]) if d else 0,
            "coverage": d["coverage"] if d else None,
            "scratch_bytes": sess.scratch_bytes(),
            "scratch_limit": STORE.max_bytes,
            "extracted": [{"region_id": m["region_id"], "extractor": m["extractor"],
                           "extractor_version": m["extractor_version"],
                           "total_bytes": m["total_bytes"], "path": m["region_id"]}
                          for m in map(json.loads, (p.read_text() for p in sorted(
                              sess.store_dir.glob("extracted/*/extract.json"))))],
            "capabilities": [vars(t) for t in probe.probe()]}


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
    except SessionError as exc:
        return _err(str(exc))
    cache = sess.store_dir / CACHE_NAME
    if not cache.is_file():
        return _err("no carve map for this session yet: call load first")
    d = json.loads(cache.read_text())
    rs = d["regions"]
    if region_id is not None:
        hit = [r for r in rs if r["region_id"] == region_id]
        if not hit:
            return _err(f"no region {region_id!r}")
        return _ok("one region", region=hit[0])
    if kind is not None:
        rs = [r for r in rs if r["kind"] == kind]
    cap = max(1, min(max_regions or limits.DEFAULT_MAX_REGIONS, limits.MAX_REGIONS))
    return _ok(f"{len(rs)} regions", regions=rs[:cap], limit_applied=cap,
               remaining=max(0, len(rs) - cap), coverage=d["coverage"])


def _region(sess: ImageSession, region_id: str) -> dict:
    cache = sess.store_dir / CACHE_NAME
    if not cache.is_file():
        raise SessionError("no carve map for this session yet: call load first")
    for r in json.loads(cache.read_text())["regions"]:
        if r["region_id"] == region_id:
            return r
    raise SessionError(f"no region {region_id!r} in this session's map")


def _extract_compute(session_id: str, region_id: str) -> dict:
    sess = _session(session_id)
    region = _region(sess, region_id)
    return extract_mod.extract_region(sess, region, probe.probe(), STORE.max_bytes)


async def extract(session: str, region_id: str) -> str:
    try:
        meta = await asyncio.to_thread(_extract_compute, session, region_id)
    except (SessionError, extract_mod.ExtractError) as exc:
        return _err(str(exc))
    shown = meta["tree"][:limits.DEFAULT_MAX_ENTRIES]
    return _ok(f"extracted region {region_id}: {meta['file_count']} files, "
               f"{meta['total_bytes']} B, reused={meta['reused']}",
               **{**meta, "tree": shown,
                  "limit_applied": limits.DEFAULT_MAX_ENTRIES,
                  "remaining": len(meta["tree"]) - len(shown)})


def _inside(base: Path, path: str) -> Path:
    """path under base, or a named refusal. Resolving also refuses a symlink in
    an extracted rootfs that points at the host."""
    p = (base / path.lstrip("/")).resolve()
    if not p.is_relative_to(base.resolve()):
        raise SessionError(f"path {path!r} is outside the extracted tree")
    return p


def _tree_compute(session_id: str, path: str | None, depth: int | None,
                  max_entries: int | None) -> dict:
    base = (_session(session_id).store_dir / "extracted").resolve()
    root = _inside(base, path) if path else base
    if not root.is_dir():
        raise SessionError(f"nothing extracted at {path or '/'}")
    cap = max(1, min(max_entries or limits.DEFAULT_MAX_ENTRIES, limits.MAX_ENTRIES))
    maxdepth = depth or 4
    entries, total = [], 0
    for p in sorted(root.rglob("*")):
        if len(p.relative_to(root).parts) > maxdepth:
            continue
        total += 1
        if len(entries) < cap:
            kind = "symlink" if p.is_symlink() else "dir" if p.is_dir() else "file"
            entries.append({"path": str(p.relative_to(base)), "kind": kind,
                            "size": p.lstat().st_size})
    return {"entries": entries, "limit_applied": cap, "remaining": total - len(entries)}


async def tree(session: str, path: str | None = None,
               depth: int | None = None, max_entries: int | None = None) -> str:
    try:
        d = await asyncio.to_thread(_tree_compute, session, path, depth, max_entries)
    except SessionError as exc:
        return _err(str(exc))
    return _ok("extracted tree", **d)
