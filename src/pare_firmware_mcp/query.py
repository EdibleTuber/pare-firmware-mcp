"""Bounded questions over the extracted tree and over image regions.

Everything here takes paths the handlers have already confined, and returns
counts, hashes and short windows, never whole files (spec §4 rule 1).
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from fnmatch import fnmatch
from pathlib import Path

from pare_firmware_mcp import limits

CONTEXT_BYTES = 200
CHUNK = 1 << 20


class QueryError(Exception):
    pass


def clamp(value: int | None, default: int, maximum: int) -> int:
    return max(1, min(value or default, maximum))


def files(base: Path, root: Path | None = None) -> list[Path]:
    """Extracted files under root (default base), without symlinks: an extracted rootfs
    can link to host paths."""
    return [p for p in sorted((root or base).rglob("*"))
            if p.is_file() and not p.is_symlink()]


def read_capped(path: Path, cap: int) -> bytes:
    with path.open("rb") as f:
        return f.read(cap)


def _text(raw: bytes, cap: int = CONTEXT_BYTES) -> str:
    # Undecodable bytes grow when replaced, so the cap is applied to the output.
    return raw.decode("utf-8", "replace").encode()[:cap].decode("utf-8", "ignore")


def _context(line: bytes, start: int, end: int) -> str:
    # The match comes first in the budget, then what precedes and follows it.
    match = _text(line[start:end])
    room = CONTEXT_BYTES - len(match.encode())
    before = line[max(0, start - 100):start].decode("utf-8", "replace").encode()
    before = before[len(before) - min(len(before), room // 2):].decode("utf-8", "ignore")
    return before + match + _text(line[end:end + 100], room - len(before.encode()))


def grep(base: Path, pattern: str, *, glob: str | None = None,
         ignore_case: bool = False, max_hits: int | None = None) -> dict:
    try:
        rx = re.compile(pattern.encode(), re.IGNORECASE if ignore_case else 0)
    except re.error as exc:
        raise QueryError(f"invalid pattern {pattern!r}: {exc}") from None
    cap = clamp(max_hits, limits.DEFAULT_MAX_HITS, limits.MAX_HITS)
    hits: list[dict] = []
    cut: list[str] = []
    total = searched = 0
    for p in files(base):
        rel = str(p.relative_to(base))
        if glob is not None and not fnmatch(rel, glob):
            continue
        searched += 1
        if p.stat().st_size > limits.SCAN_FILE_CAP:
            cut.append(rel)
        start = 0
        for number, line in enumerate(read_capped(p, limits.SCAN_FILE_CAP).split(b"\n"), 1):
            for m in rx.finditer(line):
                if m.start() == m.end():
                    continue
                total += 1
                if len(hits) < cap:
                    hits.append({"file": rel, "line": number,
                                 "byte_offset": start + m.start(),
                                 "match": _text(m.group()),
                                 "context": _context(line, m.start(), m.end())})
            start += len(line) + 1
    return {"hits": hits, "limit_applied": cap, "remaining": total - len(hits),
            "ignore_case": ignore_case, "files_searched": searched,
            "files_cut_at_cap": cut[:limits.DEFAULT_MAX_ENTRIES]}


def _skip_lines(f, count: int) -> None:
    """Move f past count newlines, or to its end."""
    while count > 0 and (chunk := f.read(CHUNK)):
        found = chunk.count(b"\n")
        if found < count:
            count -= found
            continue
        at = -1
        for _ in range(count):
            at = chunk.index(b"\n", at + 1)
        f.seek(at + 1 - len(chunk), 1)
        return


def _count_lines(f) -> int:
    """Lines from f's position to its end."""
    total, last = 0, b"\n"
    while chunk := f.read(CHUNK):
        total += chunk.count(b"\n")
        last = chunk[-1:]
    return total + (last != b"\n")


def read_file(path: Path, from_line: int = 1, max_bytes: int | None = None) -> dict:
    """Whole lines from from_line that fit in max_bytes. A first line that does
    not fit is cut, and truncated_at_byte says where. Reads in chunks: a file
    can be one line of many megabytes."""
    cap = clamp(max_bytes, limits.DEFAULT_MAX_BYTES, limits.MAX_BYTES)
    cut_at = None
    remaining = 0
    with path.open("rb") as f:
        _skip_lines(f, from_line - 1)
        start = f.tell()
        out = f.read(cap + 1)
        if len(out) > cap:
            whole = out.rfind(b"\n", 0, cap) + 1
            f.seek(start + whole)
            remaining = _count_lines(f)
            if whole:
                out = out[:whole]
            else:
                out, cut_at, remaining = out[:cap], cap, remaining - 1
    return {"text": out.decode("utf-8", "replace"), "from_line": from_line,
            "limit_applied": cap, "truncated": bool(remaining) or cut_at is not None,
            "remaining_lines": remaining, "truncated_at_byte": cut_at}


def hash_file(base: Path, path: Path) -> dict:
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    return {"path": str(path.relative_to(base)), "size": path.stat().st_size,
            "sha256": digest}


def strings(data: bytes, *, base_offset: int = 0, min_len: int = 4,
            max_strings: int | None = None) -> dict:
    cap = clamp(max_strings, limits.DEFAULT_MAX_STRINGS, limits.MAX_STRINGS)
    rows: list[dict] = []
    total = 0
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        total += 1
        if len(rows) < cap:
            rows.append({"offset": base_offset + m.start(), "string": _text(m.group())})
    return {"strings": rows, "limit_applied": cap, "remaining": total - len(rows)}


VERSION_PATTERNS = [
    ("kernel", re.compile(rb"Linux version (\d+\.\d\S*)")),
    ("uboot", re.compile(rb"U-Boot (\d+\.\d+[\w.]*)")),
    ("busybox", re.compile(rb"BusyBox v(\d+[.\d]*)")),
    ("openssl", re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)")),
]


def fingerprints(data: bytes, source: str) -> list[dict]:
    """The first match of each component in data."""
    return [{"component": name, "version": _text(m.group(1)), "source": source,
             "offset": m.start()}
            for name, rx in VERSION_PATTERNS if (m := rx.search(data))]


def grep_with_timeout(base: Path, pattern: str, **options) -> dict:
    """grep in a child process, so that a pattern with runaway backtracking is
    killed and does not hang the worker."""
    request = json.dumps({"base": str(base), "pattern": pattern, **options})
    try:
        r = subprocess.run([sys.executable, "-I", "-m", "pare_firmware_mcp.query"],
                           input=request, capture_output=True, text=True,
                           timeout=limits.GREP_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise QueryError(f"pattern {pattern!r} did not finish in {limits.GREP_TIMEOUT} s: "
                         "simplify it, or narrow the files with glob") from None
    if r.returncode != 0:
        raise QueryError(f"grep failed: {r.stderr.strip()[-300:]}")
    out = json.loads(r.stdout)
    if "error" in out:
        raise QueryError(out["error"])
    return out


if __name__ == "__main__":
    request = json.load(sys.stdin)
    try:
        result = grep(Path(request.pop("base")), request.pop("pattern"), **request)
    except QueryError as exc:
        result = {"error": str(exc)}
    json.dump(result, sys.stdout)
