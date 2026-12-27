"""Regression check against a real flash dump. NEVER RUN IN CI.

Driven only by environment variables, and reads no path unless they are set:

    PARE_FW_IMAGE        full flash dump
    PARE_FW_LAYOUT       console log holding the kernel's MTD table
    PARE_FW_WRONG_READS  optional, colon-separated dumps of the wrong size
    PARE_FW_JFFS2_DIR    optional, known-good Data1 files to compare against

The inputs are only read. Extraction and the rebuilt slot go to a temporary
directory that is removed afterwards. Needs liblzo2. Exit 0: every check passed. 1: failures, all listed.
2: not configured.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

PARTITIONS = ["ALL", "Bootloader", "Config", "Factory", "Firmware1", "Firmware2",
              "Data1", "Data2", "PADDING"]
DATA1_FILE_COUNT = 4
ROOTFS = {"offset": 0x3F4728, "format": "lzop", "entries": 734}  # without the end marker
SLOT = {"size": 12_582_912, "archive_room": 11_960_489}
EDITED = "usr/sbin/autorun"
CALL_LIMIT = 40                         # seconds; PARE gives a call 60
# Case-insensitive. All three are 0 when case-sensitive.
MQTT_EXPECT = {"Data1": 0, "Firmware1": 1, "payload": 7}


def parse_wrong_reads(value: str) -> list[str]:
    return [p for p in value.split(":") if p]


def _call(coro) -> dict:
    return json.loads(asyncio.run(coro))


def _rootfs(store: Path, sid: str, rid: str) -> dict[str, str]:
    """Path to sha256, or link target, of every unpacked file."""
    root = store / sid / "extracted" / rid / "rootfs"
    return {str(p.relative_to(root)): os.readlink(p) if p.is_symlink()
            else hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_symlink() or p.is_file()}


def check_rebuild(expect, sid: str, rid: str, store: Path) -> None:
    """Edit one file of the real slot, build it, and unpack the result."""
    from pare_firmware_mcp import tools
    root = store / "artifacts"
    root.mkdir()
    (root / ".bench-store-id").write_text("regression\n")
    tools.ARTIFACT_ROOT = str(root)
    before = _rootfs(store, sid, rid)
    source = store / "edited"
    source.write_bytes((store / sid / "extracted" / rid / "rootfs" / EDITED).read_bytes()
                       + b"# regression check\n")

    def timed(label: str, coro) -> dict:
        start = time.monotonic()
        out = _call(coro)
        took = time.monotonic() - start
        expect(f"{label} error", out.get("error"), None)
        print(f"      {label} took {took:.1f} s")
        expect(f"{label} is under {CALL_LIMIT} s", took < CALL_LIMIT, True)
        return out

    # plan refuses a slot whose archive does not rebuild byte for byte.
    plan = timed("plan", tools.plan(sid, rid, [
        {"op": "replace", "path": EDITED, "source_path": str(source)}]))
    expect("space for the archive", plan.get("packed_room"), SLOT["archive_room"])
    print(f"      packed size {plan.get('packed_size')} B")
    expect("the edit fits", plan.get("fits"), True)
    if not plan.get("plan_id"):
        return
    built = timed("candidate", tools.candidate(sid, plan["plan_id"], "slot.bin", "regression",
                                               "regression"))
    if "error" in built:
        return
    expect("rebuilt slot size", built["size"], SLOT["size"])
    new = _call(tools.load(built["path"]))
    kernel = next(r["region_id"] for r in new["regions"] if r["name"] == "uimage")
    out = _call(tools.extract(new["session"], kernel))
    expect("rebuilt root filesystem entries",
           [e["entries"] for e in out.get("embedded_rootfs", [])], [ROOTFS["entries"]])
    after = _rootfs(store, new["session"], kernel)
    expect("files that changed",
           sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k)),
           [EDITED])


def check(image: Path, log: Path, wrong_reads: list[str], jffs2_dir: Path | None,
          store: Path) -> list[str]:
    from pare_firmware_mcp import session, tools
    tools.STORE = session.SessionStore(store, max_bytes=256 << 20)
    tools.SESSIONS = {}
    failures: list[str] = []

    def expect(label: str, got, want) -> None:
        ok = got == want
        print(f"{'ok  ' if ok else 'FAIL'}  {label}: {got}")
        if not ok:
            failures.append(f"{label}: got {got}, want {want}")

    loaded = _call(tools.load(str(image), layout_path=str(log)))
    if "error" in loaded:
        return [f"load: {loaded['error']}"]
    sid, data = loaded["session"], image.read_bytes()
    parts = loaded["layout"]["partitions"]
    expect("partitions", [p["name"] for p in parts], PARTITIONS)
    # Data1 and Data2 are adjacent JFFS2, which the scan alone reads as one region.
    expect("disagreements", [(d["kind"], d.get("console", {}).get("name"))
                             for d in loaded["disagreements"]],
           [("boundary", "Data1"), ("boundary", "Data2")])
    span = {p["name"]: (p["start"], p["end"]) for p in parts}

    regions = _call(tools.regions(sid, max_regions=2000))["regions"]
    start, end = span["Firmware1"]
    at = {(r["offset"], r["name"]): r for r in regions if r["kind"] != "partition"}
    uimage = at.get((start + 0x100, "uimage"))
    lzma = at.get((start + 0x140, "lzma-alone"))
    expect("Firmware1 uImage CRCs verify", uimage and uimage["confidence"], "high")
    expect("Firmware1 has an LZMA stream after the uImage header", lzma is not None, True)
    if lzma:
        tail = data[lzma["offset"] + lzma["size"]:end]
        expect("Firmware1 is erased after the stream", tail.strip(b"\xff"), b"")

    def extract(name: str) -> tuple[str, dict]:
        rid = next(r["region_id"] for r in regions
                   if r["kind"] == "partition" and r["name"] == name)
        out = _call(tools.extract(sid, rid))
        if "error" in out:
            failures.append(f"extract {name}: {out['error']}")
        return rid, out

    rid, out = extract("Data1")
    got = {f["path"].removeprefix(f"{rid}/"): f["sha256"] for f in out.get("tree", [])}
    expect("Data1 file count", len(got), DATA1_FILE_COUNT)
    expect("Data1 findings", out.get("findings"), [])
    if jffs2_dir is not None:
        want = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                for p in jffs2_dir.iterdir() if p.is_file()}
        expect("Data1 hashes match the known files", got == want, True)

    rid, out = extract("Firmware1")
    expect("Firmware1 embedded root filesystem",
           [{k: e[k] for k in ROOTFS} for e in out.get("embedded_rootfs", [])], [ROOTFS])
    expect("Firmware1 findings", out.get("findings"), [])
    check_rebuild(expect, sid, rid, store)
    for fold in (True, False):
        flags = re.IGNORECASE if fold else 0
        counts = {n: len(re.findall(rb"mqtt", data[slice(*span[n])], flags))
                  for n in ("Data1", "Firmware1")}
        hits = _call(tools.grep(sid, "mqtt", glob=f"{rid}/payload-lzma.bin",
                                ignore_case=fold))
        counts["payload"] = len(hits["hits"]) + hits["remaining"]
        expect(f"mqtt counts, ignore_case={fold}", counts,
               MQTT_EXPECT if fold else dict.fromkeys(MQTT_EXPECT, 0))
        expect("payload searched to the end", hits["files_cut_at_cap"], [])

    kernels = {v["version"] for v in _call(tools.versions(sid))["versions"]
               if v["component"] == "kernel"}
    expect("kernel version", kernels, {"3.10.14"})

    for path in wrong_reads:
        out = _call(tools.load(path, layout_path=str(log)))
        kinds = {(d["kind"], d.get("console", {}).get("name"))
                 for d in out.get("disagreements", [])}
        expect(f"wrong-size read flagged: {Path(path).name}",
               ("capacity", "ALL") in kinds, True)
    expect("image unchanged", hashlib.sha256(image.read_bytes()).hexdigest(), sid)
    return failures


def main() -> int:
    image, log = os.environ.get("PARE_FW_IMAGE"), os.environ.get("PARE_FW_LAYOUT")
    if not image or not log:
        print("set PARE_FW_IMAGE and PARE_FW_LAYOUT; see the header of this file",
              file=sys.stderr)
        return 2
    reference = os.environ.get("PARE_FW_JFFS2_DIR")
    with tempfile.TemporaryDirectory(prefix="pare-fw-regression-") as store:
        failures = check(Path(image), Path(log),
                         parse_wrong_reads(os.environ.get("PARE_FW_WRONG_READS", "")),
                         Path(reference) if reference else None, Path(store))
    for f in failures:
        print(f"FAILED  {f}", file=sys.stderr)
    print(f"{len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
