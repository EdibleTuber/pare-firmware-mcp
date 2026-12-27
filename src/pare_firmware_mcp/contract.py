"""What this worker exposes, and at what risk tier.

NAMES ARE BARE. The daemon prefixes with the workers.yaml key, so `load` here
dispatches and pins as `firmware_load`. Writing the prefix in this file
produces `firmware_firmware_load` on the wire and the operator pin matches
nothing, with no error anywhere.

NOTHING HERE MAY TOUCH AN IMAGE, A PATH, OR A BINARY. PARE's CI imports this
module on a runner with no binwalk, unsquashfs, mksquashfs or capstone
installed, to validate risk pins against real tool names (spec §8). An import
that reaches a handler module turns that check into a silent skip.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pare_worker_kit import (
    PRODUCES_ARTIFACT, PRODUCES_RESULT, RESERVED_DRIVE_ID_ARG, RESERVED_SLUG_ARG,
)

from pare_firmware_mcp import limits

CONTRACT_VERSION = 1

_SUMMARY_OUT: dict[str, Any] = {"type": "object", "properties": {
    "summary": {"type": "string"},
}}


@dataclass(frozen=True)
class ToolSpec:
    name: str
    risk_tier: str
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] = field(default_factory=lambda: dict(_SUMMARY_OUT))
    produces: str = PRODUCES_RESULT


def _in(**props: Any) -> dict[str, Any]:
    return {"type": "object", "properties": props}


TOOL_SPECS: list[ToolSpec] = [
    ToolSpec("load", "low",
             "STATIC (reads a local file; no device, no target, no flash). "
             "Open a firmware dump by path; its identity is its sha256, never "
             "its path. A path may start with ~; pass it exactly as given. Pass "
             "expected_sha256 from the dump's descriptor: a mismatch is a "
             "named refusal, not a warning (spec §1). layout_path "
             "is an optional console capture (the raw UART or boot log, not "
             "JSON) holding the kernel's MTD table; "
             "text that is not a partition table, or is over "
             f"{limits.MAX_LAYOUT_BYTES} B, is refused. Returns "
             "identity, size, the deterministic region table (capped at "
             f"{limits.DEFAULT_MAX_REGIONS}) and coverage.",
             _in(image_path={"type": "string"},
                 layout_path={"type": "string"},
                 expected_sha256={"type": "string"})),
    ToolSpec("status", "low",
             "STATIC. What is already computed for this session: is the carve "
             "map cached, which regions are extracted and where, scratch bytes "
             "held against the quota, and which external extractors this host has.",
             _in(session={"type": "string"})),
    ToolSpec("regions", "low",
             "STATIC. The carve map, or one region with its evidence. Regions "
             "carry offset, size, kind, confidence, provenance and the bytes "
             "that justify them. Coverage names the bytes the map cannot "
             "account for (spec §3). Bounded: default "
             f"{limits.DEFAULT_MAX_REGIONS}, clamp {limits.MAX_REGIONS}, with "
             "limit_applied and remaining.",
             _in(session={"type": "string"},
                 region_id={"type": "string"},
                 kind={"type": "string"},
                 max_regions={"type": "integer"})),
    ToolSpec("extract", "medium",
             "STATIC (spawns no target; may run a host extractor). Extract ONE "
             "region by region_id: there is no carve-and-see tool (spec §4). "
             "Idempotent: a second call returns the same tree, it does not "
             "re-run. JFFS2 uses this worker's own reader. A root "
             "filesystem embedded in a kernel (a cpio initramfs, plain or packed "
             "with gzip, bzip2, xz, lzma or lzop) is unpacked with the kernel's "
             "region: embedded_rootfs gives its path and the boot files it holds. "
             f"Lists the first {limits.EXTRACT_TREE_ENTRIES} files; use tree for "
             "the rest. Refuses with a "
             "named error when no extractor exists for the region type, or "
             "when the session scratch quota would be crossed. Read findings: "
             "they name damaged, skipped or uncertain content.",
             _in(session={"type": "string"}, region_id={"type": "string"})),
    ToolSpec("tree", "low",
             "STATIC. List the extracted tree of a session (relative paths, "
             "kinds, sizes, link targets), 4 levels deep unless depth is given; below_depth "
             "counts what lies deeper. Bounded: defaults to "
             f"{limits.DEFAULT_MAX_ENTRIES} entries, clamped at "
             f"{limits.MAX_ENTRIES}, with limit_applied and remaining.",
             _in(session={"type": "string"}, path={"type": "string"},
                 depth={"type": "integer"}, max_entries={"type": "integer"})),
    ToolSpec("grep", "low",
             "STATIC. Regex over the extracted files. CASE-SENSITIVE by default; "
             "pass ignore_case=true otherwise, and name which was used with any "
             "count you report. files_searched says how many files were read; it is "
             "refused when there are none. A file larger than "
             f"{limits.SCAN_FILE_CAP} B is searched up to that point and listed in "
             f"files_cut_at_cap. Stopped after {limits.GREP_TIMEOUT} s. Bounded: default {limits.DEFAULT_MAX_HITS} hits, "
             f"clamp {limits.MAX_HITS}, with limit_applied and remaining.",
             _in(session={"type": "string"}, pattern={"type": "string"},
                 glob={"type": "string"}, ignore_case={"type": "boolean"},
                 max_hits={"type": "integer"})),
    ToolSpec("read_file", "low",
             "STATIC. Whole lines of one extracted file from from_line (1-based). "
             f"Bounded: default {limits.DEFAULT_MAX_BYTES} B, clamp "
             f"{limits.MAX_BYTES}, with truncated, remaining_lines and "
             "truncated_at_byte.",
             _in(session={"type": "string"}, path={"type": "string"},
                 from_line={"type": "integer"}, max_bytes={"type": "integer"})),
    ToolSpec("hash", "low",
             "STATIC. sha256 of one extracted file or directory, or with no path of "
             "every region (listed as region:<id>) and extracted file. Bounded: "
             f"default {limits.DEFAULT_MAX_ENTRIES} entries, clamp "
             f"{limits.MAX_ENTRIES}, with limit_applied and remaining.",
             _in(session={"type": "string"}, path={"type": "string"},
                 max_entries={"type": "integer"})),
    ToolSpec("strings", "low",
             "STATIC. Printable ASCII runs of 4 or more bytes in one region or "
             f"one extracted file, from a {limits.DEFAULT_WINDOW} B window at "
             "offset; next_offset continues. Compressed regions must be extracted "
             f"first. Bounded: default {limits.DEFAULT_MAX_STRINGS}, clamp "
             f"{limits.MAX_STRINGS}, with limit_applied and remaining.",
             _in(session={"type": "string"}, region_id={"type": "string"},
                 path={"type": "string"}, offset={"type": "integer"},
                 max_strings={"type": "integer"})),
    ToolSpec("entropy", "low",
             "STATIC. Shannon entropy per 4096 B block of one region, or of the "
             "whole image, and the highest blocks as peaks. Bounded: default "
             f"{limits.DEFAULT_MAX_ENTRIES} blocks, clamp {limits.MAX_ENTRIES}, "
             "with limit_applied and remaining.",
             _in(session={"type": "string"}, region_id={"type": "string"},
                 max_blocks={"type": "integer"})),
    ToolSpec("versions", "low",
             "STATIC. Kernel, U-Boot, busybox and openssl version strings, with "
             f"the region (first {limits.MAX_WINDOW} B) or extracted file (first "
             f"{limits.SCAN_FILE_CAP} B) each came from. Compressed regions must be "
             f"extracted first. Up to {limits.DEFAULT_MAX_ENTRIES} rows, with "
             "limit_applied and remaining.",
             _in(session={"type": "string"})),
    ToolSpec("plan", "medium",
             "STATIC (reads local files, writes only this worker's scratch; nothing is "
             "flashed). Check a set of edits to the root filesystem inside a firmware "
             "slot, and report whether the result fits. No image is built: pass plan_id "
             "to candidate. region_id must be the slot's partition, so load needs "
             "layout_path. edits is a list of objects, each with op and path (relative "
             "to the root filesystem, such as etc/fstab). op is one of: replace, with "
             "source_path (a local file) or text, which keeps the mode; add, with "
             "source_path or text, and mode as octal text such as 0755; remove, for a "
             "file or symlink; patch_bytes, with find and replace of equal length, as "
             "text or as hex after hex:, where find must occur exactly once. text is "
             "written exactly as given. Source files are copied into the plan, so later "
             "changes to them are not used. Refuses any slot it cannot first rebuild "
             "byte for byte. over_by says how many packed bytes too large the result is; "
             "plan_id is null when it does not fit. unpacked_change is RAM the device "
             f"will use. Up to {limits.MAX_EDITS} edits, {limits.MAX_EDIT_TEXT} B of text "
             f"and {limits.MAX_EDIT_FILE} B of source file each.",
             _in(session={"type": "string"}, region_id={"type": "string"},
                 edits={"type": "array", "maxItems": limits.MAX_EDITS, "items": {
                     "type": "object", "required": ["op", "path"], "properties": {
                         "op": {"type": "string",
                                "enum": ["replace", "add", "remove", "patch_bytes"]},
                         "path": {"type": "string"}, "source_path": {"type": "string"},
                         "text": {"type": "string"}, "mode": {"type": "string"},
                         "find": {"type": "string"}, "replace": {"type": "string"}}}})),
    ToolSpec("candidate", "medium",
             "STATIC (writes two new local files; nothing is flashed). Build the firmware "
             "slot image a plan describes. The loaded dump is never changed. Writes the "
             "image under name and a manifest under name.manifest.json, and returns the "
             "image's descriptor (path, size, sha256), not its bytes. The image is read "
             "back and compared with the plan before it is written, but it has NOT been "
             "booted. Read the manifest before anyone flashes it: not_understood lists "
             "what is still unknown. Flashing is done elsewhere, by the operator. An "
             "existing name is refused.",
             _in(session={"type": "string"}, plan_id={"type": "string"},
                 name={"type": "string"},
                 **{RESERVED_SLUG_ARG: {"type": "string"}},
                 **{RESERVED_DRIVE_ID_ARG: {"type": "string"}}),
             produces=PRODUCES_ARTIFACT),
]


class WorkerContractAdapter:
    """Exposes the agent_core WorkerContract shape for assert_conformance."""

    def contract_version(self) -> int:
        return CONTRACT_VERSION

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {"name": s.name, "risk_tier": s.risk_tier,
             "input_schema": s.input_schema, "output_schema": s.output_schema}
            for s in TOOL_SPECS
        ]
