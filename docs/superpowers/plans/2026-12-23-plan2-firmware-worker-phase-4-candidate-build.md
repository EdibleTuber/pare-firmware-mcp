# pare-firmware-mcp Phase 4 (candidate build) — Implementation Plan (Plan 2)

> **Replaced, 2026-12-27**, by `2026-12-27-firmware-repackage-stage-b.md`. Kept for reference.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> **Status, 2026-12-23: revise before executing.** Checked against the spec, the kit and the golden dump. The code below has not been run and does not match the target in these places.
>
> **Design gap**
>
> 1. `sub_bytes` on the slot payload cannot reach userspace. The payload is a kernel image with an LZO-compressed (lzop) initramfs at payload offset `0x3f4728`: 115 blocks, 29,932,544 bytes of `cpio` newc, 735 entries. The broker hostname occurs 0 times in the payload and once in the unpacked initramfs, in `home/cube`. Spec §2 puts the needed change in userspace, so the plan needs an initramfs layer: unpack, edit, repack, and fit the space the kernel image allots. Python has no stdlib LZO, and `lzop` is not installed on this host. How to add that layer is an open decision.
> 2. The payload is a linked kernel image. An edit that changes its length moves everything after it, so `sub_bytes` must require replacements of equal length. The Task 4 test uses an 18-byte pattern and a 16-byte replacement.
>
> **Corrections needed**
>
> 3. `synth_slot.build_slot` writes a uImage magic of `0x0100` and a u32 type. Use `struct.pack(">7I4B32s", 0x27051956, ...)`, as in Plan 1 Task 5.
> 4. `SlotView.span` is defined as the whole slot, but `build_candidate_slot` is told to pad to `span + pad_len`. Pad to `span`.
> 5. `decode_payload(view)` has no access to the bytes. It needs the slot data as well.
> 6. `test_slot_overflow_is_named_not_truncated` uses 1 MiB of one repeated byte, which compresses to almost nothing. It needs incompressible data larger than the 256 KiB slot.
> 7. In `tools.py`, handlers named `plan` and `candidate` shadow the `candidate` module. Import it as `candidate_mod`. Handler parameters must match the contract names (`session`).
> 8. `open_artifact` requires `root` to be a `str`; Task 5 makes `artifact_root` a `Path`. Pass `str(...)`.
> 9. The spec's `plan(session, edits)` has no `region_id`; this plan adds one. Update the spec or the plan so they agree.
> 10. Everything about a "v1" JFFS2 layout and a faulty host `jffs2reader` is withdrawn: Data1 is standard JFFS2 (see the findings' corrections). That removes `not_understood` items 8 and 9 as written. Task 6 should use `synth.dirent`, `synth.inode` and `synth.jffs2_fs` from Plan 1 Task 11, whose file set differs from the one asserted here.
> 11. `PARE_FW_JFFS2_DIR` in Task 8 is `firmware/slices/jffs2-root-data1`.
>
> **From the code review, 2026-12-23** (read from this text, not reproduced, since nothing here is built)
>
> 12. File edits are accepted only for regions named `jffs2` or `jffs2-node`. With a layout log, Data1 is a console region of kind `partition`. Accept partitions whose resolved format is JFFS2, and use the partition's size as the candidate size.
> 13. `slot_span` ends the slot at the end of the `0xFF` run, which can extend into an erased neighbouring partition. Bound it by the console partition, and refuse to build when the slot end is not known.
> 14. `candidate` writes the image, then the manifest. If the second write fails, an image is left without its manifest. Write the manifest first, or remove the image on failure, and test that case.
> 15. A Data1 candidate loses ownership, modes, symlinks and empty directories, because the extracted tree holds only regular files. Carry them from the JFFS2 nodes (`mkfs.jffs2` takes a device table), or refuse and list what would be lost.
> 16. `build_fresh` compares only file names after reading the image back. Compare each file's sha256, and fail on any reader finding.
> 17. Staging copies the extracted directory. Plan 1 now keeps its extraction records in `extract-records/`, outside that directory, so they are no longer staged. Test this with a real `extract` call.
> 18. `candidate` takes `plan_id` and `region_id` but does not compare the plan's own region. Refuse when they differ, or drop `region_id`.
> 19. `plan_id` comes from the model and becomes part of a path. Accept only 12 lowercase hex digits.

**Goal:** The candidate-build surface of spec §6: a no-op round-trip gate, then `plan` and `candidate` that rebuild a modified A/B Firmware slot (Decision N2) in the spike-proven `PACK + uImage + LZMA-alone + 0xFF` format, plus fresh-filesystem candidates for Data1 gated on the worker's own JFFS2 reader — every candidate carrying the manifest §6 demands, with "what was not understood" as a first-class field.

**Architecture:** `formats/pack.py` models the slot exactly as the spike measured it (256 B PACK header → 64 B legacy uImage → LZMA-alone stream → `0xFF` padding), reusing Plan 1's `formats/uimage.py` and `formats/lzmaalone.py` as the re-parse core. `candidate.py` enforces the §6 gate before any edit (the no-op candidate), applies declared edits, re-compresses with the spike's vendor-form recipe, re-parses the result with the same core that reads real images, and writes the candidate + manifest through the kit's `open_artifact`. Data1 candidates stage a fresh filesystem, build it with capability-probed `mkfs.jffs2`, and verify with the **worker's own reader only** — the spike proved the host reader mis-verifies its own mkfs output.

**Tech Stack:** Plan 1's stack unchanged (Python ≥3.12 stdlib, `mcp`, `pare-worker-kit` v0.3.0). No new Python dependencies. `mkfs.jffs2` is capability-gated, never a dependency.

**Spec:** `docs/superpowers/specs/2026-12-23-pare-firmware-mcp-design.md` §6 (the candidate build and its gate) + §5 (artifact zones) are load-bearing.
**Phase 0 findings:** `docs/superpowers/spikes/2026-12-23-phase0-roundtrip-spike-findings.md` — this plan's recipes are that document's Q1/Q2/Q3 + Recommendation, restated below with their citations.

**Depends on:** Plan 1 (`docs/superpowers/plans/2026-12-23-plan1-firmware-worker-phases-1-3.md`) merged and green, including its Done-when checklist. `spike/` stays untracked; nothing here imports from it.

**Not in this plan:** N1 (a vendor-format package for the HTTP recovery updater — its verification story is bench open item §10.1, and §4's refusal to invent verify/sign helpers stands); Phase 5 (`disassemble`); N3 (whole 32 MB); PARE-side wiring (`workers.yaml` entry, analysis-host artifact root creation and its sentinel, the system-prompt paragraph — all PARE work per §10.5); Ghidra, ever, in this plan.

## Global Constraints

- Everything in Plan 1's Global Constraints stays in force (bare names, import rule, bounded surfaces, read-only image, scratch quota, no fixture in repo, `limit_applied`/`remaining`).
- **The §6 refusal rule:** the worker refuses to build a candidate for a region whose format it cannot state. The refusal is a named error class (`FormatUnknown`), and it fires before any byte is produced. The worker never emits a plausible-looking 12 MB blob.
- **Tier and produces:** `plan` and `candidate` are `medium`. `candidate` is `produces = PRODUCES_ARTIFACT`; its tool result is the seven-field descriptor and nothing else — `ARTIFACT_DESCRIPTOR_FIELDS` (`pare_worker_kit/artifacts.py:35-49`): the daemon validates exactly those seven, so the handler must not add `summary` or manifest keys to the result. The manifest travels as its own artifact file.
- **Reserved artifact args:** `candidate`'s input schema and handler signature carry `RESERVED_SLUG_ARG` (`"project_slug"`) and `RESERVED_DRIVE_ID_ARG` (`"expected_drive_id"`), daemon-injected (console_capture precedent: `pare-hardware-mcp/src/pare_hardware_mcp/contract.py:128-129`, `tools.py:205-228`). Missing injection is a named refusal, not a crash.
- **Artifact write discipline:** exactly two `open_artifact` calls per candidate — the slot image (`application/octet-stream`) and `{name}.manifest.json` (`application/json`) — and the kit's named error messages surface **verbatim** (the `tools.py:277-280` precedent: no wrapping, no rewording). `PARE_FW_ARTIFACT_ROOT` unset is a named refusal before anything is opened (§5: daemon refuses first; this is the out-of-process mirror of `console_capture`'s check).
- **The recompression recipe is the spike's Recommendation, verbatim:** `lzma.compress(payload, format=lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, "preset": 9, "dict_size": 0x02000000}])`; patch the alone header's uncompressed-size field (stream offset 5, LE u64) because python writes −1; patch uImage data-size (BE @uimage+12), data-CRC (BE @uimage+24), hdr-CRC (zero @uimage+4, then `crc32(64 B)`, store); patch PACK `@0x04` LE u32 = `64 + len(stream)`; **all other PACK header bytes carried unchanged**; `0xFF`-pad to region size; **re-parse with `pack.parse_slot` before the artifact write**. Slot overflow (stream won't fit) is `SlotOverflow`, named.
- **Byte-identity honesty:** the only byte-identical rebuild is *carried* mode (original stream passed through unmodified — spike Q1). *Rebuilt* candidates differ by sha256 by design; the manifest says so. A rebuilt candidate is accepted by the gate when it re-parses clean AND its decoded payload is byte-identical to the payload it was built from (or, edited, to the edited payload).
- **Data1 rule (spike Q2):** candidates are *fresh filesystems* (`mkfs.jffs2 -e 0x10000`), never diff-patched goldens; validation is the worker's own reader + a manifest line saying kernel-mount-on-bench is the authoritative gate; the host `jffs2reader` is never used to verify a candidate (it mis-assembles 3-of-4 from modern images, independent of compression).
- Raw candidate bytes never travel in a tool result; only hashes, sizes, descriptors.

## The open questions this plan must carry, never resolve

From the spike's Recommendation; these strings are the **exact content** of `not_understood` in every Firmware-slot manifest (constant `FIRMWARE_NOT_UNDERSTOOD` in `candidate.py`), and they are questions for the bench, not TODOs in code:

1. `PACK header @0x08 u32 (golden: 0x55E07AE0) — meaning unknown; carried unchanged.`
2. `PACK header @0x10 16-byte head checksum (OTA prints firmware MD5_head/MD5_calc) — algorithm open; md5/sha1/sha256 of every tested region failed; carried unchanged.`
3. `PACK header @0xFC 4-byte firmware head crc — algorithm open; crc32(hdr[:k]) for k=240..256 LE/BE all failed; carried unchanged.`
4. `Re-compressed stream differs from the vendor bytes (no python preset reproduces them); byte-identity only via carried mode.`
5. `U-Boot's LZMA decoder has not yet accepted a python-lzma stream with dict 0x02000000 — bench question 1.`
6. `Boot path is believed to check only uImage magic/hdr-CRC/data-CRC (spike Q3, string context) — head crc/MD5 belong to the HTTP-recovery/OTA path; verify by booting once — bench question 2.`
7. `A/B selection keyed on the @0x0C version field is a model from U-Boot strings, not a measurement — bench question 3.`

Data1 manifests add:

8. `Byte-identical rebuild impossible by design (log-structured v1 history); candidate is a fresh filesystem.`
9. `Host jffs2reader mis-assembles 1 of 4 files from modern mkfs images (ArmSchedule.cfg, rc=255, compression-independent); candidate verified by the worker's reader only; kernel mount on the bench is the authoritative validation.`

## File structure (what exists when this plan is done)

```
src/pare_firmware_mcp/formats/pack.py        PACK slot parse/verify/build (256+64 header forms the 320 the spec counted)
src/pare_firmware_mcp/candidate.py           gate, recompress recipe, edits, plan store, manifest
src/pare_firmware_mcp/jffs2_write.py         staged fresh FS + mkfs.jffs2 gate + own-reader verify
src/pare_firmware_mcp/scan.py                PACK dispatch → "pack-slot" regions (Task 2)
src/pare_firmware_mcp/contract.py            + plan, candidate
src/pare_firmware_mcp/config.py              + artifact_root (PARE_FW_ARTIFACT_ROOT)
src/pare_firmware_mcp/tools.py               + plan, candidate handlers; status gains artifact zone report
tests/fixtures/synth_slot.py                 vendor-form synthetic slot builder (small size, spike field values)
tests/unit/test_pack.py  test_candidate.py  test_jffs2_write.py   + extensions of test_scan/test_contract/test_tools
scripts/regression_real_image.py             + no-op candidate tier (Task 8)
README.md                                    + plan/candidate rows, honesty note
```

---

### Task 1: `formats/pack.py` — the slot the spike measured

Field facts come from spike Q3's table (verified twice): magic `PACK` @0x00; image length LE u32 @0x04 = `64 + uImage.data_size` (= 11,302,875 on golden); unknown u32 @0x08 (`0x55E07AE0`); version LE u32 @0x0C (1090, the field `find a backup OTA Firmware, version=%d` prints); 16-byte head checksum @0x10; name `Firmware`+NULs @0x20; 4-byte head crc @0xFC; legacy uImage at 0x100 (spike Q1: hdr-CRC and data-CRC both recomputable); LZMA-alone stream at 0x140 (props `5d`, dict LE u32 `0x02000000`, uncompressed size LE u64 explicit); `0xFF` padding to slot end (12,582,912 golden).

**Files:**
- Create: `src/pare_firmware_mcp/formats/pack.py`, `tests/fixtures/synth_slot.py`
- Test: `tests/unit/test_pack.py`

**Interfaces:**
- Consumes: `formats.uimage` (Plan 1 Task 5), `formats.lzmaalone` (same), `scan.find_ff_runs` usable but not required.
- Produces: `pack.MAGIC=b"PACK"`, `pack.PACK_HDR_LEN=256`, `pack.UIMAGE_OFF=0x100`, `pack.STREAM_OFF=0x140`; `pack.SlotHeader` frozen dataclass `(image_len: int, unknown_08: int, version_0c: int, head_md5_10: bytes, name_20: bytes, head_crc_fc: bytes, raw: bytes)` with `raw` the exact 256 header bytes; `pack.SlotView` frozen dataclass `(offset: int, header: SlotHeader, uimage: UImageHeader, alone: AloneInfo, stream_len: int, pad_len: int, span: int)`; `pack.PackFormatError(reason: str)`; `pack.parse_slot(data: bytes, offset: int = 0) -> SlotView` (raises `PackFormatError` with a reason naming what failed — magic, image_len arithmetic, uImage CRC chain, alone parse, non-FF padding); `pack.slot_span(data, offset) -> tuple[int, SlotView] | None` (span = `STREAM_OFF + consumed + contiguous 0xFF run`; None when the chain fails); `pack.build_candidate_slot(view: SlotView, new_stream: bytes) -> bytes` (patches ONLY: PACK @0x04; uImage data-size/data-CRC/hdr-CRC; alone header size field; carries everything else byte-for-byte from `view.header.raw`; `0xFF`-pads to `view.span + pad_len` = the view's total slot span; raises `pack.SlotOverflow(needed, available)` when `STREAM_OFF + len(new_stream) > view.span`).

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_pack.py
import lzma, struct, zlib

import pytest

from pare_firmware_mcp.formats import pack
from tests.fixtures import synth_slot


def test_parses_the_spike_chain():
    blob = synth_slot.build_slot(b"payload-" * 2048)
    view = pack.parse_slot(blob)
    assert view.header.raw[:4] == pack.MAGIC
    assert view.header.image_len == 64 + view.uimage.data_size
    assert view.header.unknown_08 == 0x55E07AE0
    assert view.header.version_0c == 1090
    assert view.alone.dict_size == 0x02000000
    assert view.alone.uncompressed_size == len(b"payload-" * 2048)
    assert view.pad_len > 0 and blob[-view.pad_len:] == b"\xff" * view.pad_len


def test_bad_uimage_crc_chain_is_named():
    blob = bytearray(synth_slot.build_slot(b"x" * 4096))
    blob[pack.STREAM_OFF + 10] ^= 0xFF          # break the stream, data CRC now disagrees
    with pytest.raises(pack.PackFormatError) as exc:
        pack.parse_slot(bytes(blob))
    assert "data" in str(exc.value).lower() or "uimage" in str(exc.value).lower()


def test_image_len_field_must_match_the_chain():
    blob = bytearray(synth_slot.build_slot(b"x" * 4096))
    struct.pack_into("<I", blob, 4, 999)
    with pytest.raises(pack.PackFormatError) as exc:
        pack.parse_slot(bytes(blob))
    assert "image_len" in str(exc.value)


def test_carried_rebuild_is_byte_identical():
    blob = synth_slot.build_slot(b"payload-" * 2048)
    view = pack.parse_slot(blob)
    rebuilt = pack.build_candidate_slot(view, blob[pack.STREAM_OFF:pack.STREAM_OFF + view.stream_len])
    assert rebuilt == blob                                # spike Q1: carried mode


def test_unknown_fields_survive_a_rebuilt_slot_byte_for_byte():
    payload = b"edited payload " * 1000
    blob = synth_slot.build_slot(b"payload-" * 2048)
    view = pack.parse_slot(blob)
    stream = synth_slot.build_alone(payload)
    rebuilt = pack.build_candidate_slot(view, stream)
    assert rebuilt[0x08:0xC] == blob[0x08:0xC]            # @0x08 carried
    assert rebuilt[0x10:0x20] == blob[0x10:0x20]          # head MD5 field carried
    assert rebuilt[0xFC:0x100] == blob[0xFC:0x100]        # head crc field carried
    assert rebuilt[0x20:0x40] == blob[0x20:0x40]          # name carried
    assert struct.unpack_from("<I", rebuilt, 4)[0] == 64 + len(stream)
    v2 = pack.parse_slot(rebuilt)                          # re-parse with the same core
    d = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    assert d.decompress(rebuilt[pack.STREAM_OFF:]) == payload


def test_slot_overflow_is_named_not_truncated():
    blob = synth_slot.build_slot(b"payload-" * 2048)
    view = pack.parse_slot(blob)
    huge = synth_slot.build_alone(b"\xa5" * (1 << 20))    # incompressible filler
    with pytest.raises(pack.SlotOverflow):
        pack.build_candidate_slot(view, huge)
```

```python
# tests/fixtures/synth_slot.py
"""A vendor-FORM slot at test size: spike field values, spike stream form.
Values pinned from the spike's Q3 table; only the sizes are small."""
from __future__ import annotations

import lzma, struct, zlib

from pare_firmware_mcp.formats import lzmaalone, uimage

VENDOR_FILTERS = [{"id": lzma.FILTER_LZMA1, "preset": 9, "dict_size": 0x02000000}]
SLOT_SPAN = 0x40000          # 256 KiB test slot; the golden is 12,582,912


def build_alone(payload: bytes) -> bytes:
    c = bytearray(lzma.compress(payload, format=lzma.FORMAT_ALONE, filters=VENDOR_FILTERS))
    struct.pack_into("<Q", c, 5, len(payload))            # vendor form (spike Q1)
    return bytes(c)


def build_slot(payload: bytes, *, span: int = SLOT_SPAN) -> bytes:
    stream = build_alone(payload)
    uh = bytearray(64)
    struct.pack_into(">IIIIIIII", uh, 0, 0x0100, 0, 0x65000000, len(stream),
                     0x80000000, 0x802ECB00, zlib.crc32(stream) & 0xFFFFFFFF, 5)
    uh[32:] = b"Linux Kernel Image".ljust(32, b"\x00")
    struct.pack_into(">I", uh, 4, 0)
    struct.pack_into(">I", uh, 4, zlib.crc32(bytes(uh)) & 0xFFFFFFFF)
    pack_hdr = bytearray(256)
    pack_hdr[0:4] = b"PACK"
    struct.pack_into("<I", pack_hdr, 4, 64 + len(stream))
    struct.pack_into("<I", pack_hdr, 8, 0x55E07AE0)       # spike Q3 @0x08
    struct.pack_into("<I", pack_hdr, 12, 1090)            # spike Q3 @0x0C version
    pack_hdr[16:32] = bytes.fromhex("57d1d98276bc71a1a0cfd2692ce019d1")  # golden head-MD5 bytes
    pack_hdr[32:40] = b"Firmware"
    pack_hdr[252:256] = bytes.fromhex("a340edd3")         # spike Q3 @0xFC head crc
    body = bytes(pack_hdr) + bytes(uh) + stream
    return body + b"\xff" * (span - len(body))
```

- [ ] **Step 2: Run to see them fail**

Run: `.venv/bin/python -m pytest tests/unit/test_pack.py -v`
Expected: FAIL — `pack` / `synth_slot` missing

- [ ] **Step 3: Implement `pack.py`** — `parse_slot` order (reasoning in code comments citing the spike): magic check; read `SlotHeader` (all six fields + raw); uImage parse via `uimage.parse(data, offset + UIMAGE_OFF)` + `uimage.hdr_crc_ok` + `uimage.data_crc_ok` — any failure raises with the failing component named; `lzmaalone.parse(data, offset + STREAM_OFF)` — `"truncated"`/None raise; `image_len == 64 + alone.consumed` arithmetic check (spike Q3: `@0x04 = 64 + data size`); `uimage.data_size == alone.consumed`; padding check: everything after `alone.consumed` up to the region/scan limit is `0xFF` (`pad_len` = the contiguous FF run; trailing non-FF inside the span raises `"padding is not 0xFF"`). `slot_span` returns `STREAM_OFF + consumed + pad_len` plus a trailing-FF probe of up to 1 MiB past the run (the run is the span; more FF may belong to the next region). `build_candidate_slot` implements the Global-Constraints recipe exactly.

- [ ] **Step 4: Run to pass** — `.venv/bin/python -m pytest tests/unit/test_pack.py -v` → PASS (6 tests)
- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/formats/pack.py tests/fixtures/synth_slot.py tests/unit/test_pack.py
git commit -m "feat(Phase 4): PACK slot format parser/builder — spike Q1/Q3 chain, carried mode byte-identical"
```

---

### Task 2: PACK recognition in the carve map

A `PACK` region is what §6's refusal rule keys on: only regions the core can state end-to-end (parse_slot clean) are candidate-eligible, and they are `pack-slot` regions.

**Files:**
- Modify: `src/pare_firmware_mcp/scan.py` (add the `PACK` branch), `tests/unit/test_scan.py`
- (No contract change.)

**Interfaces:**
- Consumes: `pack.parse_slot`/`pack.slot_span` (Task 1).
- Produces: scan regions `name="pack-slot"`, `kind="container"`, `confidence="high"` **only** when `slot_span` returns a view; evidence: the chain facts (image_len, version, uImage CRC ok, alone dict/size, pad length) plus the honest line `"carried unknown fields @0x08/@0x10/@0xFC: algorithms not understood"`; the inner `uimage`/`lzma-alone` magic regions the existing dispatch already finds stay as-is (overlaps with the slot region are reported, not merged — Plan 1 Task 3).

- [ ] **Step 1: Write the failing tests (append to tests/unit/test_scan.py)**

```python
# append to tests/unit/test_scan.py
from tests.fixtures import synth_slot


def test_two_vendor_slots_become_two_pack_slot_regions(tmp_path):
    img = tmp_path / "two-slots.bin"
    img.write_bytes(synth_slot.build_slot(b"a" * 4096) + b"gapgap" * 64
                    + synth_slot.build_slot(b"b" * 4096))
    m, _ = scan.scan_image(img)
    slots = [r for r in m.regions if r.name == "pack-slot"]
    assert len(slots) == 2
    assert all(r.confidence == "high" and any("not understood" in e for e in r.evidence)
               for r in slots)
    assert m.coverage()["explained"] + m.coverage()["gap_bytes"] == img.stat().st_size


def test_tampered_slot_is_not_candidate_eligible(tmp_path):
    blob = bytearray(synth_slot.build_slot(b"a" * 4096))
    blob[pack_mod.STREAM_OFF + 10] ^= 0xFF
    tmp_path.joinpath("bad.bin").write_bytes(bytes(blob))
    m, _ = scan.scan_image(tmp_path / "bad.bin")
    assert not [r for r in m.regions if r.name == "pack-slot"]   # refused: not stated
    uimgs = [r for r in m.regions if r.name == "uimage"]
    assert uimgs and all(r.confidence == "low" for r in uimgs)   # still seen, named broken


import pare_firmware_mcp.formats.pack as pack_mod   # keep at file top in the committed form
```

- [ ] **Step 2: Run to see them fail** → FAIL
- [ ] **Step 3: Add the scan branch** (before the uImage branch; `data[off:off+4] == b"PACK"`): call `pack.slot_span(data, off)`; on a view, `make_region(offset=off, size=view span..., kind="container", name="pack-slot", confidence="high", provenance="inference", evidence=(chain facts..., "carried unknown fields @0x08/@0x10/@0xFC: algorithms not understood"), image_size=n)`; on `PackFormatError`, fall through to the ordinary magic dispatch (the slot's inner headers may still be found, at their own confidences — nothing is hidden).

- [ ] **Step 4: Run to pass** — full unit suite green
- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/scan.py tests/unit/test_scan.py
git commit -m "feat(Phase 4): scan recognizes pack-slot regions end-to-end; tampered slots stay candidate-ineligible"
```

---

### Task 3: `candidate.py` — the §6 gate (no-op candidate) and the vendor-form rebuild

**Files:**
- Create: `src/pare_firmware_mcp/candidate.py`
- Test: `tests/unit/test_candidate.py`

**Interfaces:**
- Consumes: `pack` (Task 1–2), `session.ImageSession`, Plan 1 `formats.lzmaalone`.
- Produces: `candidate.VENDOR_FILTERS` (the exact recipe constant); `candidate.recompress_stream(payload: bytes) -> bytes` (recipe + alone-header size patch); `candidate.GateReport` frozen dataclass `(passed: bool, mode: str, payload_sha256: str, candidate_sha256: str, notes: tuple[str, ...])`; `candidate.decode_payload(view) -> bytes` (LZMA-decode the slot stream); `candidate.run_noop_gate(region: dict, blob: bytes) -> GateReport` running BOTH modes — carried first (rebuild with the original stream, assert byte-identity, that is the format proof), rebuilt second (re-compress, re-parse with `pack.parse_slot`, decoded payload must be byte-identical); `candidate.FormatUnknown(reason)` — the §6 refusal, raised by `run_noop_gate` when the region name is not `pack-slot` or the chain will not state.

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_candidate.py
import lzma

import pytest

from pare_firmware_mcp import candidate
from pare_firmware_mcp.formats import lzmaalone, pack
from tests.fixtures import synth_slot


def _slot_region():
    return {"region_id": "r00000000", "offset": 0, "size": synth_slot.SLOT_SPAN,
            "name": "pack-slot", "kind": "container", "confidence": "high",
            "provenance": "inference", "evidence": ()}


def test_carried_gate_proves_the_format_and_is_byte_identical():
    blob = synth_slot.build_slot(b"payload-" * 2048)
    report = candidate.run_noop_gate(_slot_region(), blob)
    assert report.passed is True
    carried = [n for n in report.notes if n.startswith("carried:")]
    rebuilt = [n for n in report.notes if n.startswith("rebuilt:")]
    assert carried and rebuilt
    assert report.notes[0].endswith("byte-identical")   # carried candidate == region


def test_rebuilt_candidate_stream_is_vendor_form():
    blob = synth_slot.build_slot(b"payload-" * 2048)
    view = pack.parse_slot(blob)
    payload = candidate.decode_payload(view)
    stream = candidate.recompress_stream(payload)
    info = lzmaalone.parse(stream, 0)
    assert info.dict_size == 0x02000000                 # vendor dict, spike Recommendation
    assert info.uncompressed_size == len(payload)       # explicit, python's -1 patched
    assert stream[:1] == b"\x5d"


def test_rebuilt_gate_round_trips_the_payload_exactly():
    blob = synth_slot.build_slot(b"payload-" * 2048)
    view = pack.parse_slot(blob)
    payload = candidate.decode_payload(view)
    new = pack.build_candidate_slot(view, candidate.recompress_stream(payload))
    view2 = pack.parse_slot(new)                        # re-parse with the same core
    assert candidate.decode_payload(view2) == payload


def test_region_without_a_stated_format_is_refused():
    region = dict(_slot_region(), name="unknown")
    with pytest.raises(candidate.FormatUnknown):
        candidate.run_noop_gate(region, b"\xff" * 1024)
```

- [ ] **Step 2: Run to see them fail** → FAIL
- [ ] **Step 3: Implement `candidate.py`** — module docstring quotes §6's rule and the spike Recommendation verbatim; `recompress_stream` is the Global-Constraints recipe with a comment citing spike Q1 ("python writes −1"); `run_noop_gate`: carried leg (`pack.parse_slot` → `build_candidate_slot` with the same stream → `== blob` or gate fails with reason `carried rebuild not byte-identical — map says what drifted`), rebuilt leg (`recompress_stream` → build → `parse_slot` re-parse → decode → payload equality; `pack.SlotOverflow` propagates as a gate failure with the numbers in the note); gate `notes` ordered `carried: …`, `rebuilt: …`; `candidate_sha256` = sha256 of the carried candidate.

- [ ] **Step 4: Run to pass** → PASS (4 tests)
- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/candidate.py tests/unit/test_candidate.py
git commit -m "feat(Phase 4): no-op round-trip gate (carried+rebuilt) and the vendor-form recompress recipe"
```

---

### Task 4: `plan(session, edits)` — declared edits, preflight report, plan store

Spec §4: `plan` answers "what will this edit set change, and what will it NOT be able to change" before anything is written. §6's refusal rule runs here too: a `plan` against a region the core cannot state is refused before preflight.

**Files:**
- Modify: `src/pare_firmware_mcp/candidate.py` (edit vocabulary + store), `src/pare_firmware_mcp/contract.py` (add `plan`), `src/pare_firmware_mcp/tools.py` (handler), `README.md` (one row), `tests/unit/test_contract.py` (EXPECTED gains `plan`; tier test: `plan` medium)
- Test: `tests/unit/test_candidate.py` (extended)

**Interfaces:**
- Consumes: Task 3 gate, Task 2 regions, Plan 1 carve cache + `_err/_ok`.
- Produces: `candidate.OPS = {"identity", "sub_bytes", "replace_file", "add_file", "delete_file"}`; `candidate.validate_edits(edits: list[dict], *, region: dict, payload: bytes | None) -> list[dict]` (named refusals: unknown op, `sub_bytes` on a non-container region, `expected_count` disagreeing with the actual occurrence count — the message carries both numbers; file ops accepted only for `jffs2`/`jffs2-node` regions and validated in Task 6); `candidate.apply_edits_payload(payload: bytes, edits: list[dict]) -> tuple[bytes, list[dict]]` (matches `[{op, matched, expected}]`); `candidate.store_plan(sess, plan_id, plan: dict)` / `candidate.load_plan(sess, plan_id) -> dict` at `{store_dir}/plans/{plan_id}.json`; `plan_id = uuid.uuid4().hex[:12]`; tools handler `plan(session, edits)`.

Contract spec (append verbatim in shape):

```python
    ToolSpec("plan", "medium",
             "STATIC (writes nothing outside session scratch). Declare the "
             "edit set for one region and get the preflight: per-edit match "
             "counts, payload size before/after-estimate, slot headroom, and "
             "the explicit list of what this pipeline will NOT change "
             "(unknown header fields carried unchanged; vendor compressed "
             "bytes not preserved under rebuild). Ops: identity; sub_bytes "
             "{pattern_b64, replacement_b64, expected_count}; replace_file / "
             "add_file / delete_file (filesystem regions only). Refuses "
             "regions whose format the worker cannot state (spec §6).",
             _in(session={"type": "string"}, region_id={"type": "string"},
                 edits={"type": "array", "items": {"type": "object"}})),
```

- [ ] **Step 1: Write the failing tests (append to tests/unit/test_candidate.py)**

```python
# append to tests/unit/test_candidate.py
import base64, json

from pare_firmware_mcp import session as session_mod, tools
from tests.fixtures import synth_slot


def asyncio_run(coro):
    import asyncio
    return asyncio.run(coro)


def _pack_session(tmp_path, monkeypatch):
    monkeypatch.setenv("PARE_FW_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("PARE_FW_STORE_MAX_BYTES", str(8 << 20))
    tools.STORE = session_mod.SessionStore.from_config()
    tools.SESSIONS = {}
    blob = synth_slot.build_slot(b"connect mqtt.cloud.example; " * 200)
    img = tmp_path / "slot.bin"
    img.write_bytes(blob)
    sess = tools.STORE.open(img)
    tools.SESSIONS[sess.session_id] = sess
    (sess.store_dir / "carve.json").write_text(json.dumps({
        "image_size": len(blob),
        "coverage": {"image_size": len(blob), "explained": len(blob),
                     "gap_bytes": 0, "gaps": [], "overlaps": []},
        "regions": [_slot_region()], "entropy_peaks": []}))
    return sess


def test_sub_bytes_preflight_counts_are_exact(tmp_path, monkeypatch):
    sess = _pack_session(tmp_path, monkeypatch)
    pat = base64.b64encode(b"mqtt.cloud.example").decode()
    rep = base64.b64encode(b"mqtt.local.test.").decode()
    out = json.loads(asyncio_run(tools.plan(
        sess.session_id, "r00000000",
        [{"op": "sub_bytes", "pattern_b64": pat, "replacement_b64": rep,
          "expected_count": 200}])))
    assert out["plan_id"]
    assert out["preflight"]["matches"] == [{"op": "sub_bytes", "matched": 200,
                                            "expected": 200}]
    assert out["preflight"]["payload_size"]["after_estimate"] != \
        out["preflight"]["payload_size"]["before"]   # 16 B shorter per hit
    assert any("carried unchanged" in w for w in out["preflight"]["will_not_change"])


def test_expected_count_mismatch_is_refused_with_both_numbers(tmp_path, monkeypatch):
    sess = _pack_session(tmp_path, monkeypatch)
    pat = base64.b64encode(b"mqtt.cloud.example").decode()
    out = json.loads(asyncio_run(tools.plan(
        sess.session_id, "r00000000",
        [{"op": "sub_bytes", "pattern_b64": pat,
          "replacement_b64": base64.b64encode(b"x").decode(),
          "expected_count": 7}])))
    assert "expected 7" in out["error"] and "found 200" in out["error"]


def test_unknown_op_and_file_ops_on_slots_are_named_refusals(tmp_path, monkeypatch):
    sess = _pack_session(tmp_path, monkeypatch)
    out = json.loads(asyncio_run(tools.plan(sess.session_id, "r00000000",
                                            [{"op": "carve_and_see"}])))
    assert "unknown op" in out["error"]
    out = json.loads(asyncio_run(tools.plan(sess.session_id, "r00000000",
                                            [{"op": "delete_file", "path": "/x"}])))
    assert "filesystem" in out["error"]              # not a filesystem region


def test_plan_is_stored_and_reusable(tmp_path, monkeypatch):
    sess = _pack_session(tmp_path, monkeypatch)
    out = json.loads(asyncio_run(tools.plan(sess.session_id, "r00000000",
                                            [{"op": "identity"}])))
    stored = candidate.load_plan(sess, out["plan_id"])
    assert stored["edits"] == [{"op": "identity"}]
    assert stored["region_id"] == "r00000000"


import pare_firmware_mcp.candidate as candidate  # keep at file top in committed form
```

- [ ] **Step 2: Run to see them fail** → FAIL
- [ ] **Step 3: Implement** — `validate_edits` decodes `pattern_b64/replacement_b64` (bad base64 is a named refusal), counts `payload.count(pattern)`; `plan` handler: region lookup from carve cache; `run_noop_gate` FIRST (the gate's `FormatUnknown` refusal applies at plan time too — §6); preflight dict exactly as the tests pin (`matches`, `payload_size {before, after_estimate}`, `slot_headroom: region["size"] - 320 - <current stream len>`, `will_not_change`: the four honest claims — unknown fields carried, vendor compressed bytes not preserved, recompressed stream size unknown until built (headroom above), edits land in the payload only — the PACK header bytes are never edited); store the plan with `mode` derived from edits (`identity` → carried; any sub_bytes → rebuilt).
- [ ] **Step 4: Run to pass** → PASS; full unit suite green
- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/candidate.py src/pare_firmware_mcp/contract.py src/pare_firmware_mcp/tools.py tests/unit/test_candidate.py tests/unit/test_contract.py README.md
git commit -m "feat(Phase 4): plan tool — declared edits, exact match counts, will-not-change honesty"
```

---

### Task 5: `candidate(session, plan_id, region_id, name)` — build, artifacts, manifest

The tool result is exactly the seven-field descriptor (`ARTIFACT_DESCRIPTOR_FIELDS`). The candidate image and its manifest are two `open_artifact` writes on the artifact root; everything else the tool says about the candidate lives in the manifest file. The manifest is what gets read at the bench before a `hardware_flash_*` approval (§6) — `not_understood` is §6's first-class field, and `FIRMWARE_NOT_UNDERSTOOD` (the seven strings from this plan's header, verbatim) is its exact content for Firmware-slot candidates.

**Files:**
- Modify: `src/pare_firmware_mcp/candidate.py` (`build_for_pack`, `build_manifest`, `FIRMWARE_NOT_UNDERSTOOD`), `src/pare_firmware_mcp/config.py` (+`artifact_root` from `PARE_FW_ARTIFACT_ROOT`), `src/pare_firmware_mcp/contract.py` (add `candidate` with reserved args), `src/pare_firmware_mcp/tools.py` (handler + `CONFIG = load_config()` at module level), `README.md`, `tests/unit/test_contract.py`
- Test: `tests/unit/test_candidate.py` (extended)

**Interfaces:**
- Consumes: `pare_worker_kit.open_artifact(root, slug, name, *, media_type, expect_drive_id, expected_size)` → writer with `write(b)` and `writer.descriptor` (the seven fields; kit docstring `artifacts.py:806-873`); `RESERVED_SLUG_ARG`/`RESERVED_DRIVE_ID_ARG`; Task 4 stored plan; Task 3 gate.
- Produces: `candidate.FIRMWARE_NOT_UNDERSTOOD: tuple[str, ...]` (exactly the header's 7 strings); `candidate.build_for_pack(sess, region: dict, plan: dict) -> tuple[bytes, dict]`; `candidate.build_manifest(sess, region, plan, *, mode, payload_before: bytes, payload_after: bytes, blob: bytes) -> dict` with keys `source_image_sha256`, `region`, `format` (`"PACK + legacy uImage + LZMA-alone + 0xFF padding (spike-corrected; no 7z)"`), `round_trip`, `rebuild`, `edits`, `diff`, `not_understood`, `notes`; tools handler `candidate(session, plan_id, region_id, name, project_slug=None, expected_drive_id=None)` returning `json.dumps(descriptor)` — nothing else — on success, `_err(...)` on refusal.

Contract spec (append):

```python
    ToolSpec("candidate", "medium",
             "Produces the rebuilt region image AS AN ARTIFACT: the result is "
             "the seven-field descriptor, never the bytes. Writes "
             "{name} (application/octet-stream) and {name}.manifest.json "
             "(application/json) under the artifact root. Refuses (named) "
             "when the region format cannot be stated, the plan's gate "
             "failed, the artifact root is undeclared, or the slot would "
             "overflow. READ THE MANIFEST's not_understood field at the bench "
             "before approving any hardware_flash_* of this artifact.",
             _in(session={"type": "string"}, plan_id={"type": "string"},
                 region_id={"type": "string"}, name={"type": "string"},
                 **{RESERVED_SLUG_ARG: {"type": "string"},
                    RESERVED_DRIVE_ID_ARG: {"type": "string"}}),
             produces=PRODUCES_ARTIFACT),
```

(`contract.py` import line grows to `from pare_worker_kit import PRODUCES_ARTIFACT, PRODUCES_RESULT, RESERVED_DRIVE_ID_ARG, RESERVED_SLUG_ARG` — kit constants, still inside the import allow-list.)

- [ ] **Step 1: Write the failing tests (append)**

```python
# append to tests/unit/test_candidate.py
import hashlib
from pathlib import Path

from pare_worker_kit.artifacts import ARTIFACT_DESCRIPTOR_FIELDS, SENTINEL_NAME


def _artifact_root(tmp_path, drive_id="test-drive"):
    root = tmp_path / "artifacts"
    root.mkdir()
    # Sentinel content is compared against expected_drive_id; if the kit's
    # own conformance tests (pare_worker_kit/tests) show a different exact
    # format, copy theirs — read the SENTINEL_NAME use in
    # pare_worker_kit/artifacts.py before hardcoding anything else.
    (root / SENTINEL_NAME).write_text(drive_id)
    return root


def _prepared_plain(tmp_path, monkeypatch, root):
    sess = _pack_session(tmp_path, monkeypatch)
    out = json.loads(asyncio_run(tools.plan(sess.session_id, "r00000000",
                                            [{"op": "identity"}])))
    if root is not None:
        monkeypatch.setenv("PARE_FW_ARTIFACT_ROOT", str(root))
    else:
        monkeypatch.delenv("PARE_FW_ARTIFACT_ROOT", raising=False)
    tools.STORE = session_mod.SessionStore.from_config()
    tools.CONFIG = config_mod.load_config()
    return sess, out["plan_id"]


def test_candidate_returns_exactly_the_descriptor(tmp_path, monkeypatch):
    root = _artifact_root(tmp_path)
    monkeypatch.setenv("PARE_FW_ARTIFACT_ROOT", str(root))
    sess, plan_id = _prepared_plain(tmp_path, monkeypatch, root)
    out = json.loads(asyncio_run(tools.candidate(
        sess.session_id, plan_id, "r00000000", "slot1.img",
        project_slug="proj", expected_drive_id="test-drive")))
    assert set(out) == set(ARTIFACT_DESCRIPTOR_FIELDS)      # nothing else travels
    blob = (root / "proj" / "slot1.img").read_bytes()
    manifest = json.loads((root / "proj" / "slot1.img.manifest.json").read_text())
    assert hashlib.sha256(blob).hexdigest() == out["sha256"]
    assert manifest["not_understood"] == list(candidate.FIRMWARE_NOT_UNDERSTOOD)
    assert manifest["format"].startswith("PACK")
    assert manifest["diff"]["candidate_sha256"] == out["sha256"]


def test_identity_candidate_is_the_region_byte_identical(tmp_path, monkeypatch):
    root = _artifact_root(tmp_path)
    monkeypatch.setenv("PARE_FW_ARTIFACT_ROOT", str(root))
    sess, plan_id = _prepared_plain(tmp_path, monkeypatch, root)
    asyncio_run(tools.candidate(sess.session_id, plan_id, "r00000000", "slot1.img",
                                project_slug="proj", expected_drive_id="test-drive"))
    assert (root / "proj" / "slot1.img").read_bytes() == sess.image_path.read_bytes()


def test_drive_id_mismatch_is_the_kits_verbatim_error(tmp_path, monkeypatch):
    root = _artifact_root(tmp_path, drive_id="real-drive")
    monkeypatch.setenv("PARE_FW_ARTIFACT_ROOT", str(root))
    sess, plan_id = _prepared_plain(tmp_path, monkeypatch, root)
    out = json.loads(asyncio_run(tools.candidate(
        sess.session_id, plan_id, "r00000000", "slot1.img",
        project_slug="proj", expected_drive_id="wrong-drive")))
    assert "drive id mismatch" in out["error"]      # kit message, surfaced verbatim


def test_missing_artifact_root_and_missing_injection_are_named(tmp_path, monkeypatch):
    monkeypatch.delenv("PARE_FW_ARTIFACT_ROOT", raising=False)
    sess, plan_id = _prepared_plain(tmp_path, monkeypatch, None)
    out = json.loads(asyncio_run(tools.candidate(
        sess.session_id, plan_id, "r00000000", "slot1.img",
        project_slug="proj", expected_drive_id="test-drive")))
    assert "artifact root" in out["error"]
    out = json.loads(asyncio_run(tools.candidate(
        sess.session_id, plan_id, "r00000000", "slot1.img")))
    assert "reserved artifact" in out["error"]      # daemon injection missing
```

(`_prepared_plain` sets the store env via `_pack_session`, then sets the artifact env per `root` (set when not None, deleted when None), rebuilds `tools.STORE`/`tools.CONFIG` AFTER the env changes, and builds the identity plan. Test-file imports needed: `from pare_firmware_mcp import config as config_mod`.)

- [ ] **Step 2: Run to see them fail** → FAIL
- [ ] **Step 3: Implement** — `config.Config` gains `artifact_root: Path | None` (`PARE_FW_ARTIFACT_ROOT`, empty → None; document as the out-of-process mirror of the daemon-side §5 refusal). `build_for_pack`: gate via `run_noop_gate` (refusal propagates); load plan; identity → carried blob (`build_candidate_slot` unchanged stream); sub_bytes → decode payload, `apply_edits_payload`, `recompress_stream`, `build_candidate_slot`, re-parse (`pack.parse_slot(blob)` before any artifact write — the §6 re-parse rule); `build_manifest` fills every pinned key; tool `diff` from payload_before/after + blob (`sha256`s, size deltas, `slot_size_delta = len(blob) - region["size"]` — 0 by construction since build pads to the slot span). Handler order (cheapest refusal first, `console_capture` precedent): session → plan → region kind → artifact root → reserved args → build (threaded) → two `open_artifact` writes (threaded; expected_size exact) → `json.dumps(descriptor)`. `ArtifactWriteError`/`ArtifactPathError` → `_err(str(exc))` verbatim.
- [ ] **Step 4: Run to pass** → PASS; full unit suite green
- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/candidate.py src/pare_firmware_mcp/config.py src/pare_firmware_mcp/contract.py src/pare_firmware_mcp/tools.py tests/unit/test_candidate.py tests/unit/test_contract.py README.md
git commit -m "feat(Phase 4): candidate tool — two artifacts, exact descriptor, full §6 manifest"
```

---

### Task 6: Data1 fresh-filesystem candidates (own reader + capability-gated mkfs.jffs2)

Spike Q2 verdict, operationalized: fresh filesystem images only (`mkfs.jffs2 -e 0x10000`), verified by the worker's own reader (host reader mis-assembles 1 of 4 from modern images — never a verification source), with the bench mount named in the manifest as the authoritative gate.

**Files:**
- Create: `src/pare_firmware_mcp/jffs2_write.py`
- Modify: `tests/fixtures/synth.py` (move the `dirent()`/`inode()`/`jffs2_fs()` helpers out of `tests/unit/test_jffs2.py` here — `test_jffs2.py` imports them; behavior unchanged), `src/pare_firmware_mcp/candidate.py` (dispatch + file-op validation), `src/pare_firmware_mcp/tools.py` (dispatch inside `candidate`), `README.md`
- Test: `tests/unit/test_jffs2_write.py`

**Interfaces:**
- Consumes: Plan 1 `jffs2.read_files` (reader), Task 11-of-Plan-1 extracted tree at `extracted/{region_id}/`, Task 9 probe, `subprocess`.
- Produces: `jffs2_write.ERASE_SIZE = 0x10000` (spike-confirmed erase size); `jffs2_write.stage_file_edits(sess, region, edits) -> Path` (a staging dir under `{store_dir}/staged/{plan_short}/`: copy of the region's extracted files with replace/add/delete applied; every `path` must be inside the region tree — escapes named; `source_path` must be an existing local file — named); `jffs2_write.build_fresh(staged_dir: Path, caps: list[probe.ToolInfo], region_size: int) -> tuple[bytes, list[str], list[str]]` → `(image_bytes, verified_file_names, findings)`; raises `jffs2_write.NoMkfs("mkfs.jffs2 not found on PATH")` and `jffs2_write.BuildError(reason)` (mkfs exit non-zero, output unreadable by own reader, size > region_size); pads to `region_size` with `0xFF`. `candidate.DATA1_NOT_UNDERSTOOD: tuple[str, ...]` (the two header strings); `build_for_jffs2(sess, region, plan, caps)` orchestration.

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/test_jffs2_write.py
import json, stat
from pathlib import Path

import pytest

from pare_firmware_mcp import candidate, jffs2_write, probe, session as session_mod, tools
from tests.fixtures import synth


def asyncio_run(coro):
    import asyncio
    return asyncio.run(coro)


def _fake_mkfs(tmp_path, fs_bytes: bytes) -> Path:
    """A stand-in for mkfs.jffs2: ignores everything but -o, writes the
    synthetic fs. The REAL tool's behavior on the golden layout is proven by
    the Task-8 regression tier, not here."""
    p = tmp_path / "mkfs.jffs2"
    p.write_text("#!/bin/sh\n"
                 "out=\"\"\nprev=\"\"\n"
                 "for a in \"$@\"; do [ \"$prev\" = -o ] && out=\"$a\"; prev=\"$a\"; done\n"
                 f"[ -n \"$out\" ] && cat {tmp_path / 'prebuilt.img'} > \"$out\"\n"
                 "exit 0\n")
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    (tmp_path / "prebuilt.img").write_bytes(fs_bytes)
    return p


def _jffs2_session(tmp_path, monkeypatch):
    monkeypatch.setenv("PARE_FW_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("PARE_FW_STORE_MAX_BYTES", str(8 << 20))
    tools.STORE = session_mod.SessionStore.from_config()
    tools.SESSIONS = {}
    fs = synth.jffs2_fs()
    img = tmp_path / "data1.bin"
    img.write_bytes(fs + b"\xff" * (4096 - len(fs) % 4096))
    sess = tools.STORE.open(img)
    tools.SESSIONS[sess.session_id] = sess
    region = {"region_id": "r00000000", "offset": 0, "size": len(fs),
              "name": "jffs2", "kind": "filesystem", "confidence": "inferred",
              "provenance": "inference", "evidence": ()}
    (sess.store_dir / "carve.json").write_text(json.dumps({
        "image_size": img.stat().st_size,
        "coverage": {"image_size": img.stat().st_size, "explained": len(fs),
                     "gap_bytes": img.stat().st_size - len(fs), "gaps": [], "overlaps": []},
        "regions": [region], "entropy_peaks": []}))
    (sess.store_dir / "extracted" / "r00000000").mkdir(parents=True)
    for name, content in synth.jffs2_file_map(fs):
        (sess.store_dir / "extracted" / "r00000000" / name.lstrip("/")).write_bytes(content)
    return sess, region, fs


def test_missing_mkfs_is_a_named_refusal(tmp_path, monkeypatch):
    sess, region, _ = _jffs2_session(tmp_path, monkeypatch)
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    with pytest.raises(jffs2_write.NoMkfs):
        jffs2_write.build_fresh(Path("unused"), probe.probe(), 4096)


def test_fresh_build_is_verified_by_the_own_reader(tmp_path, monkeypatch):
    sess, region, fs = _jffs2_session(tmp_path, monkeypatch)
    _fake_mkfs(tmp_path, fs)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    staged = tmp_path / "staged"
    staged.mkdir()
    for name, content in synth.jffs2_file_map(fs):
        staged.joinpath(name.lstrip("/")).write_bytes(content)
    image, verified, findings = jffs2_write.build_fresh(staged, probe.probe(), 4096)
    assert set(verified) == {"plain.cfg", "zlib.cfg", "rewritten.cfg"}
    assert len(image) == 4096                       # 0xFF-padded to region size
    assert image[len(fs):] == b"\xff" * (4096 - len(fs))


def test_candidate_dispatch_refuses_without_a_stated_plan(tmp_path, monkeypatch):
    # plan with replace_file whose path is not in the tree → named refusal
    sess, region, fs = _jffs2_session(tmp_path, monkeypatch)
    out = json.loads(asyncio_run(tools.plan(
        sess.session_id, "r00000000",
        [{"op": "replace_file", "path": "/nope.cfg",
          "source_path": str(tmp_path / "src.txt")}])))
    assert "not in the region tree" in out["error"]


import os  # keep at file top in committed form
```

(`synth.jffs2_file_map(fs) -> list[tuple[name, bytes]]` is the (name, chosen-version content) view of `jffs2_fs()` — implemented once in `synth.py` alongside the moved `dirent`/`inode` helpers, reusing `jffs2.read_files(fs, 0, len(fs))` so map and reader can never disagree.)

- [ ] **Step 2: Run to see them fail** → FAIL
- [ ] **Step 3: Implement** — `build_fresh`: probe lookup, else `NoMkfs`; `subprocess.run([mkfs.path, "-d", str(staged_dir), "-e", hex(ERASE_SIZE), "-o", str(out)], timeout=120)`; non-zero → `BuildError` with the tool's stderr tail; `jffs2.read_files` the produced image → verified names; verified set != staged set → `BuildError("own reader could not re-read the fresh image: …")` — a worker-side build the worker cannot read is refused, exactly the spike's lesson; size > region_size → `BuildError` with both numbers (before padding). `candidate.build_for_jffs2`: stage edits (or plain copy of the extracted tree for an identity plan), build, manifest with `DATA1_NOT_UNDERSTOOD` + `round_trip` carrying `"gate": "own-reader verification only; byte-identity impossible by design (spike Q2)"`. `plan` preflight for filesystem regions: match counts are per-file existence checks with the named outcome (`"replace_file /x.cfg: present"` / `"not in the region tree"`).
- [ ] **Step 4: Run to pass** → PASS; full unit suite green
- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/jffs2_write.py src/pare_firmware_mcp/candidate.py src/pare_firmware_mcp/tools.py tests/fixtures/synth.py tests/unit/test_jffs2.py tests/unit/test_jffs2_write.py README.md
git commit -m "feat(Phase 4): Data1 fresh-FS candidates — capability-gated mkfs.jffs2, own-reader verification, bench-gate manifest"
```

---

### Task 7: surface wiring — tiers, status artifact zone, README honesty note

**Files:**
- Modify: `src/pare_firmware_mcp/tools.py` (status gains the artifact-zone report), `src/pare_firmware_mcp/contract.py` (confirm final 13-tool surface), `README.md` (rows for `plan`/`candidate` + honesty paragraph), `tests/unit/test_contract.py`, `tests/unit/test_tools.py`

**Interfaces:**
- Consumes: Task 5 config.
- Produces: `status` result gains `"artifact": {"root": str|None, "present": bool, "drive_id": str|None}` (sentinel read when root present — the `bench_status` precedent shape, `pare-hardware-mcp/src/pare_hardware_mcp/tools.py:786-802`: declared / present / drive id from the sentinel, `None`s not guesses); `test_contract` final: `EXPECTED` = the 13 tools; tiers: `plan`/`candidate`/`extract` medium, rest low; produces: `candidate` → `PRODUCES_ARTIFACT`, rest → `PRODUCES_RESULT`; README tool table now lists all 13 with tiers.

- [ ] **Step 1: Write the failing tests (append to test_tools.py)**

```python
async def test_status_reports_the_artifact_zone(store, image, tmp_path, monkeypatch):
    root = tmp_path / "artifacts"
    root.mkdir()
    (root / SENTINEL_NAME).write_text("test-drive")
    monkeypatch.setenv("PARE_FW_ARTIFACT_ROOT", str(root))
    tools.CONFIG = config_mod.load_config()
    out = json.loads(await tools.load(str(image)))
    st = json.loads(await tools.status(out["session"]))
    assert st["artifact"]["root"] == str(root)
    assert st["artifact"]["present"] is True
    assert st["artifact"]["drive_id"] == "test-drive"


async def test_status_without_artifact_root_says_none_not_guessed(store, image, monkeypatch):
    monkeypatch.delenv("PARE_FW_ARTIFACT_ROOT", raising=False)
    tools.CONFIG = config_mod.load_config()
    out = json.loads(await tools.load(str(image)))
    st = json.loads(await tools.status(out["session"]))
    assert st["artifact"] == {"root": None, "present": False, "drive_id": None}
```

(imports: `from pare_worker_kit.artifacts import SENTINEL_NAME`, `from pare_firmware_mcp import config as config_mod`.)

- [ ] **Step 2: Run to see them fail** → FAIL
- [ ] **Step 3: Implement status fields; update README; run full suite** — README honesty paragraph, exact text:

```markdown
`candidate` results are descriptors, never bytes. The candidate image and its
manifest live on the artifact drive as two files. The manifest's
`not_understood` field is the complete list of what this worker could not
establish about the format — it must be read at the bench before any
`hardware_flash_*` approval of the candidate. The worker cannot brick anything;
what it can do is produce a bad image a later critical step trusts. The gate
and the manifest are its two defences (spec §5).
```

- [ ] **Step 4: Run to pass** — `.venv/bin/python -m pytest tests/unit -v` → PASS
- [ ] **Step 5: Commit**

```bash
git add src/pare_firmware_mcp/tools.py tests/unit/test_tools.py tests/unit/test_contract.py README.md
git commit -m "feat(Phase 4): status artifact-zone report; 13-tool contract pinned; README honesty note"
```

---

### Task 8: regression tier — the golden no-op candidate

The spike's strongest facts become pinned regression assertions: the golden Firmware1 partition re-parses as a `PACK` slot; its **carried** no-op candidate is byte-identical to the partition; its **rebuilt** gate passes (payload round-trips); the two factory slots are byte-identical (spike: `Firmware1.bin` sha256 equals `Firmware2.bin`).

**Files:**
- Modify: `scripts/regression_real_image.py`, `tests/unit/test_regression_script.py`

**Interfaces:**
- Consumes: the whole pipeline; `candidate.run_noop_gate`.
- Produces: script section `candidate gate` (runs when `PARE_FW_IMAGE` set): find the console `Firmware1` partition (or the scanned `pack-slot` region — require at least one, else failure); window = `data[start:end]`; `run_noop_gate` → failure entries `carried not byte-identical` / `rebuilt gate failed` if either leg fails; write `{store_dir}/candidate_gate.json` (the GateReport + a Firmware manifest preview) and print its path + the rebuilt candidate's sha256 line `rebuilt candidate sha256: <hex> — hand to bench` (no artifact writes: the regression tier runs with no artifact root, by design); if both `Firmware1` and `Firmware2` partitions exist in the dump, assert their windows are byte-equal.

- [ ] **Step 1: Write the failing tests** (append to `test_regression_script.py`)

```python
def test_window_helper_is_exact():
    assert regression.window(b"0123456789", 2, 5) == b"234"


def test_candidate_gate_facts_are_pinned():
    assert regression.CANDIDATE_GATE_REQUIRED is True
    assert regression.FACTORY_SLOTS_IDENTICAL is True
```

- [ ] **Step 2: Run to see them fail** → FAIL
- [ ] **Step 3: Implement `window(data, start, end)` and the gate section** (pinned constants `CANDIDATE_GATE_REQUIRED = True`, `FACTORY_SLOTS_IDENTICAL = True`; the section appends named strings to the same `failures: list[str]` the script already collects — the script must still print the full failure list and exit 1 on any).
- [ ] **Step 4: Run unit tests** — `.venv/bin/python -m pytest tests/unit -v` → PASS
- [ ] **Step 5: Human-run acceptance (documented, not CI):**

```bash
PARE_FW_IMAGE=/path/to/fixture/firmware/W25Q256FV_backup1.bin \
PARE_FW_LAYOUT=/path/to/fixture/uart_session.log \
PARE_FW_JFFS2_DIR=/path/to/fixture/jffs2-root-data1 \
.venv/bin/python scripts/regression_real_image.py
```

Expected: exit 0, with the `rebuilt candidate sha256: …` line printed. A carried-leg failure here is the §6 finding — it stops this plan and goes to the bench, exactly as the spike framed it.

- [ ] **Step 6: Commit**

```bash
git add scripts/regression_real_image.py tests/unit/test_regression_script.py
git commit -m "test(Phase 4): golden no-op candidate pinned — carried byte-identity, rebuilt gate, identical factory slots"
```

---

## Done-when checklist (whole plan)

- [ ] `.venv/bin/python -m pytest tests/unit -v` green on a host with **no** `mkfs.jffs2`/`7z` installed beyond what tests stub (capability-gated paths exercised by monkeypatch, never required).
- [ ] `python -c "import pare_firmware_mcp.contract"` clean in a bare environment (import rule unchanged; `candidate` spec uses only kit constants).
- [ ] Every Firmware candidate manifest equals the seven `not_understood` strings of this plan's header verbatim; Data1 manifests carry the two.
- [ ] A synthetic end-to-end run (`plan` identity → `candidate` → files on a temp artifact root with sentinel) reproduces: descriptor has exactly the seven kit fields; carried candidate byte-identical to the region; manifest present.
- [ ] The Task-8 human-run regression command exits 0 against the real fixture and printed the rebuilt candidate sha256 line; any failure was escalated to the bench as a finding, not patched around.
- [ ] README lists 13 tools with tiers matching `TOOL_SPECS` and carries the honesty paragraph.
- [ ] Nothing from `spike/`, no fixture bytes, no fixture paths in committed content.

---
