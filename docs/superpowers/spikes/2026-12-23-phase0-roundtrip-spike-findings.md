# Phase 0 round-trip spike — findings and recommendation

**Date:** 2026-12-23. **Spec:** `docs/superpowers/specs/2026-12-23-pare-firmware-mcp-design.md` §7 Phase 0.
**Ran against:** `/path/to/fixture/firmware/` (throwaway probe scripts; nothing from fixture/ is in this repo).
**Method:** throwaway probes `spike/test_s1…test_s4` (untracked, labelled throwaway, never committed) + direct
byte probes. All findings verified by re-running. This document is the durable output; the scripts are disposable.

**Fixture identities (hashes, not blobs):** golden dump `W25Q256FV_backup1.bin` sha256
`ca0f57d28f18bbe1bd62a0e060b6a168f50ede73ec42b507504a8ee58d2d32a0`; `Firmware1.bin` sha256 `c6e95720d084ffc7…`
— **identical to `Firmware2.bin`**: the factory A/B slots are byte-identical; `Data1.bin` `2a07962f…`, `Data2.bin` `53634640…` (differ).

## Q1 — Can Firmware1 be extracted and rebuilt byte-identically?

**Slot map (both slots, verified):**

| Offset | Len | What |
|---|---|---|
| 0x000 | 256 | vendor image header, magic `PACK` (U-Boot carries the string at Bootloader.bin@0x1bec4) |
| 0x100 | 64 | **legacy uImage header**, name `Linux Kernel Image`, kernel/lzma, data 11,302,811 B, load 0x80000000, entry 0x802ecb00 — matches the console print exactly; **hdr CRC recomputable** (`zlib.crc32`, BE, zeroed field); **data CRC = crc32(compressed stream)** ✓ recomputable |
| 0x140 | 11,302,811 | payload compressed as **LZMA-alone** (liblzma layout: props `5d` | dict **LE** u32 = 0x02000000 = 32 MiB | uncompressed size LE u64 = 16,110,212) — decodes with stdlib `python-lzma` to a 16,110,212-byte payload byte-identical to binwalk's `140` |
| 0xAC78DB | 1,279,781 | 100% `0xFF` padding |

- **There is no 7z archive anywhere in the image.** binwalk's `140.7z` is a raw carve byte-identical to
  `slot[320:]`, mislabelled `.7z`. Spec §2's "7z container" is corrected: **320-byte header + uImage + LZMA-alone + FF padding**.
- `531507.gz` is a **binwalk false positive**: binwalk names carves in hex; 0x531507 = 5,444,871 dec = a
  coincidental `1f8b 08` inside the compressed stream. It does not gunzip ("invalid block type") and is absent
  from the payload. Spec §2's open question resolves: it sits in the *slot* (compressed region) as noise.
- Payload contents: kernel binary (`Linux version 3.10.14 (root@ubuntu) …` string at 3,104,860); Ralink
  calibration `IKCFG_ST` at 3,113,152 with a small gzip member at 3,113,160 (38 KB of text); `cpio-newc` magic at
  3,536,124 (embedded initramfs candidate, consistent with `root=/dev/ram0` + `## No initrd`); `8519` byte pairs ×108
  (embedded jffs2-looking content, unresolved); **no squashfs magic anywhere in the image**.
- **Extraction: ✓** (python-lzma, stdlib). **Re-compression: never byte-identical** to vendor bytes (python presets give
  11,284,286–12,276,830 B vs vendor 11,302,811 B). **Byte-identical no-op rebuild: ✓ only by carrying the original
  stream through unmodified.**
- **No-op candidate demonstrated end-to-end:** pack header (size @0x04 patched) + uImage header (size, data-CRC, hdr-CRC
  recomputed) + python-LZMA re-compression + `0xFF` padding to 12,582,912 → re-parses with the same core (uImage CRC
  matches), stream decodes back to the *byte-identical payload*, fits the slot. Candidate sha `4c7098cc…` ≠ golden (as
  expected for a re-compression).
- Loader check chain (U-Boot strings): boot path verifies uImage magic / `Bad Header Checksum` / `Bad Data CRC`
  (all recomputable); LZMA failure prints `LZMA ERROR %d - must RESET board to recover`. The **HTTP recovery/OTA
  path additionally checks `firmware head crc` and `firmware MD5`** (algorithms open — see Q3).

## Q2 — Can Data1's JFFS2 be rebuilt at all?

- Data1 is JFFS2 in the **old (v1-era) node layout**: every node magic is 0x1985 (`85 19`) with a *type* field after it
  (dirent 0x01E0, cleanmarker-type 0x0320); modern magics 0x1981/1982/1983 occur **zero** times. Erase size
  **0x10000 confirmed** (48 cleanmarkers exactly on 64 KiB boundaries). Dirent versions 3/4/5 → rewritten files →
  obsolete nodes: **byte-identical rebuild is impossible by design** (log-structured history + vendor v1 layout).
- Modern host `jffs2reader` **reads the golden Data1 fully**: lists all 4 files; `-f /<name>` extracts all four sha-identical
  to `jffs2-root-data1/`.
- `mkfs.jffs2` (mtd-utils, present: mkfs.jffs2/sumtool/jffs2reader/flashcp) rebuilds a functional image from the 4 files:
  **all four dirents are present in the written image** (verified by byte search), but this host `jffs2reader` reassembles
  only 3 of 4 from modern images (`ArmSchedule.cfg` rc=255, independent of compression: reproduced with
  `--compression-mode=none`) → **reader quirk, not mkfs fault**. Authoritative validation requires a kernel mount (bench).
- **Verdict: functional rebuild — YES** (device kernel 3.10.14 reads modern v2 nodes natively; Data1 candidates are
  *fresh filesystem images*, never diff-patched goldens). Byte-identical — NO. Host tooling cannot fully self-verify:
  Phase 4 must either grow the worker's own JFFS2 reader (also needed for v1 parsing) or gate Data1 candidates on a bench mount.

## Q3 — The 320-byte slot header (§6 unknowns 1–3)

| Offset | Value | Meaning |
|---|---|---|
| 0x00 | `PACK` | magic; compared by U-Boot (string at Bootloader.bin 0x1bec4, in `FIRMWARE UPGRADING` context) |
| 0x04 | LE u32 = 11,302,875 | image length = 64 + uImage data size ✓ recomputable |
| 0x08 | u32 = 0x55E07AE0 | unknown |
| 0x0C | LE u32 = 1090 | firmware **version** — used by `find a backup OTA Firmware, version=%d` |
| 0x10–0x1F | `57d1d98276bc71a1a0cfd2692ce019d1` | head checksum (OTA prints `firmware MD5 error!`, `OTA MD5_head/MD5_calc`); md5/sha1/sha256 of {stream, stream_consumed, payload, kernel head, whole slot} all fail — **algorithm open** |
| 0x20 | `Firmware` + NULs | image name; U-Boot has `name="firmware"` / `Upgrade type: firmware` |
| 0xFC | `a340edd3` | `firmware head crc` candidate; crc32(hdr[:k]) for k∈240..256 × LE/BE all fail — **algorithm open** |
| 0x100 | — | legacy uImage (Q1) |

- **Unknown 1 (what validates the header):** the *boot path* verifies only uImage magic/hdr-CRC/data-CRC — all recomputable.
  `head crc` @0xFC and the head-MD5 @0x10 belong to the *HTTP-recovery/OTA path* (N1), not the N2 SPI-write path.
- **Unknown 2 (uImage vs raw LZMA):** **both** — a legacy uImage (recomputable CRC ✓) wrapping a raw LZMA-alone stream.
- **Unknown 3 (A/B selection):** no env var, no marker: Config.bin has no env magic (75% erased — `using default
  environment` confirmed; default env incl. `bootcmd=tftp` is baked into Bootloader.bin), Factory.bin 100% `0xFF`, and the
  console's 128-byte `FF…01@0x10` dump matches nothing in the flash image (U-Boot RAM structure). Model from U-Boot
  strings: boot Firmware1; on failure `Boot Linux fail, try to recover firmware… find a backup OTA Firmware, version=%d…
  recovery to flash… RECOVERY OK` → fallback slot is Firmware2, selection keyed on the @0x0C version field. Exact
  preference semantics remain open — bench measurement, not a design blocker for N2.

## Corrections to spec §2's recorded measurements

- `mqtt` counts are case-sensitive: lowercase-only gives 0/0/0; case-insensitive gives **Data1 0 / Firmware1.bin 1 /
  payload 7** (the spec's "0/1/4" mixed cases). The regression script must pin the 0/1/7 case-insensitive values.
- Full-dump scan: exactly **two** `PACK` images (0x50000, 0xC50000) and two uImage magics; no hidden third image.
- Bootloader strings near 0x1e7f8 include `STK00001` and a base64 `U2FsdGVkX1…` (OpenSSL `Salted__`) — the vendor
  recovery package may be encrypted; feeds §10 open item 1 (bench question, not a blocker).

## Recommendation (the §7 gate answer)

**N2 (modified A/B Firmware slot) is feasible on this target; proceed to Phase 4 planning.** The format story for the
Firmware slot is complete: header fields on the boot path are all recomputable, extraction and no-op candidate rebuild
were demonstrated end-to-end with stdlib tools. Phase 4's rebuild pipeline: patch payload → re-compress with python-lzma
`FORMAT_ALONE`, **dict 0x02000000 to match the vendor, and write the alone header in vendor form** (explicit uncompressed
size LE; python writes −1) → recompute uImage data-size/data-CRC/hdr-CRC and pack length @0x04 → 0xFF-pad to slot size →
re-parse with the core before writing. Three bench-side unknowns to close, none blocking planning: (1) U-Boot's LZMA
decoder accepts python-lzma's stream/dict; (2) head-crc/MD5 are *not* checked on the boot path (assumed from string
context — verify by booting once); (3) recovery version-semantics for A/B. If any fails, fall back to §6's
override-at-boot route. Byte-identical rebuild after re-compression is impossible; the candidate manifest's
*"what was not understood"* field carries that honestly.

Data1: candidate = fresh JFFS2 filesystem (`mkfs.jffs2 -e 0x10000`), byte-preservation abandoned; Phase 4 needs the
worker's own JFFS2 reader (v1 and v2 layouts) because host tooling mis-verifies (proved both directions here).

## Throwaway inventory (not committed; delete any time)

- `spike/` in this repo (untracked): `test_s1_fw1_structure.py`, `test_s2_roundtrip.py`, `test_s3_data1_jffs2.py`
  (superseded), `test_s3b_jffs2_reverse.py`, `test_s3c_mkfs_probe.py`, `test_s4_ab_and_fields.py` — hardcoded
  fixture paths, CI-hostile by design; the durable §8 regression tier is a Phase-1 build.
- `/tmp/opencode/phase0/out/` — rebuild probe images (`b_e64k.img`, `probe_cm.img`, …).
- Nothing from `fixture/` was copied, moved, or committed; fixtures were only ever opened for reading.
