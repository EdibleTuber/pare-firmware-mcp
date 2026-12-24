# Phase 0 round-trip spike — findings and recommendation

**Date:** 2026-12-23. **Spec:** `docs/superpowers/specs/2026-12-23-pare-firmware-mcp-design.md` §7 Phase 0.
**Ran against:** `/path/to/fixture/firmware/` (throwaway probe scripts; nothing from fixture/ is in this repo).
**Method:** throwaway probes `spike/test_s1…test_s4` (untracked, labelled throwaway, never committed) + direct
byte probes. All findings verified by re-running. This document is the durable output; the scripts are disposable.

**Fixture identities (hashes, not blobs):** golden dump `W25Q256FV_backup1.bin` sha256
`ca0f57d28f18bbe1bd62a0e060b6a168f50ede73ec42b507504a8ee58d2d32a0`; `Firmware1.bin` sha256 `c6e95720d084ffc7…`
— **identical to `Firmware2.bin`**: the factory A/B slots are byte-identical; `Data1.bin` `2a07962f…`, `Data2.bin` `53634640…` (differ).

**Corrected 2026-12-23 (second pass).** The JFFS2 section, the payload contents and the Data1 recommendation below were wrong and have been rewritten. The JFFS2 node types had been read byte-swapped, which led to a "v1 layout" that does not exist and to blaming the host `jffs2reader`. The payload's compressed initramfs had been missed. The slot layout and the no-op rebuild stand.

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
- Payload contents: kernel binary (`Linux version 3.10.14 (root@ubuntu) …` string at 3,104,860); kernel config `IKCFG_ST` at
  3,113,152 with a gzip member at 3,113,160 (38 KB of text); and an **LZO-compressed (lzop) initramfs at 0x3f4728**: 115 blocks,
  ending at 0xf5c7d1, 29,932,544 bytes unpacked, a `cpio` newc archive of 735 entries including `usr/sbin/autorun`. This is the
  root filesystem. The `070701` at 3,536,124 is a string in the kernel's unpacker, not an archive. No squashfs (`hsqs`) anywhere.
- The broker hostname occurs 0 times in the payload and once in the unpacked initramfs, in `home/cube` (1,972,268 B).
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

- Data1 is **standard little-endian JFFS2**: magic 0x1985 with node types 0xE001 (dirent), 0xE002 (inode) and 0x2003
  (cleanmarker), as in Linux `jffs2.h`. Erase size 0x10000. Most inode nodes are obsolete: the kernel clears the ACCURATE bit in
  place, so their type reads 0xC002. File data is zlib-compressed. A byte-identical rebuild from the files alone is not possible,
  because the image carries that history.
- A reader written from `jffs2.h`, checking every CRC, recovers all 4 files (three `.cfg` and `UserOperation.bin`)
  byte-identical to `jffs2-root-data1/`.
- The same reader recovers all 4 files from a fresh `mkfs.jffs2 -l -e 0x10000` image, so `mkfs.jffs2` output is sound. The
  earlier `jffs2reader` failure on `ArmSchedule.cfg` was not re-investigated.
- **Verdict: functional rebuild YES**, byte-identical NO. The worker's own reader can verify a rebuilt image on the host. A kernel
  mount on the bench is still the final check.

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

- `mqtt` counts depend on case: case-sensitive gives 0/0/0; case-insensitive gives **Data1 0 / Firmware1.bin 1 / payload 7**. The
  payload hits are fragments of LZO-compressed data. The regression script must pin the case-insensitive values.
- Spec §8's "`Data1` → four `.cfg` files" is three `.cfg` files and `UserOperation.bin`.
- Full-dump scan: exactly **two** `PACK` images (0x50000, 0xC50000) and two uImage magics; no hidden third image.
- Bootloader strings near 0x1e7f8 include `STK00001` and a base64 `U2FsdGVkX1…` (OpenSSL `Salted__`) — the vendor
  recovery package may be encrypted; feeds §10 open item 1 (bench question, not a blocker).

## Recommendation (the §7 gate answer)

**N2 (modified A/B Firmware slot): the slot container can be rebuilt. Editing userspace also needs an LZO initramfs repack, which is not yet demonstrated.** The format story for the
Firmware slot is complete: header fields on the boot path are all recomputable, extraction and no-op candidate rebuild
were demonstrated end-to-end with stdlib tools. Phase 4's rebuild pipeline: patch payload → re-compress with python-lzma
`FORMAT_ALONE`, **dict 0x02000000 to match the vendor, and write the alone header in vendor form** (explicit uncompressed
size LE; python writes −1) → recompute uImage data-size/data-CRC/hdr-CRC and pack length @0x04 → 0xFF-pad to slot size →
re-parse with the core before writing. Three bench-side unknowns to close, none blocking planning: (1) U-Boot's LZMA
decoder accepts python-lzma's stream/dict; (2) head-crc/MD5 are *not* checked on the boot path (assumed from string
context — verify by booting once); (3) recovery version-semantics for A/B. If any fails, fall back to §6's
override-at-boot route. Byte-identical rebuild after re-compression is impossible; the candidate manifest's
*"what was not understood"* field carries that honestly.

Data1: candidate = fresh JFFS2 filesystem (`mkfs.jffs2 -l -e 0x10000`), verified with the worker's own reader.

## Throwaway inventory (not committed; delete any time)

- `spike/` in this repo (untracked): `test_s1_fw1_structure.py`, `test_s2_roundtrip.py`, `test_s3_data1_jffs2.py`
  (superseded), `test_s3b_jffs2_reverse.py`, `test_s3c_mkfs_probe.py`, `test_s4_ab_and_fields.py` — hardcoded
  fixture paths, CI-hostile by design; the durable §8 regression tier is a Phase-1 build.
- `/tmp/opencode/phase0/out/` — rebuild probe images (`b_e64k.img`, `probe_cm.img`, …).
- Nothing from `fixture/` was copied, moved, or committed; fixtures were only ever opened for reading.
