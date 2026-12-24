# pare-firmware-mcp — design

**Date:** 2026-12-23
**Status:** Designed and approved in conversation with Shane, 2026-12-23. Not implemented.
**Consumes:** the artifact mechanism (agent_core + `pare-worker-kit`), which already exists. Builds nothing new there.
**Sister specs:** PARE `2026-09-12-pare-hardware-mcp-design.md` — the bench, which owns dumping and flashing.
PARE `2026-12-21-static-to-apk-worker-rename-design.md:10-12` — where this worker was announced: *"A firmware
worker is planned next and is also static analysis... Workers whose job is opening one kind of file are named
for that file: `apk`, `firmware`."*
PARE `2026-09-06-arcticbase-artifacts-design.md:504-511` — cross-machine artifact transfer deliberately deferred.
**This spec does not un-defer it.**

## 1. What this worker is, and what it is not

**Decision A.** `pare-firmware-mcp` is an **analysis worker** in the `pare-apk-mcp` mould: it opens a firmware
image that already exists as a local file, and answers questions about it. Dumping and flashing stay on
`pare-hardware-mcp`, which is the worker physically wired to the Tigard, where the destructive family is already
forward-declared in `PARE/workers.yaml:253-254` as `hardware_flash_*` and `hardware_erase_*` at `critical`.

**Decision P1.** The worker runs as a **stdio worker on the analysis host** (today: this laptop; likely soon: the
inference host). `load` takes a **local file path**. A dump produced on `pare-bench` arrives by an ordinary copy.
32 MB is a one-second hop, and solving transfer properly is deferred work that this spec refuses to pull into its
own scope.

**The rule that makes the manual hop safe:** a loaded image's identity is its **`sha256`, never its path**, and a
copy is verified against the `sha256` in the descriptor it came from before any analysis begins. A mismatch is a
named refusal, not a warning. This rule is also what makes a produced candidate trustworthy later: *"this slot
image came from this golden dump."*

**Out of scope for this worker, absolutely:** any connection to a target, adapter, port, relay or bench. It cannot
brick anything. `pare-hardware-mcp`'s **no-hardware import rule** (`contract.py:9-12`) becomes this worker's
**no-device, no-binary import rule** (§8).

## 2. The target, and why it is the fixture

The design is anchored to a real device already worked by hand: a
camera base station, vendor defunct, owned outright. Facts recorded there, all read 2026-12-23:

| | |
|---|---|
| SoC | MediaTek/Ralink **MT7628** (`7628_MP`), MIPS, 575 MHz (`NOTES.md:16`) |
| Flash | **Winbond W25Q256FV**, 32 MB SPI NOR, JEDEC `ef 40 19` (`NOTES.md:18`) |
| Golden image | `firmware/W25Q256FV_backup1.bin`, 33,554,432 bytes, md5 `a7475fe70bfe4b6a39744622b443d096`, read 4× byte-identical (`NOTES.md:35-37`) |
| Layout source | the kernel's own print, `uart_session.log:107-116`: `Creating 9 MTD partitions on "raspi"`, `ALL` 0x0-0x2000000, `Bootloader`, `Config`, `Factory`, `Firmware1` 0x50000-0xc50000, `Firmware2`, `Data1`, `Data2`, `PADDING` |
| Kernel / fs | Linux **3.10.14**, squashfs + jffs2 (`NOTES.md:61`) |
| Userspace | no getty; init runs `/usr/sbin/autorun`, which raises the HaLow AP and an AWS S3 + MQTT client to `mqtt.cloud.example:443` (`NOTES.md:62-68`) |
| Goal | keep vendor kernel and rootfs, replace userspace; point MQTT at a local broker (`NOTES.md:81-88`) |

**A format fact recovered from file sizes, not from prose.** `firmware/slices/Firmware1.bin` is 12,582,912 bytes;
the 7z that binwalk pulled out of it is 12,582,592. The difference is exactly **320 = 0x140**. The slot is therefore
a 320-byte header followed by a 7z archive running to the slot end, and its extracted payload
(`_Firmware1.bin.extracted/140`) is 16,110,212 bytes. binwalk's name for that archive is `140` — read as hex or as
decimal the address differs by 180 bytes. **That is why the carve map carries typed numeric offsets and never
inherits a tool's filename as a fact.**

**Two things the current files cannot answer**, and are therefore map entries rather than assumptions: whether
`_Firmware1.bin.extracted/531507.gz` sits inside the slot or inside the unpacked payload; and what the 320-byte
slot header contains.

**Evidence of how the naive pipeline fails**, from the same directory, and the reason §4's design is shaped as it is:

- `_Data1.bin.extracted/` holds ~40 `2E00D4.zlib` / `.jffs2` fragments: binwalk carving a JFFS2 partition
  node-by-node into noise. The real answer is four files, which arrived separately in `jffs2-root-data1/`.
- `_Firmware1.bin.extracted/` holds `140`, `140.7z`, `531507.gz`: offset-named, untyped, no record that a Firmware
  slot is a 7z container holding kernel + rootfs.
- `ghidra_project.gpr` is **0 bytes** while `ghidra_project.rep/idata/00/~00000000.db/db.2.gbf` is
  **56,492,032 bytes**: consistent with importing a 12 MB compressed blob, auto-analysing it, and keeping nothing.
  Ghidra on a compressed container produced a 56 MB database and no findings.
- Four 1 MB reads (`backup_slow1.bin`, `backup_slow2.bin`, `W25Q80.V_backup1.bin`, `W25Q80.V_backup2.bin`) are
  wrong reads from a misidentified chip ID (`NOTES.md:39-40`). The chip fact `ef 40 19` ⇒ 32 MB is what falsifies
  them, and the console's `ALL` line independently confirms 32 MB.
- **`mqtt` occurs 0 times in `slices/Data1.bin`, 1 time in `slices/Firmware1.bin`, 4 times in its extracted
  payload**, and `jffs2-root-data1/Device.cfg` is a binary vendor record of serials and model strings, not a
  config holding a broker. **The cloud endpoint is inside the userspace in the Firmware slot.** Editing a config
  file in the writable data partitions cannot achieve the goal; the change must land in the slot.

**The fixture never enters the repo.** The dumps and console logs hold embedded AWS credentials, MQTT credentials
and TLS client certs (`NOTES.md:104-110`). Nothing under `fixture/` is committed here, and no test reads it in CI.

## 3. Architecture: the image session and the carve map

**Session.** `load(path)` opens an image session. Identity is the image's `sha256`. The session owns a working
directory keyed by that hash, so re-loading the same image neither re-scans nor re-extracts.

**Carve map — the worker's central object.** A set of regions, each with `offset`, `size`, `name`, `type`,
`confidence`, `provenance`, and the evidence that produced it. Three sources, each recorded, none privileged by
default:

1. **Console evidence** — a parsed MTD partition table, a U-Boot `mtdparts` / environment dump, or a vendor app's
   own prints. Exact offsets and names, from the device. Highest confidence *when it exists*.
2. **Image inference** — the deterministic core: magic and superblock parsing (JFFS2 node headers, squashfs
   superblock, UBI, 7z / gzip / LZMA headers, uImage-style headers), entropy profile, `0xFF` erase-run segmentation.
3. **Chip facts** — JEDEC ID ⇒ capacity, and anything else the image's own structure contradicts.

**Console layout evidence is optional input, not a guarantee.** The fixture table exists because four things were
all true: the target runs Linux, its kernel has an MTD driver for that SPI NOR, the console is verbose, and the
operator was listening at the right rate at the right millisecond. It is routinely absent: bare-metal MCUs have no
MTD layer; `quiet` in bootargs or a production log level suppresses it; consoles are enabled only in recovery mode;
a table may live in the U-Boot environment and never print unless boot is interrupted; and a printed table can
disagree with the image because the environment is stale. **Disagreement between console evidence and image
inference is a first-class finding, not something to average away.**

Under P1 this means `load` accepts a second, optional input: a **layout-evidence file** — a captured console log.
The bench already produces exactly such files (`hardware_console_capture`,
`pare-hardware-mcp/src/pare_hardware_mcp/contract.py:107-130`), and copying one beside a dump is a manual hop that
does not touch deferred transfer machinery.

**Coverage is part of the map.** The map reports which bytes are explained by regions and which are not.
*"Here are the nine partitions"* and *"here are the 1.7 MB I cannot account for"* are different claims, and only the
second sentence is honest about what was missed.

**Raw blob bytes never travel in a tool result.** Queries return regions, names, counts, hashes and small byte
windows.

## 4. Tool surface

Modelled on `pare-apk-mcp`'s shape (`src/pare_apk_mcp/contract.py:33-114`: `load` then narrow read tools), with the
tier split adjusted because this worker runs external processes. Wire names are `firmware_*`; contract names are
bare, per the `hardware_hardware_…` warning at `pare-hardware-mcp/src/pare_hardware_mcp/contract.py:3-7`.

| Tool | Tier | Returns |
|---|---|---|
| `load(image_path, layout_path?, expected_sha256?)` | low | session id, identity (`sha256`, size), chip/capacity facts if derivable, coverage summary, region table |
| `status(session)` | low | what is already computed (map cached? which regions extracted, where), plus the **capability probe**: which external extractors were found, at which version |
| `regions(session, region_id?, kind?)` | low | the map, or one region with its evidence |
| `extract(session, region_id)` | medium | summary of what now exists: total bytes, file count by type, top-level tree, and the named extractor + version. Idempotent: a second call returns the same tree, it does not re-run |
| `tree(session, path?, depth?, max_entries?)` | low | extracted-tree listing |
| `grep(session, pattern, glob?, max_hits?)` | low | hits with file, line, byte offset, bounded context |
| `read_file(session, path, from_line, max_bytes?)` | low | a text window, with truncation flags |
| `hash(session, path?)` | low | hashes of regions and extracted files |
| `strings(session, region_id?, path?, offset?, max?)` | low | strings from a region or file |
| `entropy(session, region_id?)` | low | entropy profile and peaks |
| `versions(session)` | low | component fingerprint: kernel / U-Boot / busybox / openssl / driver version strings. On this target this is the answer to "what is this thing and what is old in it" with no disassembly |
| `disassemble(session, region_id, address, max_instructions?)` | medium | bounded disassembly. **Round one is capstone only** — deterministic, fast, MIPS-capable, dependency-light. Ghidra headless is a later, distinct tool with a real budget, not a flag on this one |
| `plan(session, edits)` | medium | what a declared edit set will change, and what it will *not* be able to change, before anything is written |
| `candidate(session, plan_id, region_id)` | medium | a rebuilt region image, its manifest, its diff report and its `sha256`, written as an artifact |

**Two rules the whole surface obeys.**

1. **Bounded in the `console_read` way, not the trust-the-caller way.** Anything unbounded carries a default, a hard
   clamp, `limit_applied`, and `remaining`. Precedent is the hardware worker's read clamp (`ringbuffer.py:65`
   `MAX_READ_LIMIT`, applied at `tools.py:118`, as recorded in
   `pare-hardware-mcp/docs/superpowers/specs/2026-10-01-console-capture-artifact-design.md` §2 — quoted, not
   re-measured here).
2. **No blind carving.** Extraction always takes a `region_id`. There is no tool that means *"carve this and see"*.
   Every extracted tree, region type and version list names the tool and version that produced it.

**Considered and rejected, recorded so the absence is chosen rather than accidental:**

- **`diff`** — `hash` per region already answers *identical or not*; a structured diff is a larger tool for a
  question not yet asked. Deferred with this reason.
- **`extract_all`** — the forbidden "carve and see" tool.
- **verify / sign helpers** — deliberately absent until the bench answers what the vendor recovery updater
  verifies. Adding them now would be imagination.
- **a findings or notes tool** — PARE already has the workbench and the PAL vault. A third place for findings is
  fragmentation.

## 5. Storage zones, artifacts, wiring, tiers

**Three zones, not interchangeable.**

1. **The loaded image is read-only.** The worker never writes to a loaded path. This is `NOTES.md:37`'s
   *"Keep read-only as the bare-metal recovery baseline"* promoted to an invariant. A candidate is always a new file
   with a new hash, never an edited original.
2. **Session scratch** — `{firmware_store}/{sha256}/`: carve map, extracted trees, disassembly output.
   Regenerable from image + map, disposable, **not** the artifact drive. It needs a size cap and a `status` report
   of bytes held, because a 32 MB image extracts to a comparable amount, and the bench specs' `+partial`
   accumulation lesson is that unwatched caches fill disks.
3. **Artifacts (`produces: artifact`)** — only what must outlive the session or move machines: the candidate region
   image and its manifest/diff report; later a Ghidra-produced listing. Model-supplied `name`, written through the
   kit's `open_artifact`, result exactly the seven descriptor fields (`agent_core/agent_core/workers/artifacts.py:29`),
   no extras — the same discipline as `console_capture`.

**Wiring constraints, verified rather than assumed.** A stdio worker *can* produce artifacts, but:

- When `artifact_root` is set on a **stdio** worker, `artifact_host` **must** be declared explicitly; it cannot be
  defaulted, because stdio has no endpoint to derive one from (`agent_core/agent_core/workers/types.py:165-168`,
  restated as rule R9 at `:262-266`).
- `open_artifact` requires a `.bench-store-id` **sentinel at the root — a sentinel, not a mount**. So P1 means
  **two artifact roots on two machines, each with its own sentinel and its own drive id**: `/mnt/bench-store` on
  `pare-bench` (`PARE/workers.yaml:162-167`), and a new local root on the analysis host. They are not the same
  drive and must never carry the same id.
- A worker with `artifact_root: None` refuses every descriptor (`agent_core/agent_core/workers/artifacts.py:268-272`),
  so the declaration is load-bearing, not decorative.

**Tiers.** `low` for every read; `medium` for `extract`, `disassemble`, `plan`, `candidate`; nothing here is `high`
or `critical`. **This worker cannot brick anything** — bricking stays under `hardware_flash_*` at `critical`
(`PARE/workers.yaml:253-254`), behind a typed-justification prompt. What this worker *can* do is produce a bad
image that a later `critical` step trusts. Its two defences are §6's round-trip gate and the candidate manifest.

**The `workers.yaml` entry, as it will be added in PARE:** key `firmware`, `transport: stdio`, absolute `command`
into the PARE venv, `risk_default: high` (fail-closed floor — a floor of `medium` would let a tool that failed to
advertise a tier dispatch with no prompt, which is exactly the reasoning recorded at `PARE/workers.yaml:150-159`),
`autoload: true` (like `apk` at `:78-83`, whose schemas are cheap; unlike `hardware` at `:138-167`),
`capability_tags: [firmware, static, mips]`, plus `artifact_root`, `artifact_host` and `artifact_drive_id` —
all three required once `artifact_root` is set: `artifact_host` because a stdio worker has no endpoint to default
it from (`agent_core/agent_core/workers/types.py:165-168`), and `artifact_drive_id` because the kit compares every
artifact against the root's `.bench-store-id` sentinel (`pare_worker_kit/artifacts.py:272` `SENTINEL_NAME`, the
absent-sentinel message at `:487`, the drive-id mismatch at `:958`).

**The analysis host's artifact root does not exist yet, and creating it carries a rule.** Create the directory and
its `.bench-store-id` sentinel, then record the id into `workers.yaml` **by reading it back from the created
sentinel, never by typing it**, and re-read it whenever the drive changes — the rule
`PARE/workers.yaml:163-166` already states for the bench drive. Until that exists, `firmware` declares no
`artifact_root`, and §5's artifact-producing tools are refused by the daemon rather than silently writing somewhere
else (`agent_core/agent_core/workers/artifacts.py:268-272`). The three values are named here as **fields, not
literals**, because they depend on §1's unsettled choice of which machine runs the worker.

## 6. The candidate build, and its gate

**Decision M2.** Producing candidate images is in scope for this worker's first spec, not deferred.
**Decision N2.** The first target format is **a modified A/B Firmware slot** (12 MB), leaving the rest of the 32 MB
alone. Rollback is *"the other slot is still good"* plus the golden dump. N1 (a vendor-format package fed to the
HTTP recovery updater) is the safer destination **if** that updater accepts a self-built package — an unknown, and
therefore a measurement to run on the bench (§10), not something to design around. N3 (whole 32 MB) is maximum
control and maximum brick surface, and is not the first target.

**The gate: round-trip before edit.** The candidate machinery's first capability is not editing. It is a **no-op
candidate**: take a region, extract it, rebuild it *unmodified*, and compare against the original bytes.

- **Passes** — the format story for that region is complete enough to rebuild it, and edits on it can be trusted.
- **Fails** — that failure *is the finding*, and it is the answer to *"is N2 feasible on this target"*, obtained
  without touching the board.

**The rule:** the worker **refuses to build a candidate for a region whose format it cannot state**. It does not
emit a plausible-looking 12 MB blob.

**After round-trip passes:** apply the declared edits, rebuild with the tool and format the map recorded, recompute
the parts the worker actually parsed (length fields, uImage-style headers, squashfs superblock fields), **re-parse
the result with the same core that reads real images**, and report the file-level diff, the byte-size delta, and the
new `sha256`.

**Every candidate carries a manifest:** source image `sha256`; region id and offset range; extractor and version
used for the round-trip proof; rebuild tool and version; edits applied; and, as a first-class field, **what was not
understood**. That manifest is what gets read at the bench before a `hardware_flash_*` approval is granted.

**Unknowns that decide whether N2 ever passes its gate, listed rather than assumed away:**

1. What validates the 320-byte Firmware slot header: a length field, a checksum, or the vendor's model/serial record
   seen in `Device.cfg`.
2. Whether the kernel is a legacy `uImage` with a recomputable CRC or a raw LZMA blob.
3. How A/B selection works — a boot marker, an environment variable, a good-slot flag. A candidate the bootloader
   silently declines to boot is a failure that looks like success.
4. Whether the rebuilt rootfs filesystem's compression is one the 3.10.14 kernel's reader accepts, and whether the
   rebuilt size fits the slot and any length the loader expects.

**The named alternative, so the design does not corner us.** If round-trip never passes, the repurpose route is not
repacking but **overriding at boot** — U-Boot `tftp` / `init=/bin/sh`, or a JFFS2 overlay in `Data1` — which leaves
the vendor image intact and is entirely bench-side work. Proving that N2 is not worth attempting is a useful
outcome for this worker, not a failed one.

## 7. Phases, in order

**Phase 0 — the round-trip spike. Runs first, and it is a spike, not a feature.** Against the real fixture image,
by hand or in throwaway code, answer: can `Firmware1` be extracted and rebuilt byte-identically? Can `Data1`'s
JFFS2 be rebuilt at all? Output is an answer plus a recommendation; anything built stays labelled throwaway. This
gate decides between §6's N2 route and §6's override-at-boot route, and building candidate machinery before it is
the expensive order.

**Phase 1 — the deterministic core and the carve map**, with the synthetic-fixture suite (§8). No external binary
is required for this phase to pass. **`load` accepts only `image_path` in Phase 1**; the `layout_path` argument arrives with Phase 3's parser, so no version of `load` ever accepts a layout file the worker cannot yet read.

**Phase 2 — extraction and the tree queries** (`extract`, `tree`, `grep`, `read_file`, `hash`, `strings`,
`entropy`, `versions`), with the capability probe.

**Phase 3 — layout evidence from a console log**, and the disagreement finding when console evidence and image
inference conflict.

**Phase 4 — candidate build**, entered only with Phase 0's answer.

**Phase 5 — `disassemble` via capstone.** Bounded, narrow, aimed at one binary (`/usr/sbin/autorun`) rather than at
the image. Ghidra headless is not in these phases; it earns its place only if Phase 5 shows a question capstone
cannot answer.

**Plan shape.** Plan 1 covers Phase 0, then Phases 1–3. **Phase 4 gets its own plan, written only after Phase 0
reports**, because what it must build depends on the answer: a passing round-trip yields a rebuild story, a failing
one yields §6's override-at-boot recommendation and a worker that never advertises candidate capability.

## 8. Testing, CI, and the import rule

**The import rule.** `contract.py` imports nothing that touches a filesystem path, an external binary, or an image,
because PARE's CI imports the contract module on a runner with no bench in order to validate risk pins against real
tool names — the existing rule for the hardware worker (`pare-hardware-mcp/src/pare_hardware_mcp/contract.py:9-12`).
The concrete test for this repo: the contract module imports cleanly with no `binwalk`, `unsquashfs`, `mksquashfs`
or `capstone` installed. A skip here is a silent skip of the pin check, which is the failure that rule exists to
prevent.

**The unit corpus is a synthetic image the test builds itself**, containing exactly the structures the core claims
to parse: `0xFF` erase runs, a couple of genuine JFFS2 node headers, a squashfs superblock, a 7z and a gzip and an
LZMA header, a uImage-style header with a **deliberately wrong** CRC, and a fake MTD console log for the layout
parser. The valuable assertions are counter-tests:

- a truncated superblock is reported as **truncated**, not absent;
- a JFFS2 node whose CRC disagrees is low-confidence **and named**;
- overlapping regions are reported as overlapping, not merged;
- coverage arithmetic sums to the byte count exactly;
- the layout parser accepts `uart_session.log`-shaped text and refuses to guess from text that is not a partition
  table.

**One tier that is not a unit test.** A script in this repo, never run in CI, driven by an env-var path to the real
image, asserting facts **already verified by hand**: nine partitions matching `uart_session.log:108-116`; Firmware1
= 320-byte header then 7z to slot end; `Data1` → four `.cfg` files; the four 1 MB reads flagged as inconsistent with
a 32 MB capacity; `mqtt` present in Firmware1's payload and absent from `Data1`. Already-known answers are the best
regression suite available here: if the map drifts from them, the worker is wrong.

**Tooling measured on this host, 2026-12-23:** `binwalk` present; **`unblob` absent**; Ghidra present as a snap
(`~/snap/ghidra`); `qemu-system-*` is x86 only (**no MIPS**); `openocd` absent. The capability probe exists because
this list is a property of whichever machine the worker runs on, and it changes.

## 9. Inherited and hardware-side constraints

- **`sha256` is integrity, not authenticity.** Inherited in full from PARE
  `2026-09-12-artifact-wiring-design.md` §9 via `2026-10-01-console-capture-artifact-design.md` §9: a descriptor
  attests that a file is the file it names. It does not attest that the bytes are the target's flash contents.
  That claim belongs to the bench — the operator-declared device plus the `console_open` serial assertion — and to
  nothing in this worker.
- **A dump is not a firmware image.** A raw SPI read may be a filesystem directly, a vendor container, a
  fixed-offset layout, or an image full of `0xFF` erase runs. §3's map is the response.
- **Dumping this target is a sequence with a physical precondition**, not a command: hold the CPU in reset, read the
  SPI NOR with the host driving the bus, release. It belongs to `pare-hardware-mcp` as one encapsulated tool plus an
  operator-visible precondition — never `spi_read` primitives. Recorded here because §1's boundary is what assigns
  it, and because a dump whose reset was released mid-read is a dump that silently differs from the chip.

## 10. Open items this spec does not close

1. **Does the vendor HTTP recovery updater verify a package** (signature, HMAC, model/serial binding)? Bench
   measurement. It decides whether N1 becomes the destination, and it gates the verify/sign helper §4 refused to
   invent.
2. **What the 320-byte Firmware slot header is**, and what validates it. Phase 0.
3. **How A/B slot selection works.** Phase 0.
4. **Whether `unblob` is wanted as an extractor** (its handlers shell out to helper binaries too, so adopting it is
   a capability-probe entry, not a dependency swap).
5. **PARE-side wiring** (§5's entry, the `pare/prompts/system.md` paragraph — decision **D4**: firmware tools work on
   *local files* the operator copied from the bench, and this worker cannot touch a target) lands in PARE, not here.
6. **Not this spec's bug, worth naming:** `pare-hardware-mcp/README.md:7` claims *"eight tools"* while
   `contract.py` now carries thirteen. A stale count in a README is how an operator stops trusting the README.

## 11. Provenance

**Read on 2026-12-23, first-hand:** `fixture/NOTES.md` (all 110 lines); `fixture/uart_session.log:107-117`;
sizes and names under `fixture/firmware/` and `fixture/firmware/slices/`; `pare-hardware-mcp/src/pare_hardware_mcp/contract.py`
(all 161 lines); `pare-hardware-mcp/README.md`; `pare-apk-mcp/src/pare_apk_mcp/contract.py` (tool list);
`agent_core/agent_core/workers/types.py:147-179` and `:249-272`; `agent_core/agent_core/workers/artifacts.py:29`,
`:220-234`, `:268-272`; `PARE/workers.yaml:2-27`, `:78-83`, `:103-124`, `:136-167`, `:211-254`;
`PARE/pare/prompts/system.md:158-191`; `PARE/docs/superpowers/specs/2026-09-12-pare-hardware-mcp-design.md:1-70`;
`2026-12-21-static-to-apk-worker-rename-design.md` (all 84 lines);
`2026-09-06-arcticbase-artifacts-design.md:495-544`. Byte-level greps over `slices/Data1.bin`,
`slices/Firmware1.bin` and `slices/_Firmware1.bin.extracted/140` for `mqtt` (0 / 1 / 4 hits).
**Quoted rather than re-measured:** the `ringbuffer.py:65` / `tools.py:118` read clamp and the artifact-wiring §9
inheritances, both taken from `pare-hardware-mcp`'s own 2026-10-01 spec, which cites them with its own provenance
list. A reader who needs those line numbers should re-read them from that spec's source, not trust this file.
