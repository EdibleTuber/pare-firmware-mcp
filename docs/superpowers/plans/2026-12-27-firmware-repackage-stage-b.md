# Firmware Repackager (Stage B) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `plan` and `candidate` to `pare-firmware-mcp`, so a list of file edits becomes a rebuilt Firmware slot image and a manifest.

**Architecture:** Three format modules rebuild one layer each: LZO blocks and the lzop stream, the cpio archive, and the `PACK` slot. `repack.py` joins them, starting with a no-op rebuild that must match the original archive. The two handlers in `tools.py` store a plan in session scratch and write the result through the kit's `open_artifact`.

**Tech Stack:** Python >= 3.12 stdlib, `ctypes` with `liblzo2.so.2`, `mcp`, `pare-worker-kit` v0.3.0. No new Python dependencies.

**Spec:** `docs/superpowers/specs/2026-12-27-firmware-repackage-design.md`, §5 and §8. Stages A and C are not in this plan.

## Global Constraints

- Work on a new branch from `origin/main` after PR #3 (`fix/extract-paths`) merges. Both change `tools.py`.
- `contract.py` imports only `dataclasses`, `typing`, `pare_worker_kit` and `limits`.
- Tool names are bare: `plan`, `candidate`. Both are `medium`. `candidate` has `produces=PRODUCES_ARTIFACT`.
- The loaded image is never written to. Read it only through `ImageSession.read_image()`.
- Refusals are named and come before any artifact is written. An unknown format is refused.
- The no-op archive must equal the original byte for byte before any edit is applied.
- An archive larger than the original is refused. A smaller one is padded with zeros to the original length.
- Unknown `PACK` fields (`0x08`, `0x10` to `0x1F`, `0xFC`) are carried unchanged.
- liblzo2 is loaded on first use. Without it, `plan` and `candidate` refuse and every other tool works.
- Nothing from the real dump goes in the repo, a reply, a manifest or a test: no file contents, keys, hostnames or `patch_bytes` values.
- Each tool call must finish within PARE's 60 s call timeout. The same work took about 10 s in the measurement script.
- Docs, comments and commit messages: plain statements, no em dashes.
- Commit messages end with the attribution lines in force for the session.

## Review Focus

1. **The path is copied from another tool's reply** (`r00050140/rootfs/home/cube`). It is accepted and means `home/cube`. Task 5.
2. **A source file changes between `plan` and `candidate`.** The image holds what was planned. Task 6.
3. **The dump was loaded without a layout, or the caller gives the kernel's region id.** The refusal names what to do. Task 6.
4. **`text` reaches the file exactly as given.** No newline is added and line endings are kept, since a changed shebang line stops a script from running. Task 5.
5. **The image write fails after the manifest was written.** The error says so, and a retry under another name works. Task 7.

## File Structure

```
src/pare_firmware_mcp/formats/lzo.py    new: liblzo2 through ctypes, one block at a time
src/pare_firmware_mcp/formats/lzop.py   + pack(): a stream in the form of an existing one
src/pare_firmware_mcp/formats/cpio.py   + records(), make(), join(): lossless archive access
src/pare_firmware_mcp/formats/pack.py   new: PACK slot, parse and build
src/pare_firmware_mcp/repack.py         new: open, edit, build and verify a slot
src/pare_firmware_mcp/plans.py          new: store and load a plan and its file contents
src/pare_firmware_mcp/{config,limits,contract,tools}.py   + settings, clamps, specs, handlers
tests/fixtures/synth_slot.py            new: a small slot holding a packed root filesystem
```

---

### Task 1: LZO compression and the lzop writer

**Files:**
- Create: `src/pare_firmware_mcp/formats/lzo.py`
- Modify: `src/pare_firmware_mcp/formats/lzop.py`, `.github/workflows/test.yml`
- Test: `tests/unit/test_lzo_pack.py`

**Interfaces:**
- Consumes: `lzop._header(data, p) -> (flags, first_block_offset)`, `lzop.decompress(data, offset, budget)`.
- Produces: `lzo.LzoUnavailable(Exception)`, `lzo.compress_block(raw: bytes) -> bytes`, `lzo.version() -> str`, `lzop.pack(raw: bytes, like: bytes) -> bytes`.

- [ ] **Step 1: Write the failing tests**

```python
DATA = b"".join(b"line %d of made up text\n" % (i * 7919 % 1000) for i in range(40_000))

def test_block_round_trips():
    raw = DATA[:262144]
    packed = lzo.compress_block(raw)
    assert len(packed) < len(raw)
    assert lzop.decompress_block(packed, len(raw)) == raw

def test_pack_keeps_the_header_and_block_size():
    like = synth.lzop(DATA, block=65536)
    out = lzop.pack(DATA, like)
    flags, first = lzop._header(like, 0)
    assert out[:first] == like[:first]
    assert struct.unpack_from(">I", out, first)[0] == 65536
    assert lzop.decompress(out, 0, 1 << 24) == (DATA, len(out))

def test_incompressible_block_is_stored():
    raw = random.Random(1).randbytes(65536)
    out = lzop.pack(raw, synth.lzop(raw, block=65536))
    assert lzop.decompress(out, 0, 1 << 20)[0] == raw

@pytest.mark.skipif(shutil.which("lzop") is None, reason="lzop not installed")
def test_matches_lzop_level_9(tmp_path):
    src = tmp_path / "data"
    src.write_bytes(DATA)
    want = subprocess.run(["lzop", "-9", "-c", str(src)], capture_output=True, check=True).stdout
    assert lzop.pack(DATA, want) == want

def test_missing_library_is_named(monkeypatch):
    def missing(name): raise OSError("not found")
    monkeypatch.setattr(lzo.ctypes, "CDLL", missing)
    lzo._load.cache_clear()
    with pytest.raises(lzo.LzoUnavailable, match="liblzo2"):
        lzo.compress_block(b"x" * 100)
    lzo._load.cache_clear()
```

- [ ] **Step 2: Run** `pytest tests/unit/test_lzo_pack.py -v`. Expected: import error for `formats.lzo`.
- [ ] **Step 3: Implement `lzo.py`.** `_load()` is an `lru_cache` function that opens `liblzo2.so.2` and sets `argtypes` and `restype`. `version()` uses `lzo_version_string`. `compress_block` must do both steps, because the second one changes the bytes:

```python
    rc = lib.lzo1x_999_compress_level(raw, len(raw), out, byref(n), work, None, 0, None, 9)
    # lzop runs this after compressing. It rewrites `out` in place, same length.
    if rc == 0 and n.value < len(raw):
        back, m = create_string_buffer(len(raw)), c_size_t(len(raw))
        rc = lib.lzo1x_optimize(out, n.value, back, byref(m), None)
```

  `out` is `len(raw) + len(raw) // 16 + 67` bytes and `work` is 1 MiB. Both are allocated per call, so calls can run in threads. A nonzero `rc` raises `RuntimeError`.
- [ ] **Step 4: Implement `lzop.pack`.** Copy the header of `like`, and use its first block's unpacked size as the block size. Compress blocks in a `ThreadPoolExecutor(4)`. For each block write the unpacked size, packed size, checksums of the unpacked data for `_ADLER32_D` and `_CRC32_D`, checksums of the packed data for `_ADLER32_C` and `_CRC32_C` only when it was compressed, then the data. A block that does not get smaller is stored as is. End with four zero bytes.
- [ ] **Step 5: In CI,** add `sudo apt-get update && sudo apt-get install -y lzop liblzo2-2` before the tests, so `test_matches_lzop_level_9` runs there.
- [ ] **Step 6: Run** the same test file. Expected: pass, with the `lzop` test skipped only where `lzop` is missing.
- [ ] **Step 7: Commit:** `feat: write lzop streams with liblzo2`

---

### Task 2: Lossless cpio records

**Files:**
- Modify: `src/pare_firmware_mcp/formats/cpio.py`
- Test: `tests/unit/test_cpio_records.py`

**Interfaces:**
- Produces: `cpio.CpioError(Exception)`; frozen `cpio.Record(name: str, fields: tuple[int, ...], data: bytes, raw: bytes)` with properties `mode` (`fields[1]`), `ino` (`fields[0]`) and `nlink` (`fields[4]`); `cpio.records(data: bytes) -> tuple[list[Record], bytes]`, where the second value is the trailer entry and everything after it; `cpio.make(name: str, fields: tuple[int, ...], data: bytes) -> Record`; `cpio.join(records: list[Record], tail: bytes) -> bytes`.
- `parse()` keeps its behaviour.

- [ ] **Step 1: Write the failing tests**

```python
def test_untouched_archive_is_identical():
    blob = synth.cpio_newc(synth.ROOTFS) + bytes(300)
    recs, tail = cpio.records(blob)
    assert [r.name for r in recs] == [e[0] for e in synth.ROOTFS]
    assert cpio.join(recs, tail) == blob
    assert next(r for r in recs if r.name == "dev/console").mode == 0o020600

def test_make_reproduces_an_entry():
    recs, _ = cpio.records(synth.cpio_newc(synth.ROOTFS))
    for r in recs:
        assert cpio.make(r.name, r.fields, r.data) == r

def test_make_sets_the_sizes():
    r = next(r for r in cpio.records(synth.cpio_newc(synth.ROOTFS))[0] if r.name == "etc/start")
    new = cpio.make(r.name, r.fields, b"longer than it was before\n" * 9)
    assert (new.mode, new.ino, new.fields[6]) == (r.mode, r.ino, 26 * 9)
    assert len(new.raw) % 4 == 0

@pytest.mark.parametrize("cut", [50, 300])
def test_damaged_archive_is_refused(cut):
    with pytest.raises(cpio.CpioError):
        cpio.records(synth.cpio_newc(synth.ROOTFS)[:cut])

def test_checksum_format_is_refused():
    with pytest.raises(cpio.CpioError, match="070702"):
        cpio.records(synth.cpio_newc(synth.ROOTFS).replace(b"070701", b"070702"))
```

- [ ] **Step 2: Run** `pytest tests/unit/test_cpio_records.py -v`. Expected: `records` is not defined.
- [ ] **Step 3: Implement.** `raw` runs from the header to the end of the padded data. `make` sets the file size and name size fields itself and writes uppercase hex. The archive must have a `TRAILER!!!` entry. Names use the same decoding as `parse`, but a name that does not encode back to the same bytes raises `CpioError`.
- [ ] **Step 4: Run** `pytest tests/unit/test_cpio_records.py tests/unit/test_nested.py -v`. Expected: pass.
- [ ] **Step 5: Commit:** `feat: read and write cpio entries without loss`

---

### Task 3: The `PACK` slot

**Files:**
- Create: `src/pare_firmware_mcp/formats/pack.py`, `tests/fixtures/synth_slot.py`
- Test: `tests/unit/test_pack.py`

**Interfaces:**
- Consumes: `uimage.parse`, `uimage.hdr_crc_ok`, `uimage.data_crc_ok`, `lzmaalone.parse`, `lzop.pack`.
- Produces: `pack.PackError(Exception)`; frozen `pack.Slot(header: bytes, uimage: bytes, dict_size: int, payload: bytes, size: int)`; `pack.parse(slot: bytes) -> Slot`; `pack.build(slot: Slot, payload: bytes) -> bytes`; constants `UIMAGE_OFF = 0x100`, `STREAM_OFF = 0x140`.
- Fixture: `synth_slot.build(entries=synth.ROOTFS, size=0x20000, archive=None) -> bytes`.

Layout, all offsets from the slot start: `PACK` at 0, little-endian u32 at 4 equal to 64 plus the uImage data size, 64-byte uImage header at `0x100`, LZMA-alone stream at `0x140`, `0xFF` to the end.

- [ ] **Step 1: Write the fixture.** The payload is `KERNEL_TEXT`-style bytes, 500 zero bytes, the archive, padding to 4 bytes, a little-endian word equal to the archive size, then 300 bytes standing for code. The default archive is `lzop.pack(cpio, synth.lzop(cpio))` of `entries`. Header fields: `0x08` is `0x11223344`, version at `0x0C` is 7, `0x10` to `0x1F` is `bytes(range(16))`, name at `0x20` is `Firmware`, `0xFC` is `b"\xa1\xa2\xa3\xa4"`. Use `synth._uimage` and `synth._lzma_alone`.
- [ ] **Step 2: Write the failing tests**

```python
def test_parse_gives_the_payload():
    blob = synth_slot.build()
    slot = pack.parse(blob)
    assert slot.size == len(blob) and slot.header == blob[:0x100]
    assert b"\x89LZO" in slot.payload

def test_build_updates_sizes_and_carries_unknown_fields():
    blob = synth_slot.build()
    slot = pack.parse(blob)
    payload = slot.payload[:-1] + b"Z"
    out = pack.build(slot, payload)
    again = pack.parse(out)
    assert again.payload == payload and len(out) == len(blob)
    for a, b in ((0x08, 0x40), (0xFC, 0x100), (0x108, 0x10C), (0x110, 0x118), (0x11C, 0x140)):
        assert out[a:b] == blob[a:b]
    size = struct.unpack_from(">I", out, 0x10C)[0]
    assert struct.unpack_from("<I", out, 4)[0] == 64 + size
    assert struct.unpack_from("<Q", out, 0x145)[0] == len(payload)
    assert out[0x140 + size:].strip(b"\xff") == b""

@pytest.mark.parametrize("offset,reason", [
    (0, "PACK"), (4, "length"), (0x104, "header CRC"), (0x160, "data CRC"), (-1, "0xFF")])
def test_damage_is_refused_by_name(offset, reason):
    blob = bytearray(synth_slot.build())
    blob[offset] ^= 0x55
    with pytest.raises(pack.PackError, match=reason):
        pack.parse(bytes(blob))

def test_payload_that_does_not_fit_is_refused():
    slot = pack.parse(synth_slot.build())
    with pytest.raises(pack.PackError, match="does not fit"):
        pack.build(slot, random.Random(1).randbytes(slot.size * 2))
```

- [ ] **Step 3: Run** `pytest tests/unit/test_pack.py -v`. Expected: import error for `formats.pack`.
- [ ] **Step 4: Implement.** Check in the order of the test table. A bad uImage magic, a compression type other than 3 and a stream length different from the uImage data size are also `PackError`s. `build` compresses with `FORMAT_ALONE`, `FILTER_LZMA1`, `preset` 9 and the slot's `dict_size`, writes the payload length at stream offset 5, then sets uImage data size (+12), data CRC (+24) and header CRC (+4, computed with that field zero), all big-endian.
- [ ] **Step 5: Run** the same test file. Expected: pass.
- [ ] **Step 6: Commit:** `feat: parse and build the PACK firmware slot`

---

### Task 4: Open a slot and prove the no-op rebuild

**Files:**
- Create: `src/pare_firmware_mcp/repack.py`
- Test: `tests/unit/test_repack.py`

**Interfaces:**
- Consumes: Tasks 1 to 3, and `nested.find(blob, budget) -> list[Archive(offset, format, size, entries, problem)]`.
- Produces: `repack.RepackError(Exception)`; frozen `repack.Opened(slot: pack.Slot, offset: int, room: int, stream: bytes, raw_size: int, records: list[cpio.Record], tail: bytes)`; `repack.open_slot(data: bytes) -> Opened`; `repack.MAX_UNPACKED = 128 << 20`. `room` is the original archive's length and `stream` its bytes.

- [ ] **Step 1: Write the failing tests**

```python
def test_open_slot_finds_the_archive():
    blob = synth_slot.build()
    o = repack.open_slot(blob)
    assert [r.name for r in o.records] == [e[0] for e in synth.ROOTFS]
    assert o.slot.payload[o.offset:o.offset + o.room] == o.stream

def test_archive_that_cannot_be_reproduced_is_refused():
    # Stored blocks: valid lzop, but not what the packer writes.
    cpio_blob = synth.cpio_newc(synth.ROOTFS)
    with pytest.raises(repack.RepackError, match="does not reproduce"):
        repack.open_slot(synth_slot.build(archive=synth.lzop(cpio_blob)))

def test_other_archive_formats_are_refused_by_name():
    with pytest.raises(repack.RepackError, match="gzip"):
        repack.open_slot(synth_slot.build(archive=gzip.compress(synth.cpio_newc(synth.ROOTFS))))

def test_no_archive_and_two_archives_are_refused():
    cpio_blob = synth.cpio_newc(synth.ROOTFS)
    one = lzop.pack(cpio_blob, synth.lzop(cpio_blob))
    for archive, found in ((b"nothing here", "0"), (one + bytes(8) + one, "2")):
        with pytest.raises(repack.RepackError, match=f"found {found}"):
            repack.open_slot(synth_slot.build(archive=archive))

def test_missing_lzo_is_a_repack_error(monkeypatch):
    blob = synth_slot.build()
    def missing(raw): raise lzo.LzoUnavailable("liblzo2.so.2 is not installed")
    monkeypatch.setattr(lzo, "compress_block", missing)
    with pytest.raises(repack.RepackError, match="liblzo2"):
        repack.open_slot(blob)
```

- [ ] **Step 2: Run** `pytest tests/unit/test_repack.py -v`. Expected: import error for `repack`.
- [ ] **Step 3: Implement.** Order: `pack.parse`, `nested.find`, exactly one archive, format `lzop`, `problem` is None, `lzop.decompress`, `lzop.pack(raw, stream) == stream`, `cpio.records`. Turn `PackError`, `CpioError`, `LzoError` and `LzoUnavailable` into `RepackError` with the same message. `lzop.pack` must look up `lzo.compress_block` when called, so the test's patch applies.
- [ ] **Step 4: Run** the same test file. Expected: pass.
- [ ] **Step 5: Commit:** `feat: open a firmware slot and check the no-op rebuild`

---

### Task 5: Edits, build and verify

**Files:**
- Modify: `src/pare_firmware_mcp/repack.py`, `src/pare_firmware_mcp/limits.py`
- Test: `tests/unit/test_repack_edits.py`

**Interfaces:**
- Produces:
  - `limits.MAX_EDITS = 64`, `limits.MAX_EDIT_TEXT = 64 << 10`, `limits.MAX_EDIT_FILE = 16 << 20`.
  - Frozen `repack.Edit(op: str, path: str, content: bytes | None = None, mode: int | None = None, find: bytes | None = None, replace: bytes | None = None, source: str | None = None)`.
  - `repack.read_edits(raw: list[dict]) -> list[Edit]`, which reads source files.
  - `repack.apply(records: list[cpio.Record], edits: list[Edit]) -> tuple[list[cpio.Record], list[dict]]`. Each dict has `op`, `path`, `old_size`, `new_size`, `old_sha256`, `new_sha256`, `mode` (octal string). Absent values are None. `patch_bytes` adds `length`, `find_sha256`, `replace_sha256`. `source` is added when a file was read.
  - `repack.pack_archive(o: Opened, records) -> tuple[bytes, int]`: the stream before padding, and the unpacked size.
  - `repack.build(o: Opened, records, stream: bytes) -> bytes`: the finished, verified slot.

Edit dicts use the spec's fields: `op`, `path`, `source_path`, `text`, `mode`, `find`, `replace`. `mode` is an octal string such as `"0755"`. `find` and `replace` are text, or hex when they start with `hex:`.

- [ ] **Step 1: Write the failing tests for edits.** Use a helper `edit(*raw)` that opens a synthetic slot, runs `read_edits` and `apply`, and returns `({name: record}, report)`.

```python
def test_replace_keeps_mode_owner_and_exact_text():
    recs, [row] = edit({"op": "replace", "path": "/etc/start", "text": "#!/bin/sh\r\nexit 0"})
    assert recs["etc/start"].data == b"#!/bin/sh\r\nexit 0"
    assert recs["etc/start"].mode == 0o100755
    assert (row["old_size"], row["new_size"], row["mode"]) == (23, 17, "0755")

def test_path_from_another_tools_reply_is_accepted():
    recs, [row] = edit({"op": "remove", "path": "r00050140/rootfs/etc/start"})
    assert "etc/start" not in recs and row["path"] == "etc/start"

def test_add_from_a_file(tmp_path):
    (tmp_path / "prog").write_bytes(b"\x7fELF new")
    recs, [row] = edit({"op": "add", "path": "bin/prog", "mode": "0755",
                        "source_path": str(tmp_path / "prog")})
    r = recs["bin/prog"]
    assert (r.data, r.mode, r.fields[2], r.fields[3]) == (b"\x7fELF new", 0o100755, 0, 0)
    assert r.ino not in {v.ino for k, v in recs.items() if k != "bin/prog"}
    assert row["old_sha256"] is None and row["source"] == str(tmp_path / "prog")

def test_patch_bytes_is_reported_without_its_values():
    recs, [row] = edit({"op": "patch_bytes", "path": "etc/start",
                        "find": "made up", "replace": "hex:6d616465202121"})
    assert recs["etc/start"].data == b"#!/bin/sh\necho made !!\n"
    assert row["length"] == 7 and "made" not in json.dumps(row)

@pytest.mark.parametrize("raw,reason", [
    ({"op": "replace", "path": "etc/none", "text": ""}, "no file"),
    ({"op": "replace", "path": "init", "text": ""}, "symlink"),
    ({"op": "remove", "path": "dev/console"}, "special"),
    ({"op": "remove", "path": "etc"}, "directory"),
    ({"op": "add", "path": "etc/start", "text": "", "mode": "0644"}, "already exists"),
    ({"op": "add", "path": "opt/x", "text": "", "mode": "0644"}, "parent"),
    ({"op": "add", "path": "etc/x", "text": ""}, "mode"),
    ({"op": "add", "path": "etc/x", "text": "", "mode": "4755"}, "mode"),
    ({"op": "add", "path": "../x", "text": "", "mode": "0644"}, "outside"),
    ({"op": "replace", "path": "etc/start"}, "source_path or text"),
    ({"op": "replace", "path": "etc/start", "text": "", "source_path": "/x"}, "source_path or text"),
    ({"op": "replace", "path": "etc/start", "source_path": "/no/such"}, "/no/such"),
    ({"op": "patch_bytes", "path": "etc/start", "find": "made", "replace": "m"}, "same length"),
    ({"op": "patch_bytes", "path": "etc/start", "find": "zzz", "replace": "yyy"}, "occurs 0"),
    ({"op": "patch_bytes", "path": "etc/start", "find": "e", "replace": "f"}, "occurs 2"),
    ({"op": "chmod", "path": "etc/start"}, "op"),
    ({"op": "remove", "path": "etc/start", "force": True}, "force")])
def test_bad_edits_are_refused_by_name(raw, reason):
    with pytest.raises(repack.RepackError, match=reason):
        edit(raw)

def test_two_edits_of_one_path_and_too_many_are_refused():
    e = {"op": "remove", "path": "etc/start"}
    with pytest.raises(repack.RepackError, match="more than once"):
        edit(e, {**e, "path": "./etc/start"})
    with pytest.raises(repack.RepackError, match="64"):
        repack.read_edits([e] * 65)
```

  Also add `test_hard_linked_and_duplicate_entries_are_refused`: build records with `cpio.make` where `nlink` is 2, and where one name occurs twice, and expect `hard link` and `twice`.
- [ ] **Step 2: Write the failing tests for the build**

```python
def rebuilt(*raw, **slot):
    o = repack.open_slot(synth_slot.build(**slot))
    recs, _ = repack.apply(o.records, repack.read_edits(list(raw)))
    stream, _ = repack.pack_archive(o, recs)
    return o, recs, stream, repack.build(o, recs, stream)

def test_smaller_archive_is_padded_and_nothing_else_moves():
    o, recs, stream, out = rebuilt({"op": "remove", "path": "bin/busybox"})
    p, q = o.slot.payload, pack.parse(out).payload
    end = o.offset + o.room
    assert len(stream) < o.room and len(q) == len(p)
    assert q[:o.offset] == p[:o.offset] and q[end:] == p[end:]
    assert q[o.offset + len(stream):end].strip(b"\0") == b""
    [found] = nested.find(q, 1 << 24)
    assert [e.name for e in found.entries] == [r.name for r in recs]

def test_archive_that_is_too_large_is_refused():
    noise = random.Random(1).randbytes(4000).hex()
    with pytest.raises(repack.RepackError, match=r"over by \d+ B"):
        rebuilt({"op": "add", "path": "etc/big", "text": noise, "mode": "0644"})

def test_a_build_that_reads_back_wrong_is_refused(monkeypatch):
    real = pack.build
    monkeypatch.setattr(pack, "build", lambda s, p: real(s, p[:-1] + bytes([p[-1] ^ 1])))
    with pytest.raises(repack.RepackError, match="read back"):
        rebuilt({"op": "remove", "path": "etc/start"})
```

- [ ] **Step 3: Run** `pytest tests/unit/test_repack_edits.py -v`. Expected: `read_edits` is not defined.
- [ ] **Step 4: Implement.**
  - **Paths:** drop a leading `r<8 hex>/rootfs/`, `/` and `./`. Refuse `..` and empty paths. Match against archive names with the same prefix removal, keeping the archive's own spelling in the record.
  - **Modes:** `add` needs `mode`, matching `0?[0-7]{3}`. `replace` refuses `mode`.
  - **Sources:** expand `~`, require a regular file of at most `MAX_EDIT_FILE`. `text` is UTF-8, at most `MAX_EDIT_TEXT`.
  - **Records:** replaced entries stay in place. Added entries go last, in edit order, with the next free inode number, `nlink` 1 and zero for owner, times and device fields.
  - **Verify in `build`:** parse the finished slot, compare its payload outside the archive to the original, unpack the archive and compare it to `cpio.join(records, tail)`.
- [ ] **Step 5: Run** `pytest tests/unit/test_repack_edits.py tests/unit/test_repack.py -v`. Expected: pass.
- [ ] **Step 6: Commit:** `feat: apply file edits and rebuild the slot`

---

### Task 6: The `plan` tool

**Files:**
- Create: `src/pare_firmware_mcp/plans.py`
- Modify: `src/pare_firmware_mcp/contract.py`, `src/pare_firmware_mcp/tools.py`, `README.md`
- Test: `tests/unit/test_plan_tool.py`, `tests/unit/test_contract.py`

**Interfaces:**
- Consumes: Task 5, `tools._session`, `tools._region`, `session.write_json`, `session.read_json`.
- Produces: `plans.PlanError(SessionError)`; frozen `plans.Plan(plan_id: str, region: dict, edits: list[Edit], report: dict)`; `plans.save(sess, region: dict, edits: list[Edit], report: dict, quota: int) -> Plan`; `plans.load(sess, plan_id: str) -> Plan`; `tools._slot_window(sess, region_id: str) -> tuple[dict, bytes]`; handler `tools.plan(session: str, region_id: str, edits: list[dict]) -> str`.

A plan is `{store_dir}/plans/{plan_id}/`, holding `plan.json` and one content file per edit, named by sha256. `plan_id` is the first 16 hex digits of the sha256 of the region's offset and size and every edit's fields, with contents given by hash. `plan_id` is model-supplied in `candidate`, so `load` requires `[0-9a-f]{16}`.

- [ ] **Step 1: Write the failing tests.** Fixture `loaded`: an image of `0x10000` bytes of `0xFF`, a synthetic slot, and `0x10000` bytes of `0xFF`, loaded with a console log whose MTD table names the slot `Firmware1`. Take the log's form from `tests/unit/test_layout.py`. It gives the session id and the partition's region id.

```python
EDIT = {"op": "replace", "path": "etc/start", "text": "#!/bin/sh\nexit 0\n"}

async def test_plan_reports_what_will_change(loaded):
    sid, rid = loaded
    out = json.loads(await tools.plan(sid, rid, [EDIT]))
    assert re.fullmatch(r"[0-9a-f]{16}", out["plan_id"]) and out["fits"] is True
    assert out["packed_size"] <= out["packed_room"]
    assert out["unpacked_change"] == -4
    assert out["edits"][0]["path"] == "etc/start"
    assert json.loads(await tools.plan(sid, rid, [EDIT]))["plan_id"] == out["plan_id"]

async def test_plan_that_does_not_fit_has_no_id(loaded):
    big = {"op": "add", "path": "etc/big", "mode": "0644",
           "text": random.Random(1).randbytes(4000).hex()}
    out = json.loads(await tools.plan(*loaded, [big]))
    assert out["fits"] is False and out["plan_id"] is None
    assert out["over_by"] == out["packed_size"] - out["packed_room"] > 0

async def test_plan_keeps_the_source_as_it_was(loaded, tmp_path):
    src = tmp_path / "start"; src.write_bytes(b"first")
    out = json.loads(await tools.plan(*loaded, [
        {"op": "replace", "path": "etc/start", "source_path": str(src)}]))
    src.write_bytes(b"second")
    saved = plans.load(tools._session(loaded[0]), out["plan_id"])
    assert saved.edits[0].content == b"first"

async def test_region_that_is_not_a_partition_says_which_to_use(loaded):
    sid, rid = loaded
    kernel = next(r["region_id"] for r in json.loads(await tools.regions(sid))["regions"]
                  if r["name"] == "lzma-alone")
    assert rid in json.loads(await tools.plan(sid, kernel, [EDIT]))["error"]
```

  Also test, by name: no layout loaded (`error` contains `layout_path`), an empty edit list (`error` contains `at least one edit`), a changed dump (`sha256 mismatch`), a full scratch quota (`scratch quota`), a content file altered on disk and a bad plan id (`plans.load` raises `PlanError`).
- [ ] **Step 2: Update `test_contract.py`.** Add `plan` to `EXPECTED`. Medium tools are now `{"extract", "plan"}`.
- [ ] **Step 3: Run** `pytest tests/unit/test_plan_tool.py tests/unit/test_contract.py -v`. Expected: failures naming `plan`.
- [ ] **Step 4: Implement.**
  - `_slot_window` requires a region with `kind == "partition"`. For another region it names the partition that contains it. With no partitions it says to load again with `layout_path`.
  - `plan` runs in `asyncio.to_thread`. It builds no slot and writes no artifact.
  - The reply has `plan_id`, `fits`, `over_by` (0 when it fits), `packed_size`, `packed_room`, `unpacked_change` (bytes of the unpacked cpio archive, padding included) and `edits`.
  - `ToolSpec` input is `session`, `region_id` and `edits`, an array of objects with every edit field described. The description starts with `STATIC`, states the limits from `limits.py`, says `unpacked_change` is RAM on the device, and says nothing is flashed.
  - Add the README row.
- [ ] **Step 5: Run** `pytest tests/unit -q`. Expected: pass.
- [ ] **Step 6: Commit:** `feat: plan tool for firmware edits`

---

### Task 7: The `candidate` tool

**Files:**
- Modify: `src/pare_firmware_mcp/config.py`, `src/pare_firmware_mcp/contract.py`, `src/pare_firmware_mcp/tools.py`, `src/pare_firmware_mcp/repack.py`, `README.md`
- Test: `tests/unit/test_candidate_tool.py`, `tests/unit/test_config.py`, `tests/unit/test_contract.py`

**Interfaces:**
- Consumes: `plans.load`, `repack.*`, and from the kit `open_artifact(root: str, slug, name, *, media_type, expect_drive_id, expected_size)`, `ArtifactWriteError`, `ArtifactPathError`, `RESERVED_SLUG_ARG`, `RESERVED_DRIVE_ID_ARG`, `PRODUCES_ARTIFACT`.
- Produces: `Config.artifact_root: str | None` from `PARE_FW_ARTIFACT_ROOT`; `repack.NOT_UNDERSTOOD: tuple[str, ...]`; `repack.manifest(...) -> dict`; handler `tools.candidate(session: str, plan_id: str, name: str, project_slug: str | None = None, expected_drive_id: str | None = None) -> str`.

`NOT_UNDERSTOOD` holds these strings:

1. `PACK field at 0x08: meaning unknown, carried unchanged`
2. `PACK field at 0x10 (16 B): checksum of unknown algorithm, carried unchanged`
3. `PACK field at 0xFC (4 B): checksum of unknown algorithm, carried unchanged`
4. `whether U-Boot accepts this LZMA stream has not been tested on the device`
5. `whether the kernel accepts zero padding after the archive has not been tested on the device`
6. `how U-Boot chooses and copies slots is not known`

- [ ] **Step 1: Write the failing tests.** Fixture `bench`: a directory with `.bench-store-id` holding `test-drive`, set as the artifact root, plus the `loaded` fixture and a saved plan. `build(name)` calls `candidate` with slug `proj` and that drive id.

```python
async def test_candidate_writes_an_image_and_a_manifest(bench):
    out = json.loads(await bench.build("slot.bin"))
    image = Path(out["path"]).read_bytes()
    assert set(out) - {"summary"} == set(ARTIFACT_DESCRIPTOR_FIELDS)
    assert out["sha256"] == hashlib.sha256(image).hexdigest()
    recs = {r.name: r for r in repack.open_slot(image).records}
    assert recs["etc/start"].data == b"#!/bin/sh\nexit 0\n"
    m = json.loads(Path(out["path"] + ".manifest.json").read_text())
    assert m["output"]["sha256"] == out["sha256"]
    assert m["source"]["sha256"] == bench.sid
    assert m["region"]["name"] == "Firmware1"
    assert m["not_understood"] == list(repack.NOT_UNDERSTOOD)
    assert "exit 0" not in json.dumps(m)

async def test_same_plan_gives_the_same_image(bench):
    a, b = [json.loads(await bench.build(n)) for n in ("a.bin", "b.bin")]
    assert a["sha256"] == b["sha256"]

async def test_failed_image_write_is_reported_and_can_be_retried(bench, monkeypatch):
    bench.fail_second_write(monkeypatch)
    error = json.loads(await bench.build("slot.bin"))["error"]
    assert "slot.bin.manifest.json was written" in error and "another name" in error
    monkeypatch.undo()
    assert "error" not in json.loads(await bench.build("slot2.bin"))
```

  Also test, by name: no artifact root (`PARE_FW_ARTIFACT_ROOT`), missing slug or drive id (`did not inject`), wrong drive id and existing name (the kit's own message), unknown plan id, changed dump (`sha256 mismatch`). In each of these cases the project directory holds no new files.
- [ ] **Step 2: Update `test_contract.py`.** Add `candidate` to `EXPECTED` and the medium set. `candidate` produces `artifact`, every other tool `result`. Its input schema has both reserved arguments.
- [ ] **Step 3: Run** `pytest tests/unit/test_candidate_tool.py tests/unit/test_contract.py -v`. Expected: failures naming `candidate`.
- [ ] **Step 4: Implement.**
  - Check the artifact root and reserved arguments first, then load the plan, open, apply, pack, build, and write.
  - Write the manifest first as `{name}.manifest.json` (`application/json`), then the image (`application/octet-stream`). An image with no manifest can then not exist.
  - The reply is the image's descriptor plus the `summary` line `_ok` adds. The existing `console_capture` handler does the same.
  - Pass kit errors through unchanged. When only the image write failed, add the sentence the test checks.
  - Manifest keys: `manifest_version` (1), `source` (`sha256`, `size`), `region` (`region_id`, `name`, `offset`, `size`), `plan_id`, `edits` (the report rows), `noop_archive_identical` (true), `packed_size`, `packed_room`, `tools` (worker, Python, liblzma and liblzo2 versions), `output` (`sha256`, `size`), `not_understood`.
  - `status` gains `artifact_root` and a `liblzo2` row in `capabilities`, added in `_status_compute` with the `ToolInfo` fields.
  - The tool description says the image has not been booted, that flashing is separate, and that the manifest should be read first.
  - README: the `candidate` row, the `liblzo2-2` package, `PARE_FW_ARTIFACT_ROOT`, and remove the "Phase 4 adds" paragraph.
- [ ] **Step 5: Run** `pytest tests/unit -q`. Expected: pass.
- [ ] **Step 6: Commit:** `feat: candidate tool writes a rebuilt slot and manifest`

---

### Task 8: Check against the real dump

**Files:**
- Modify: `scripts/regression_real_image.py`, `tests/unit/test_regression_script.py`

**Interfaces:**
- Consumes: `tools.plan`, `tools.candidate`, `repack.open_slot`.

- [ ] **Step 1: Add the checks**, after the Firmware1 extraction, using a temporary artifact root:
  - `open_slot` accepts Firmware1, and `room` is 11960489. `open_slot` only returns when the no-op archive is byte-identical.
  - A `plan` that replaces `usr/sbin/autorun` with its own current contents plus one comment line fits. `candidate` builds it, and the image is 12582912 bytes.
  - Extracting the built image as a new session gives 734 entries and a changed hash for `usr/sbin/autorun` only.
  - Each of the two calls takes under 40 seconds.
  - Print names, sizes, hashes and times only.
- [ ] **Step 2: Run** it with `PARE_FW_IMAGE` and `PARE_FW_LAYOUT` set to the dump and `uart_session.log` in `/home/edible/Projects/scenestek`. Expected: `0 failures`. If the times are over the limit, profile before changing anything else.
- [ ] **Step 3: Run** `pytest tests/unit -q`. Expected: pass.
- [ ] **Step 4: Commit:** `test: rebuild the real slot in the regression script`
- [ ] **Step 5: Mark Plan 2 as replaced.** Add one line at the top of `2026-12-23-plan2-firmware-worker-phase-4-candidate-build.md` pointing to this plan, then commit: `docs: mark plan 2 as replaced`

---

### Task 9: Connect it to PARE

**Files:** in `/home/edible/Projects/PARE`, on its own branch: `workers.yaml`, `tests/test_workers_yaml.py`.

`workers.yaml` had uncommitted changes on 2026-12-27. Look at them first and keep them out of this commit.

- [ ] **Step 1: Ask Shane for the artifact directory.** Proposed: `/home/edible/pare-artifacts`. Create it, and write a new UUID to `.bench-store-id` in it.
- [ ] **Step 2: Write a failing test** next to `test_hardware_declares_its_artifact_root_and_drive`: `firmware` declares the root, the host and a drive id different from the hardware worker's.
- [ ] **Step 3: Edit the `firmware` entry.** Add `artifact_root`, `artifact_host` (the address Shane uses for `scp` to this machine), `artifact_drive_id` read back from the file, and `env` with `PARE_FW_ARTIFACT_ROOT`. Update the comment, which says `extract` is the only medium tool.
- [ ] **Step 4: Run** PARE's `tests/test_workers_yaml.py`. Expected: pass.
- [ ] **Step 5: Ask Shane before restarting `pare-daemon`.** Then load the worker and make one plan and one candidate through PARE.

## Done when

- All unit tests pass locally and in CI, including the comparison with `lzop -9`.
- The regression script reports `0 failures` on the real dump.
- A candidate has been made through PARE, with its manifest beside it.
- No image has been flashed. That starts with the bench checks in spec §7.
