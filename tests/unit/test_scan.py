# tests/unit/test_scan.py
from pare_firmware_mcp import scan


def test_ff_runs_found_at_start_middle_end_and_ignored_below_floor():
    data = (b"\xff" * 0x10000
            + b"ABCD" * 100
            + b"\xff" * 0x10000
            + b"xy"
            + b"\xff" * 100)          # short tail run, below the floor
    runs = scan.find_ff_runs(data, min_len=0x10000)
    assert runs == [(0, 0x10000), (0x10000 + 400, 0x10000)]


def test_adjacent_content_separates_runs_exactly():
    data = b"\x00" + b"\xff" * 0x10000 + b"\x00"
    assert scan.find_ff_runs(data, min_len=0x10000) == [(1, 0x10000)]


def _rand(n: int) -> bytes:
    # Deterministic high-entropy filler: repeated sha256 streams.
    import hashlib
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hashlib.sha256(i.to_bytes(8, "little")).digest()
        i += 1
    return bytes(out[:n])


def test_entropy_separates_random_from_flat():
    data = _rand(4096) + b"\x00" * 4096 + b"\xff" * 4096
    prof = scan.entropy_profile(data, block=4096)
    assert len(prof) == 3
    assert prof[0]["entropy"] > 7.0
    assert prof[1]["entropy"] < 0.1
    assert prof[2]["entropy"] < 0.1
    peaks = scan.entropy_peaks(prof)
    assert peaks and peaks[0]["offset"] == 0     # only the random block peaks


def test_profile_blocks_cover_the_data_exactly():
    data = _rand(10000)
    prof = scan.entropy_profile(data, block=4096)
    assert sum(b["size"] for b in prof) == 10000


import lzma, struct
from pathlib import Path

from pare_firmware_mcp import carve, scan
from tests.fixtures import synth


def _scan(tmp_path):
    img = tmp_path / "synth.bin"
    img.write_bytes(synth.build_image())
    m, profile = scan.scan_image(img)
    return m, img.read_bytes(), profile


def test_every_claimed_structure_in_the_corpus_is_found(tmp_path):
    m, data, _ = _scan(tmp_path)
    kinds = {(r.kind, r.name) for r in m.regions}
    assert ("padding", "erase-run") in kinds
    assert ("filesystem", "squashfs") in kinds
    assert ("filesystem", "jffs2") in kinds
    assert ("container", "lzma-alone") in kinds
    assert ("container", "gzip") in kinds
    assert ("container", "7z") in kinds
    assert sum(1 for r in m.regions if r.kind == "header" and r.name == "uimage") == 2
    # The corpus ends with a gzip false positive: only the real member counts.
    assert sum(1 for r in m.regions if r.name == "gzip") == 1


def test_truncated_superblock_is_reported_truncated_not_absent(tmp_path):
    m, data, _ = _scan(tmp_path)
    trunc = [r for r in m.regions if r.kind == "filesystem" and r.name == "squashfs-truncated"]
    assert trunc and trunc[0].evidence[0].startswith("squashfs superblock truncated")


def test_crc_broken_jffs2_node_is_low_confidence_and_named(tmp_path):
    m, data, _ = _scan(tmp_path)
    jnodes = [r for r in m.regions if r.kind == "filesystem" and r.name == "jffs2-node"]
    assert any(r.confidence == "low" and any("hdr_crc" in e for e in r.evidence)
               for r in jnodes)


def test_crc_broken_uimage_is_named(tmp_path):
    m, data, _ = _scan(tmp_path)
    uimgs = [r for r in m.regions if r.name == "uimage"]
    bad = [r for r in uimgs if r.confidence == "low"]
    assert len(bad) == 1 and any("data CRC" in e for e in bad[0].evidence)


def test_coverage_arithmetic_sums_to_the_byte_count_exactly(tmp_path):
    m, data, _ = _scan(tmp_path)
    c = m.coverage()
    assert c["image_size"] == len(data)
    assert c["explained"] + c["gap_bytes"] == len(data)


def test_nothing_inferred_is_claimed_as_exact(tmp_path):
    # "exact" is reserved for console evidence (Phase 3). Inference tops out
    # at "high" (verified containers) or "inferred"/"low".
    m, _, _ = _scan(tmp_path)
    assert all(r.confidence != "exact" for r in m.regions)
    assert all(r.provenance == "inference" for r in m.regions)
