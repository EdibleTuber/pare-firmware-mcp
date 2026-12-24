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
