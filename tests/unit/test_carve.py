# tests/unit/test_carve.py
import pytest

from pare_firmware_mcp import carve


def R(offset, size, kind="region", name=None, confidence="inferred",
      provenance="inference", evidence=("test",)):
    return carve.Region(region_id=f"r{offset:08x}", offset=offset, size=size,
                        kind=kind, name=name, confidence=confidence,
                        provenance=provenance, evidence=tuple(evidence))


def test_coverage_arithmetic_sums_to_the_byte_count_exactly():
    # Spec §8 counter-test: the map's numbers must add up, gap-for-gap.
    m = carve.CarveMap(1000, [R(0, 100), R(200, 300)])
    c = m.coverage()
    assert c["explained"] == 400
    assert c["gaps"] == [(100, 100), (500, 500)]
    assert c["explained"] + c["gap_bytes"] == 1000


def test_overlapping_regions_are_reported_as_overlapping_not_merged():
    # Spec §8 counter-test. Union arithmetic, overlap kept visible.
    m = carve.CarveMap(1000, [R(0, 200), R(100, 200)])
    assert m.overlap_pairs() == [("r00000000", "r00000064")]
    assert m.explained_bytes == 300          # union, not sum
    assert m.coverage()["gaps"] == [(300, 700)]


def test_region_outside_the_image_is_refused_by_name():
    with pytest.raises(carve.RegionOutOfRange):
        carve.make_region(offset=900, size=200, kind="region",
                          name=None, confidence="inferred",
                          provenance="inference", evidence=("x",), image_size=1000)


def test_empty_map_reports_the_whole_image_unexplained():
    m = carve.CarveMap(1000, [])
    assert m.coverage()["gaps"] == [(0, 1000)]
    assert m.explained_bytes == 0


def test_coverage_reports_what_the_map_cannot_account_for():
    # Spec §3: "here are the nine partitions" and "here are the 1.7 MB I
    # cannot account for" are different claims; only the second is honest.
    m = carve.CarveMap(33554432, [R(0x50000, 12582912, name="slot")])
    c = m.coverage()
    assert c["gaps"] == [(0, 0x50000), (0x50000 + 12582912, 33554432 - 0x50000 - 12582912)]


def test_every_overlapping_pair_is_reported():
    m = carve.CarveMap(1000, [R(0, 300), R(100, 100), R(150, 100)])
    assert m.overlap_pairs() == [("r00000000", "r00000064"), ("r00000000", "r00000096"),
                                 ("r00000064", "r00000096")]


def test_a_partition_names_bytes_without_explaining_them():
    m = carve.CarveMap(1000, [R(0, 500, kind="partition", name="Data1"), R(0, 100)])
    assert m.coverage()["explained"] == 100
    assert m.overlap_pairs() == []
    assert len(m.regions) == 2
