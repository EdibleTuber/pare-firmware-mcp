# tests/unit/test_layout.py
import pytest

from pare_firmware_mcp import layout
from tests.fixtures import synth


def test_parses_the_uart_session_shape_exactly():
    # Two timestamp prefixes per line, as in the real capture; CRLF line ends.
    ev = layout.parse_console_layout(synth.LAYOUT_LOG_TEXT.replace("\n", "\r\n"))
    assert ev.declared_count == 4
    assert ev.partitions[0] == layout.ConsolePartition("ALL", 0x0, 0x2000000)
    assert ev.partitions[-1] == layout.ConsolePartition("Factory", 0x40000, 0x50000)


def test_timestamp_prefix_and_hex_widths_are_accepted():
    text = 'Creating 2 MTD partitions on "raspi":\n0x00-0x10000 : "A"\n[   1.23] 0x0000000000010000-0x0000000000020000 : "B"\n'
    ev = layout.parse_console_layout(text)
    assert [(p.start, p.end) for p in ev.partitions] == [(0, 0x10000), (0x10000, 0x20000)]


def test_a_second_boot_in_the_log_replaces_the_first():
    ev = layout.parse_console_layout(synth.LAYOUT_LOG_TEXT * 2)
    assert len(ev.partitions) == 4


def test_non_table_text_is_refused_not_guessed():
    with pytest.raises(layout.NotAPartitionTable):
        layout.parse_console_layout("the device has 9 partitions, they are Bootloader and more")


def test_inverted_range_is_named():
    with pytest.raises(layout.NotAPartitionTable) as exc:
        layout.parse_console_layout('0x200-0x100 : "Broken"')
    assert "Broken" in str(exc.value)
