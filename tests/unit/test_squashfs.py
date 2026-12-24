# tests/unit/test_squashfs.py
import struct

from pare_firmware_mcp.formats import squashfs


def sqs_block(bytes_used: int = 96) -> bytes:
    sb = bytearray(96)
    sb[0:4] = b"hsqs"
    struct.pack_into("<III", sb, 4, 37, 0x65000000, 131072)   # inodes, mtime, block size
    struct.pack_into("<HH", sb, 20, 1, 17)                    # gzip, block_log
    struct.pack_into("<HH", sb, 28, 4, 0)                     # version 4.0
    struct.pack_into("<Q", sb, 40, bytes_used)
    return bytes(sb)


def test_present_absent_truncated_are_three_different_answers():
    good = sqs_block()
    assert squashfs.parse(good, 0)[0] == "present"
    assert squashfs.parse(good)[1].inode_count == 37
    assert squashfs.parse(good)[1].block_size == 131072
    assert squashfs.parse(good)[1].compression == "gzip"
    assert squashfs.parse(b"\x00" * 96, 0)[0] == "absent"
    # Spec §8: a truncated superblock is reported as TRUNCATED, not absent.
    assert squashfs.parse(good[:40], 0)[0] == "truncated"
    # A superblock whose filesystem runs past the image end is truncated too.
    assert squashfs.parse(sqs_block(bytes_used=4096), 0)[0] == "truncated"
