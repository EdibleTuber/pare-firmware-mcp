"""Every bounded surface's default and clamp, in one place.

Spec §4 rule 1: anything unbounded carries a default, a hard clamp,
`limit_applied`, and `remaining`. contract descriptions quote THESE numbers by
import (the pare-hardware `ringbuffer.MAX_READ_LIMIT` precedent) so a
description can never drift away from the clamp the handler enforces.
"""

DEFAULT_MAX_REGIONS = 200
MAX_REGIONS = 2000

DEFAULT_MAX_ENTRIES = 200
MAX_ENTRIES = 2000
# extract's reply stays small enough for an agent to see it whole: a kernel's
# root filesystem has hundreds of files, and tree lists them.
EXTRACT_TREE_ENTRIES = 20

DEFAULT_MAX_HITS = 100
MAX_HITS = 1000

DEFAULT_MAX_BYTES = 8192          # read_file windows
MAX_BYTES = 65536

DEFAULT_MAX_STRINGS = 200
MAX_STRINGS = 2000

DEFAULT_MAX_LINES = 200           # grep context lines
MAX_LINES = 2000

GREP_TIMEOUT = 30                 # seconds; Python cannot interrupt a runaway regex
MAX_LAYOUT_BYTES = 4 << 20        # a console log given as layout_path
SCAN_TIMEOUT = 50                 # seconds, under the 60 s call timeout PARE uses; 32 MiB takes about 2
SCAN_MEMORY = 4 << 30             # address space of the scan process
SCAN_FILE_CAP = 16 << 20          # bytes of one file grep will scan before reporting `remaining`
DEFAULT_WINDOW = 1 << 20          # strings windows over raw region bytes
MAX_WINDOW = 8 << 20

MAX_EDITS = 64                    # one plan
MAX_EDIT_TEXT = 64 << 10          # bytes of one edit's text
MAX_EDIT_FILE = 16 << 20          # bytes of one edit's source file
