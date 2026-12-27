# pare-firmware-mcp

A PARE analysis worker: opens a firmware image that already exists as a local
file and answers questions about it. It cannot touch a target, adapter, port
or bench; dumping and flashing live in `pare-hardware-mcp`. A loaded image is
read-only; a copy is verified by sha256 before analysis begins.

## Tools (implemented in this build)

| Tool | Tier | Produces |
|---|---|---|
| `load` | low | result |
| `status` | low | result |
| `regions` | low | result |
| `extract` | medium | result |
| `tree` | low | result |
| `grep` | low | result |
| `read_file` | low | result |
| `hash` | low | result |
| `strings` | low | result |
| `entropy` | low | result |
| `versions` | low | result |
| `plan` | medium | result |

`extract` also unpacks a root filesystem embedded in a kernel (a cpio initramfs,
plain or packed with gzip, bzip2, xz, lzma or lzop) into `rootfs/` beside the
kernel. An LZ4 archive is named in `findings` and not unpacked.

Phase 4 (candidate build) adds `plan` and `candidate`, both medium. See
`docs/superpowers/specs/2026-12-23-pare-firmware-mcp-design.md`.
