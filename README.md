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
| `candidate` | medium | artifact |

`extract` also unpacks a root filesystem embedded in a kernel (a cpio initramfs,
plain or packed with gzip, bzip2, xz, lzma or lzop) into `rootfs/` beside the
kernel. An LZ4 archive is named in `findings` and not unpacked.

## Changing files in a firmware image

`plan` checks a list of edits to the root filesystem in a firmware slot and says
whether the result fits. `candidate` builds the slot image and a manifest from
that plan. The design is in
`docs/superpowers/specs/2026-12-27-firmware-repackage-design.md`.

- One slot format is supported: a `PACK` header, a uImage with an LZMA kernel, and
  an lzop root filesystem inside it. Others are refused by name.
- The dump must be loaded with `layout_path`, because the partition table gives the
  slot's size.
- The archive must rebuild byte for byte with no edits before any edit is applied,
  and an edited archive cannot be larger than the original.
- `liblzo2.so.2` is needed (Debian and Ubuntu: `liblzo2-2`). The other tools work
  without it.
- `PARE_FW_ARTIFACT_ROOT` is where `candidate` writes. It must match `artifact_root`
  in PARE's `workers.yaml` and hold a `.bench-store-id` file.
- No image from this worker has been booted yet. Read `not_understood` in the
  manifest before flashing one.
