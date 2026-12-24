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

Phase 4 (candidate build) adds `plan` and `candidate`, both medium. See
`docs/superpowers/specs/2026-12-23-pare-firmware-mcp-design.md`.
