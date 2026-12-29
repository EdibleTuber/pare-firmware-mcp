# Firmware repackaging: design

**Date:** 2026-12-27
**Status:** Approved by Shane, 2026-12-27. Nothing here is implemented.
**Extends:** `2026-12-23-pare-firmware-mcp-design.md` §6 (candidate build). Its boundary stands: this worker edits
local files, and flashing belongs to the bench.
**Replaces:** Plan 2 (`2026-12-23-plan2-firmware-worker-phase-4-candidate-build.md`), already marked
"revise before executing".

## 1. Intent

Get the ScenesTek base station working again by pointing its MQTT client at a local broker. After that, use it for the
garden, running my own cross-compiled programs. There is no concrete plan for the garden part, so adding or changing a
program later should not need a new firmware image.

**Goals**

- Change files in the root filesystem and get back a slot image that fits, with a record of what changed.
- Show that the rebuild is sound before any edit is trusted.
- Allow later changes from the writable partition, without a reflash.

**Non-goals:** compiling programs, flashing, building a package for the vendor's HTTP updater, rebuilding the kernel,
building `Data1` images, and supporting formats other than this slot. Unknown formats are refused by name.

**Anti-goals:** an image that looks valid but was built from a format the worker did not understand; a startup hook that
can stop the base station from booting; credentials from the dump in a reply, manifest or test.

## 2. What I measured (2026-12-27)

Throwaway scripts, run against the golden dump. Nothing was booted.

| Finding | Value |
|---|---|
| Archive in the kernel payload | lzop, offset `0x3f4728`, 11,960,489 B packed, 29,932,544 B unpacked, 256 KiB blocks |
| Recipe that reproduces it | liblzo2 `lzo1x_999_compress_level` at level 9, then `lzo1x_optimize`, per block. **Byte-identical** |
| Broker hostname replaced, equal length | archive is 11,960,487 B, decodes correctly, slot use 11,284,513 of 12,582,912 B |
| After the archive | zero padding, a little-endian word equal to the packed size, then code |
| Files that look unused (`alexa.ts`, `lighttpd` files, `scenestek_main`, `web`, `iperf`, `ntfs-3g`) | 3,351,045 B, about 1,451,000 B packed. Use not yet ruled out |

The limit on edits is the 11,960,489 B the archive occupies, not the slot size.

**How the device behaves**

- `/etc_ro/inittab` runs `/etc_ro/rcS`, then `/usr/sbin/autorun`, which runs `/home/cube`.
- `mqtt.scenestek.com` is compiled into `cube`. `cube` does not contain the name `SceneCore.ini`, and that file names a
  different server.
- `cube` calls `mosquitto_tls_set` and does not import `mosquitto_tls_insecure_set`. The CA and client certificates in
  `/home` expired on 2019-11-02.
- There is no `/etc/hosts`. The root filesystem is in RAM, so changes made on a running device last until reboot.
- `rcS` starts `telnetd -l /bin/sh -p 30009`, a root shell with no password. Whether it is reachable is not confirmed.
- `cube` unmounts and remounts `/data1` and `/data2`. It also contains commands that erase both.
- `cube` contains `flashcp %s /dev/mtd5`. By the console's partition order, `mtd5` is `Firmware2`.

## 3. Approaches

1. **Everything in the image.** File edits go into a new slot. Self-contained, but every change is a reflash and has to
   fit the archive space.
2. **Startup hook.** The image is changed once so that it runs a script from `/data1`. Later changes need no reflash. The
   hook needs a way to be skipped.
3. **Changes on the running device.** No image work. Lost at reboot.

**Picked:** all three, as stages. 3 tests the broker change, 1 is the tool, and 2 is the first image the tool builds.

## 4. Stage A: try the broker change on the running device

Bench work by hand, with no code from this repo. It can happen before or alongside Stage B.

1. Get a shell: telnet to port 30009, or `init=/bin/sh` from U-Boot as in `NOTES.md`.
2. Run Mosquitto on the LAN, on the port `cube` uses (443 according to `NOTES.md`), with a server certificate for
   `mqtt.scenestek.com` signed by my own CA.
3. Add an `/etc/hosts` line for `mqtt.scenestek.com`, replace `/home/ca-cert.pem` with my CA, and restart `cube`.
4. Record whether it connects, what it subscribes to and publishes, and whether the cameras work.

| Result | Effect on later stages |
|---|---|
| Connects | The hook carries the hosts line and the CA |
| Ignores `/etc/hosts` | Use an equal-length `patch_bytes` edit of the hostname in `cube` |
| Rejects the certificate | Find out why (device clock, client certificate) before building an image |
| Connects but waits for cloud replies | Something has to answer them. That is a separate project |

Stage B is useful whatever the result.

## 5. Stage B: the repackager

Two tools in `pare-firmware-mcp`, both `medium`, as named in the first spec.

**`plan(session, region_id, edits)`** checks the edits and reports the result without producing an image.

| Edit | Fields |
|---|---|
| `replace` | `path`, and `source_path` or `text`. Keeps the original mode and owner |
| `add` | `path`, `source_path` or `text`, `mode`. Owner is root. Parent directory must exist |
| `remove` | `path`. Files and symlinks only |
| `patch_bytes` | `path`, `find`, `replace`. Equal length, and `find` must occur exactly once |

It returns a `plan_id`, each file's old and new size and sha256, the packed size against the space available, and the
change in unpacked size, which is RAM on the device. Paths are relative to the root filesystem. If the result does not
fit, it says by how many bytes.

**`candidate(session, plan_id, name)`** builds the slot and writes two artifacts: the image and a JSON manifest.

**Build steps**

1. Unpack the slot, the kernel payload and the archive.
2. Repack with no edits. The archive must match the original byte for byte, otherwise refuse and stop.
3. Apply the edits to the cpio archive itself. Untouched entries keep their exact bytes and order. The extracted tree is
   not used as the source, because it does not keep modes or device nodes.
4. Pack with the recipe in §2. Refuse if it is larger than the original archive. Pad with zeros to the original length,
   so nothing after it moves.
5. Compress the payload, then update the uImage sizes and CRCs and the `PACK` length. Carry the unknown header fields
   unchanged. Pad with `0xFF` to the slot size.
6. Read the finished image back with the worker's normal parsers. The files must equal the plan, and the payload outside
   the archive must equal the original.

**Manifest:** source image sha256, region, edits with before and after hashes, tool versions, output sha256, and what is
not understood. File contents are never included. `patch_bytes` values are recorded as lengths and hashes.

**LZO:** liblzo2 through `ctypes`. It is on this host and reproduces the vendor archive. It is loaded only when needed
and reported by `status`. Without it, `plan` and `candidate` refuse and the reading tools still work. Installing `lzop`
would add a program to call for the same result, and writing a compressor in Python would be slower with more to test.

**PARE side:** the `firmware` entry in `workers.yaml` has no artifact root today. It needs `artifact_root`,
`artifact_host`, `artifact_drive_id` and the root's sentinel file, as described in the first spec §5.

## 6. Stage C: the first image

One edit: `replace` on `/usr/sbin/autorun`. The new script does this:

1. Mount `/data1` and look for `custom/start.sh`. If it is missing, or a skip marker is present, start `cube` as the
   vendor image does.
2. Otherwise leave a "trying" marker, copy `custom/` to `/tmp`, and unmount `/data1` so that `cube` can remount it.
3. Run `start.sh` from `/tmp` in the background, wait up to 10 seconds for it to finish, then start `cube` either way.
4. Clear the marker after two minutes of uptime. If it is still there at the next boot, skip the hook.

`custom/` holds the hosts line, the CA certificate and any programs. `Data1` is 3 MB and almost empty. A vendor reset may
erase it, which would return the device to vendor behaviour, so a copy of `custom/` is kept off the device.

The hook script lives in this repo under `examples/scenestek/`, with no certificates or addresses in it.

**Before flashing:** run the new `autorun` by hand from the Stage A shell, including the skip path.

## 7. Bench checks before relying on an image

1. U-Boot accepts the recompressed LZMA payload.
2. The kernel accepts zero padding after a shorter archive.
3. U-Boot does not check the two unknown header checksums on the normal boot path.
4. Which slot boots, and when U-Boot copies one slot over the other. Until this is known, a second slot is not a proven
   fallback. The golden dump and chip clip are.

The first flash should be a rebuilt image with no edits. It tests 1 and 3 on their own.

## 8. Testing

- **Unit tests, in CI:** a synthetic slot built by the tests, with a small lzop archive inside. Cover the no-op match,
  each edit type, modes, symlinks, device nodes and hard links surviving, too-large results, a `find` that occurs zero
  or two times, paths leaving the root, a missing liblzo2, and a damaged archive. CI installs `liblzo2-2`.
- **Hook:** run under `busybox sh` with stand-in `mount` and `cube` commands. Cover no script, a good script, a script
  that hangs, and a marker left from the last boot.
- **Real dump, run by hand:** the no-op archive is byte-identical, and a hostname edit round-trips. Reports hashes and
  sizes only.

## 9. Order and size

This is a project, in one repo plus a small PARE config change.

1. Stage A, by hand, whenever the bench is free.
2. Stage B. Starts from `origin/main` after PR #3 merges, since both change `tools.py`.
3. Stage C, using the result of Stage A.

A flash tool in `pare-hardware-mcp` is a separate design.

## 10. My calls, for review

- Added files are owned by root, and removing directories is not supported.
- An archive larger than the original is refused. Growing it would mean moving kernel code.
- `candidate` drops the `region_id` argument from the first spec, because the plan already holds it.
- The 10 second and two minute limits in the hook are starting values.
- `Data1` image building from Plan 2 is dropped. Files can be copied to `/data1` from a shell.
- Plan 2 is rewritten, not patched.
