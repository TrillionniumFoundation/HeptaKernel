# RAM namespace capacity through statfs and fstatfs

The [statfs provider](../src/disk_init_statfs.inc.hepta) adds x86-64
statfs (137) and fstatfs (138) on top of
[file creation](disk-init-file-create.md). Both routes return the same
120-byte Linux x86-64 [statfs layout](https://github.com/torvalds/linux/blob/v6.18/include/uapi/asm-generic/statfs.h).
Path queries resolve the working root, live directories and regular files.
A live descriptor still identifies its filesystem after unlink.

The filesystem type 0x484b4653 identifies this local RAM profile.
Its filesystem ID is 1, matching the reported device. The profile uses
4096-byte blocks, 31-byte name components and the VALID, NODEV and
NOSUID flags. Four reserved words are zero. These values describe the
RAM namespace used by the guest. The ext2 boot image remains read-only.

Two fixed regular-file extents give the block capacity. Free blocks are
computed with the inode allocator's own eligibility check. Detached files
with open references, an executable pin or an exhausted generation remain
unavailable. Available blocks equal free blocks for this single owner.
Eleven inodes cover the root, two regular slots and eight empty directory
slots. Free inodes count reusable file slots and unoccupied directory
slots. These pools cannot substitute for one another. A file creation may
return ENOSPC even when free directory slots remain.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_statfs.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/statfs
```

The [test](../tests/test_disk_init_statfs.py) compares complete native
frames and pages across all output offsets, all 256 directory occupancy
patterns, all file-slot combinations and all executable pin positions.
The Linux child checks the output extent, filesystem identity across
names and open descriptors, capacity inequalities and error precedence.
The host filesystem supplies its own capacities and identifier.
PC and Q35 track capacity after unlink, descriptor duplication and close,
creation, rename replacement and directory removal, including a final
record at the last valid output address. The default boot image and
whole-kernel qualification remain unchanged.
