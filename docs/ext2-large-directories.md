# Native ext2 lookup across complete directory pointer trees

The native HIA reader uses its existing direct, single, double and triple
indirect mapper for directory lookup. The former `(12 + N) * B` directory
ceiling rejected directories beyond the single-indirect boundary even though
the underlying mapper already handled the later tiers. Directory lookup now
uses those tiers while requiring the scanned directory size to fit inside the
declared filesystem volume: `i_size <= s_blocks_count * block_size`.

Only `dir_find` changes; the other 18 reader functions remain byte-identical
to `0243ea727819aad949ed06fde20f646dd52727d1`. The resident importer retains
the complete current reader body with its original private-entry rename and
an unchanged 8,814-byte prefix. Its source identities and both body-byte counts
are updated together.

## Lookup behavior

The existing admission and publication rules still apply: nonindexed,
nonempty, block-aligned directories; a zero high size word; allocated and
in-range metadata/data pointers; no directory holes; valid record lengths and
names; and a complete scan before publication. A matching name near the start
does not hide a malformed record or a duplicate matching name near the end.
Every refusal preserves the complete destination buffer under the documented
resident, immutable and disjoint-buffer preconditions.

The complete pointer-tree capacity exceeds every admitted 32-bit directory
size. That theoretical capacity alone cannot bound work by the disk image:
the selected-pointer checks do not establish unique physical block ownership,
so a corrupt image can reuse the same allocated blocks repeatedly. The volume
check rejects an oversized directory scan with `EIO` before visiting records.
The existing superblock checks already prove that the declared volume fits in
the supplied image and that the image is at most 1 GiB. Image padding does not
enlarge the declared volume.

A consistent supported ext2 directory has allocated, distinct data blocks
throughout its logical size, so its size cannot exceed the whole filesystem.
This necessary bound preserves valid directories. It does not establish global
filesystem consistency or reject every alias within the volume. The mapper's
full `12 + N + N*N + N*N*N` capacity, where `N = block_size / 4`, remains in
place for regular-file mapping, including sparse files.

Request, superblock and current-inode checks retain their existing order.
A nonzero directory high size word still returns `EOPNOTSUPP` before the new
bound. Terminal directory `stat` and directory `pread` type handling retain
their previous behavior because the bound applies only when scanning a directory
for a pathname component. Oversized corrupt parent directories now return
`EIO`; the previous reader could return a matching inode or `ENOENT`, or reach
a later child-inode error. Error-order equivalence for those corrupt inputs is
not claimed.

The 1 KiB and 2 KiB geometries can reach triple-indirect directory data within
the resident volume limit. Their first triple data block requires directory
sizes of 67,384,320 and 537,946,112 bytes respectively. The 4 KiB geometry would
require 4,299,214,848 bytes, exceeding both the directory size field and the
resident volume limit. The two-file, 4,096-byte resident import slots are unchanged.

## Volume-bound source qualification

The current parser source has SHA256
`e2adb7b5079ab0aff9922b276f9522b72a20f57a5858c96a64fad6ad29fc7bf6`.
The two large-directory host campaigns each double-compiled this exact source with an
empty `PATH`, producing the same object SHA256
`b6a11b6cbb4c04c57cabbc90b78555f78fb31645fafd2803a73c8ee6547a48fe`.

| Campaign | Actual result |
| --- | --- |
| Full directory host with the volume bound | 135 native calls: 33 successes and 102 preserving refusals |
| New fsck-clean directory host with the volume bound | Three new 1/2/4 KiB filesystems; 12 native calls and three expected ENOENT results |
| Bounded old-reader control | 11 separate calls on the archived pre-bound native object; oversized stat/read succeeded and absence returned ENOENT |
| Existing parser regression with the volume bound | 476 native calls; 378,424 file bytes and 2,256 stat bytes compared; seven guard-page probes pass |
| Resident VFS import and owners with the volume bound | 184 native imports and 292 owner calls; 204 expected refusals |
| Fsck-clean directory device with the volume bound | Two fresh PC/Q35 boots; 16 parser calls and 16,384 native sector reads |

The new directory host retains all 114 original large-directory cases and adds
21 calls using a small deliberately corrupt alias fixture. Its declared volume
is 2,098,176 bytes and its directory size is exactly one block larger. The
oversized stat/read/missing/zero-read requests return `EIO`; exact-volume
controls still work. Additional cases cover padded images, direct directory
stat/pread, high-word precedence, request and superblock precedence, inode
flags, and zero or misaligned sizes. Complete input, request, destination and
canary bytes are compared on every call. The alias fixture explicitly makes no
fsck-clean or valid-filesystem claim.

The separate clean-filesystem campaign uses captured e2fsprogs 1.47.0 tools.
All three images pass read-only `e2fsck -fn`, and independent `debugfs` bmap,
stat and dump observations agree before HIA execution. The actual wrappers,
ELF tools and their eleven captured dependencies are bound by the saved tool
manifest. These are fresh fixture and native executions for the current source.

The resident regression double-compiles the changed importer and each of the
five unchanged VFS owner adapters. It checks the complete canonical state,
output bytes and preserved buffers across 476 calls on four freshly generated
filesystems. The importer object has SHA256
`6e7870f5afe3b40dff5db11817b71249f9860815f1b9729391caa19ebf0d6a64`;
its retained parser body is the exact current source above.

The existing parser regression also executes anew with the current source,
including read-only input pages and inaccessible suffix pages. An initial
attempt stopped before compilation because the restored source snapshot lacked
its Make include; that zero-native attempt is retained separately. The restored
include matches its published Git blob, and the fresh retry passes every
original assertion. Across the four current-source host campaigns there are
1,099 native calls: 147 large-directory calls, 476 parser-regression calls and
476 resident-import/owner calls. The eleven old-reader controls remain separate.

The new device campaign double-compiles the current reader and the unchanged
snapshot provider, then actually boots the resulting observer on PC and Q35
with the captured QEMU 10.0.13 binary. Each board gets a new fsck-clean 2 MiB
image whose selected pathname record lies in double-indirect directory block
269. The existing four-MiB transport window preserves the original filesystem
bytes and appends zeros. Both boards compare complete snapshots and all eight
request outputs. This proves the component path for the current source;
default-runtime adoption remains a separate uncompleted gate.

The emitted standalone parser object's `dir_find` frame reservation decreases
from 4,592 to 4,480 bytes. This local machine-code observation does not qualify
the complete importer call graph or the default-runtime stack. The component
executions above do not qualify the full default-runtime image.

## Published full-tree checkpoint before the volume bound

The following results belong to the earlier full-tree parser source
`caa26e041d473b54a97c9ee37edd23ca1eff04b28e94cdead4682e017b19942f`.
Their guest results remain historical evidence for that source; the current
source requires its own component and default-runtime execution evidence.

The [checkpoint summary](../validation/native-ext2-large-directories-20261222/summary.json)
separates the new fixtures from the existing e2fsprogs regressions.

| Campaign | Actual result |
| --- | --- |
| New directory host | 114 native calls: 30 successes and 84 preserving refusals |
| New fsck-clean directory host | Three 1/2/4 KiB filesystems; 12 native calls and three expected ENOENT results |
| Existing e2fsprogs parser | 476 native calls; 378,424 file bytes and 2,256 stat bytes compared |
| Existing independent indirect-file reference | 198 native calls; 192 reference spans and 3,364,728 file bytes compared |
| Existing resident VFS import/owners | 184 imports and 292 owner calls; 204 expected refusals |
| New directory device | Two PC/Q35 boots; 16 parser calls and 16,384 native sector reads |
| New fsck-clean directory device | Two PC/Q35 boots; 16 parser calls and 16,384 native sector reads |
| Existing device reader | Six PC/Q35 boots; 48 parser calls and 49,152 native sector reads |

The new host fixtures cover double-indirect directories at 1/2/4 KiB block
sizes and a 1 KiB triple-indirect directory with 65,806 uniquely allocated data
blocks. They compare complete immutable inputs, request bytes, output buffers
and canaries. Missing or unallocated metadata/data pointers, invalid final
records, duplicate names, inode allocation and size-shape failures are included.

The original new fixtures are explicitly synthetic selected-structure filesystems.
They do not claim global fsck consistency or Linux execution. The device
campaign uses the 1 KiB double fixture in the unchanged four-MiB snapshot
window. Only seven pathname literals change in the existing assembly observer;
all instruction-source bytes, ABI checks, call counts and buffer windows are
retained. Both boards compare complete disk/snapshot bytes and all 2,097,152
result-buffer bytes. Triple-indirect guest execution remains unqualified.

The separate e2fsprogs campaign creates ordinary filesystems, expands the root
directory through `debugfs expand_dir`, and moves one existing `tiny.txt`
directory record to the final double-indirect block while preserving its inode
reference count. All three images pass read-only `e2fsck -fn` with exit zero;
independent `debugfs bmap`, `stat` and `dump` agree before HIA execution. Their
root directories contain 270, 526 and 1,038 blocks respectively.

The `--e2fsprogs` guest mode generates another clean 2 MiB, 1 KiB-block image
for each board after native code is frozen. It preserves all original image
bytes and adds 2 MiB of zeros for the unchanged four-MiB transport window.
Both boards execute the eight requests, including lookup in logical directory
block 269, and compare the complete outputs and snapshots. Metadata and payload
expectations come from the independent e2fsprogs manifest. The default synthetic
mode's source transformation and saved-trace observations remain unchanged.

The first resident-import regression stopped because the restored subview
compiler report bound the preceding bootstrap source. A fresh locked subview
bootstrap reproduced the required binary and the subsequent complete import
regression passed. The first failed attempt is retained separately.

## Reproduction

```sh
make test-native-ext2-large-directories \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/qualified/views-compiler \
  NATIVE_EXT2_LARGE_DIRECTORIES_OUTPUT=/unused/host-output

make test-native-ext2-large-directories-virtio \
  HEPTA_KERNEL_COMPILER_DIR=/qualified/kernel-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/qualified/views-compiler \
  QEMU=/qualified/qemu-launcher QEMU_BINARY=/qualified/qemu-system-x86_64 \
  NATIVE_EXT2_LARGE_DIRECTORIES_GUEST_OUTPUT=/unused/guest-output

make test-native-ext2-large-directories-e2fsprogs \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/qualified/views-compiler \
  NATIVE_EXT2_LARGE_DIRECTORIES_E2FSPROGS_OUTPUT=/unused/e2fsprogs-host

make test-native-ext2-large-directories-e2fsprogs-virtio \
  HEPTA_KERNEL_COMPILER_DIR=/qualified/kernel-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/qualified/views-compiler \
  QEMU=/qualified/qemu-launcher QEMU_BINARY=/qualified/qemu-system-x86_64 \
  NATIVE_EXT2_LARGE_DIRECTORIES_E2FSPROGS_GUEST_OUTPUT=/unused/e2fsprogs-guest
```

All entrypoints require fresh output directories and reject optimized Python.
The e2fsprogs targets use `MKE2FS`, `DEBUGFS` and `E2FSCK` when explicit tool
paths are needed; they never mount or repair a host filesystem.
The storage workflow executes them alongside the original e2fsprogs and device
campaigns. Local execution above is separate from GitHub Actions results.

Mounted namespaces, per-read disk ownership, persistence, general process/SMP
integration and default-runtime adoption remain open. Full Linux acceptance is
**HOLD**.
