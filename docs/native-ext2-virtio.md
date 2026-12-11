# Native HIA virtio-to-ext2 reads

This composition reads a real ext2 filesystem through the existing native HIA
legacy virtio driver and the new [native sector snapshot owner](native-virtio-snapshot.md).
The [native ext2 parser](ext2-readonly.md) then resolves paths, returns metadata,
and reads regular-file data from the resident snapshot. The boot observer has
no sector-submission, completion-polling or sector-copy loop.

## Actual execution path

Each fresh guest calls the HIA snapshot entry once with destination `0x800000`,
length 4 MiB, first sector zero, 8,192 sectors and a per-sector poll budget of
1,000,000. HIA initializes the device, submits and completes every read, and
copies the completed payload into the reserved snapshot. Only a zero return
admits that complete image to the parser.

The same frozen guest image then makes eight native parser calls: stat a nested
regular file, read its full contents, cross the direct/single-indirect boundary,
read a partial EOF prefix, read beyond EOF, read a sparse file, refuse a missing
pathname, and stat the root directory. The observer records complete requests,
outputs and unused output suffixes, the final driver context, and the entire
snapshot. Expected file bytes and metadata come from independently authored
payloads and real `mke2fs`/`debugfs` operations after the executable is frozen.

The filesystem is an eager resident snapshot. It does not yet attach open file
descriptions to the existing VFS or provide a process-visible mount. Ordinary
legacy virtio hardware retains a writable backing configuration, but this
workload submits only reads and checks that every backing-disk byte is unchanged.

## Retained qualification

The [December 11 evidence package](../validation/native-ext2-readonly-20261211/)
contains source snapshots, exact compiled objects, complete disk images, actual
guest traces, commands, tool identities and reports. The corrected parser
requires the ext2 large-file feature for regular files of at least 2 GiB.
Its final host and guest campaigns use the same corrected source bytes.

| Campaign | Observed result |
| --- | --- |
| Native host parser | 476 calls across four real filesystem geometries |
| Exact host output | 378,272 file bytes and 2,256 stat bytes |
| Protected-page probes | Seven calls with read-only inputs and inaccessible suffix pages |
| Filesystem guests | Six fresh PC/Q35 processes across 1/2/4 KiB blocks |
| Native filesystem calls in guests | 48 stat/pread calls |
| Native filesystem transport | 49,152 completed sector reads |
| Complete disk bytes checked | 25,165,824 |
| Complete resident snapshot bytes checked | 25,165,824 |
| Queue position reuse | Eight wraps in each filesystem guest |

The separate snapshot controls run six additional PC/Q35 guests. They cover a
nonzero starting sector, the maximum 16,384-sector/8 MiB snapshot, and a request
past actual device capacity after initialization. They observe 32,802 completed
reads, compare 16,796,672 snapshot bytes and preserve 768 adjacent canary bytes.
Capacity refusals leave the complete destination unchanged and show zero queue
submissions, completions and polls, including actual available/used indices.
The maximum-size pair crosses 16 queue-position wraps per guest. Timeout and
reset recovery remain unqualified.

Both native owners are compiled twice with empty `PATH` and identical results.
The snapshot uses the unchanged kernel compiler; the parser uses the unchanged
borrowed-view compiler. The executable checker matches both complete native
text sections in ELF64 and ELF32, verifies actual CALL targets and continuations,
checks load segments and physical-buffer separation, and binds all frozen
source/tool identities. This does not replace the separate native linker and
general memory-ownership obligations.

## Reproduce

```sh
make test-native-ext2-readonly \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  NATIVE_EXT2_READONLY_OUTPUT=build/ext2-host

make test-native-ext2-virtio \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  QEMU=/path/to/qemu-launcher QEMU_BINARY=/path/to/qemu-system-x86_64 \
  NATIVE_EXT2_VIRTIO_OUTPUT=build/ext2-guest

python3 -B tests/test_virtio_snapshot_runtime.py \
  --compiler-dir /path/to/kernel-compiler \
  --qemu /path/to/qemu-launcher --qemu-binary /path/to/qemu-system-x86_64 \
  --output build/ext2-snapshot-runtime
```

The fixture tools use `mke2fs`, `debugfs` and `e2fsck` from `PATH`; the respective
`MKE2FS`, `DEBUGFS` and `E2FSCK` environment variables can select explicit paths.
No host filesystem mount or physical host disk is needed. Each output directory
must be new, preserving previous results. The dedicated workflow reproduces both
locked HIA compilers and runs all three runtime campaigns with retained outputs.

## Remaining kernel integration

The contract still has one exclusive BSP, fixed resident physical buffers,
polling I/O and an immutable image. VFS syscall attachment, general executable
loading, default boot adoption, writeback, recovery, partitions,
asynchronous I/O and SMP ownership need separate implementation and evidence.
The original ext2 scope includes more than this reader. Its source-family status
is therefore `IN_PROGRESS`; all complete Linux obligations remain **HOLD**.

A subsequent [disk ELF composition](native-ext2-exec.md) qualifies bounded
native loading and actual CPL3 entry from this filesystem. Its separate
evidence does not establish VFS `execve` or general process replacement.
