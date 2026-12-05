# Native shared-inode ftruncate

`src/vfs_open_owner.hepta` now integrates x86-64 `ftruncate` (syscall 77)
with the canonical shared inode and dynamic open-file-description owner. The
original native `vfs_ram_file_truncate.hepta` performs the work on a staged
inode view. The owner independently checks the entire result and publishes
only the canonical inode size, changed data range, and inode version. Actual
CPL3 clients reach this composition through the existing syscall entry.

Opening an inode independently or duplicating its descriptor observes the
same file size and contents. Truncating through any writable alias preserves
all open-description cursors, including independent cursors beyond the new
EOF, beyond the 4096-byte backing, or at `INT64_MAX`. It also preserves every
FD generation, FD flag, OFD generation, access mode, append flag, and reference
count. `O_APPEND` affects subsequent writes; it does not change the requested
truncate length or move the cursor during `ftruncate`.

## Length, access and data semantics

The length argument retains all 64 bits and is interpreted as signed.
Negative length returns `EINVAL` before descriptor lookup, including an
invalid descriptor. A nonnegative length with an invalid descriptor returns
`EBADF`. A live read-only regular-file descriptor returns `EINVAL`. These
orderings and errors are measured with raw x86-64 Linux syscalls; descriptor
numbers use the low 32 bits of their argument register.

Within the admitted range, shrinking discards the removed bytes and growing
makes the new interval read as zero. The bounded backing also clears the
removed interval immediately. Shrink followed by growth cannot reveal the
previous contents. Bytes before the smaller endpoint and after the larger
endpoint remain identical. A same-size call performs no canonical state
stores and does not increment an epoch.

The backing remains exactly **4096 bytes per inode**. Requests above that
limit return the explicit bounded-profile policy `EFBIG`, leaving state
unchanged. That limit is not Linux filesystem completeness. The guest scenario
contains one such refusal, expressly excluded from Linux parity counts; its
other 60 mixed syscalls match the Linux oracle.

A changed length increments only the inode epoch. If that epoch is already
`UINT64_MAX`, a size change returns `EOVERFLOW`; a same-size request succeeds.
This preserves the existing no-wrap identity contract. File timestamps,
set-ID mode updates, persistent storage, arbitrary filesystem limits, process
FD ownership, locking, and fault recovery are subsequent integration work.

## Staged publication and stale I/O

A prepare captures the descriptor epoch, OFD identity and epoch, canonical
cursor, inode identity and epoch, access flags, and original size. The staged
RAM cursor is clamped to the backing capacity so the unchanged standalone
primitive can operate. The full original cursor remains in the captured plan
and is checked against canonical state before publication.

The commit checks the native reply, work header, old-size capture, and all
4096 staged data bytes. It requires zeros exactly in the changed size interval
and equality to canonical data everywhere else. An altered prefix, unused
tail, reply, size, cursor, or identity rejects the whole commit before any
canonical store. The old size is explicitly retained after the native reply:
the primitive replaces the work size, and a version check alone would not
bind an independently corrupted original size.

Changing size invalidates prepared sequential reads, sequential writes,
`pread64`, and `pwrite64` on the same inode, even when performed through an
independent open. Shrink followed by restoration of the old size still
invalidates those plans because the epoch changed. Same-size truncation and
changes to an unrelated inode do not invalidate them. Prepared truncate
transactions similarly reject a same-inode write or truncate, descriptor
reuse, or movement of the selected OFD cursor.

The owner retains its existing exclusive, single-owner contract. Request,
reply, staged work, canonical state, and user buffers must be live and
disjoint. No SMP atomicity or recovery from faults during final stores is
claimed by this transaction boundary.

## Native ABI

Prepare uses the existing phase 0 request of exactly 48 bytes and a reply of
at least 4216 bytes. Canonical state remains exactly 8992 bytes.

| Request byte offset | Meaning |
| --- | --- |
| 0 | Phase 0: prepare |
| 8 | Operation 8: shared-inode truncate |
| 16 | Raw descriptor argument |
| 24 | Raw signed 64-bit desired length |
| 32, 40 | Reserved, zero |

The first 96 reply bytes are the existing captured identity plan. Its result
field at byte 16 carries the desired length. The next 4120 bytes are the RAM
work header and backing. Work generation is the inode epoch; its cursor is
the bounded temporary cursor, never a replacement for the canonical cursor.

Commit uses phase 4, operation 8, a request of exactly 4304 bytes, and a reply
of at least 96 bytes.

| Commit byte range | Meaning |
| --- | --- |
| 0–47 | Original request, with phase changed to 4 |
| 48–143 | Captured 96-byte identity plan |
| 144–4263 | Native primitive's resulting 4120-byte work view |
| 4264–4295 | Native primitive's 32-byte reply |
| 4296–4303 | Original work size captured before invoking the primitive |

The standalone primitive receives its unchanged 24-byte request
`(operation 5, captured inode generation, desired length)`. Success returns
zero status and a zeroed owner reply. Malformed or stale commit data returns
structural status 2 and signed `EIO` in reply word 1 without modifying state.
The assembly transport maps this to `-EIO`; normal syscall errors are already
returned in the prepare reply. A reply shorter than 96 bytes returns status 1
without writing it.

## Independent execution evidence

The native campaign runs **1727 checks**: 447 mixed operations, 1206 access,
length, cursor and epoch boundaries, 26 stale-plan cases, 44 corrupted or
malformed cases, and four memory-protection cases. The latter keep all FD/OFD
storage read-only while shrinking or growing, and all canonical state
read-only for same-size and refused transactions. Request buffers are
read-only and bounded by inaccessible guard pages.

A separate real Linux campaign compares **168 `ftruncate` calls** using
independent read/write, read-only and write-only descriptions plus a duplicate.
After every call it checks the file's logical contents, size and all four
cursors. Six separately compiled native mutants must fail: missing size
publication, missing inode version, missing zero publication, missing native
primitive zeroing, primitive cursor replacement, and ignored captured inode
epoch.

The actual CPL3 scenario executes **61 genuine syscalls**, including 21
`ftruncate` sites interleaved with open, duplicate, close, flag queries,
seeking, all four existing I/O forms, and descriptor reuse across two inodes.
The Linux oracle covers 60 calls, including 20 `ftruncate` calls; only the
4097-byte bounded-capacity refusal is excluded. Every included call checks
returned bytes, all active cursors, close-on-exec flags and canonical logical
file data against Linux. Client code checks all preserved GPRs and the user
stack; every negative return checks complete canonical state and the entire
user page against snapshots.

Eight images run on both PC and Q35, giving **16 executions**. Besides the
positive image, native controls omit size publication, inode version, zero
publication, primitive zeroing, or preserve the wrong temporary cursor. Two
transport controls corrupt the old-size capture and captured inode epoch.
Each requires its exact exit, terminal marker, admitted-frame count and
refusal count. The missing-version image reaches the final CPL3 UD2 and is
rejected by the full canonical-state observer. The other controls reach the
specified client failure UD2. A crash or timeout is a failure.

The native-entry profile contains **34 complete native HIA objects** per
image, including native syscall MSR setup and initial user IRET. Each source
is compiled twice with an empty PATH; native machine bytes must remain
identical through symbol renaming, linking and Multiboot wrapping. The boot
object is checked to exclude an assembly initial-user transition. Remaining
SYSCALL/SYSRET transport and independent observations are still explicit
assembly, so this is not a claim that all target code is HIA.

The prior open, positional-I/O and lseek native campaigns remain required,
as do all 70 original PC/Q35 regression executions. Reports retain source,
observer, compiler, object, image, serial-log and CPU-trace identities under
`validation/native-guest-open-truncate-20261205/`.

```sh
make test-guest-open-truncate-native test-guest-open-truncate-native-entry \
     HEPTA_COMPILER=/absolute/path/to/native-compiler \
     HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
     QEMU=/absolute/path/to/qemu-system-x86_64
```

The ordinary `test-guest-open-truncate` target retains the older initial-entry
profile for regression coverage. Dedicated CI bootstraps both pinned compiler
profiles, runs the new native-entry campaign, and runs all three prior VFS
native and guest campaigns. The shared owner still has two inodes, eight FDs,
eight OFDs and a 4 KiB backing per inode. This change closes the bounded
regular-file `ftruncate` composition gap; full Linux acceptance remains
`HOLD`.
