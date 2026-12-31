# Owned pathname input for the private exec preparation chain

`native_disk_init_exec_path_capture_v1` derives the executable selection from
a captured user pathname and the same canonical VFS state used for argument
capture. Its output feeds the existing
`native_disk_init_exec_capture_prepare_v1` consumer.

The older consumer takes a complete capture binding containing an expected
exec epoch, candidate inode and inode epoch. This producer supplies those fields
from the existing pathname query and canonical inode records. Its caller supplies
the raw syscall frame, the context snapshot and fresh private output storage.

## ABI and ownership

The source uses the published `hepta.hia.program.userviews.v1` profile. The export
returns a full-width `u64` status and has three buffer arguments:

| Argument | Access | Exact bytes | Meaning |
| --- | --- | ---: | --- |
| Raw frame | Read only | 160 | Original syscall number, pathname, argv and envp pointers |
| Context | Read only | 122,880 | Owned memory, namespace and canonical VFS state |
| Work | Mutable | 132,096 | Captured input binding, pathname and per-call record |

The six machine argument words follow the existing buffer ABI. The raw frame
and context are preserved. The caller supplies separate, valid allocations and
keeps the completed binding immutable while the existing preparation consumer
uses it.

| Work region | Offset | Bytes |
| --- | ---: | ---: |
| Raw snapshot | 0 | 160 |
| Context snapshot | 160 | 122,880 |
| Existing argv/env capture | 123,040 | 8,768 |
| Executable selection | 131,808 | 32 |
| Expected capture generation | 131,840 | 8 |
| Captured pathname | 131,848 | 64 |
| Per-call record | 131,912 | 184 |

The first **131,848 bytes** retain the complete existing consumer binding layout.
The consumer receives the current producer return value, a read-only view of
that exact prefix and its existing 390,704-byte private preparation packet.
The producer and consumer execute sequentially; this adds no wrapper around the
older preparation call stack.

The selection contains the expected exec epoch, candidate inode, inode epoch
and a zero reserved word. The expected exec epoch comes from canonical offset
9,000; inode epochs come from canonical offsets 768 and 4,880. The complete
64-bit values and owner generation are retained.

## Pathname and candidate selection

The input is an execve request: the low 32 bits of the raw syscall number must
equal 59. The pathname pointer at raw offset 72 is a full-width address. The
argv and envp pointers remain at offsets 80 and 88.

The producer asks the existing owned user-copy planner and terminal for at most
64 pathname bytes, then uses the unchanged `native_vfs_path_stat_root` logic to
query the namespace and canonical VFS root. The pathname bytes are preserved in
private storage. A NUL within the readable prefix completes the pathname even
when later bytes would be unavailable. A complete 64-byte prefix without a NUL
has the existing bounded pathname result, `-ENAMETOOLONG`.

The supported canonical candidate records are resident regular-file inodes
1 and 2. Directory selection returns `-EACCES`. Namespace aliases, leading
slashes, missing entries and unsupported components follow the existing
pathname provider. The legacy pathname window used by that provider is private
staging storage; it does not authorize a user address outside the owned-copy
mechanism.

After a regular candidate is selected, the original argv/env capture logic runs
against the same source context. The producer verifies the complete raw snapshot
and generation binding, then writes its final READY state last.

## Return and failure behavior

The current return value is authoritative. A READY value left in storage from a
previous call is insufficient to admit the consumer.

The output extent is checked first. An invalid output extent returns `-EINVAL`
without writing the supplied storage. With the exact output extent, the producer
clears both READY words before checking input extents or the syscall number.
Failures after admission also clear both words. Other private scratch bytes may
contain a partial diagnostic record after an admitted failure.

| Condition | Result |
| --- | --- |
| Input extent or syscall contract mismatch | `-EINVAL` |
| Null or unavailable pathname | `-EFAULT` |
| Short readable prefix without a NUL | `-EFAULT` |
| Complete 64-byte prefix without a NUL | `-ENAMETOOLONG` |
| Missing pathname entry | Original `-ENOENT` |
| Directory candidate | `-EACCES` |
| Unsupported pathname component | Original `-EOPNOTSUPP` |
| Malformed provider output or changed generation | `-EIO` |
| Original argv/env capture failure | Original negative status |

The original VFS query retains its graph-validation order, including graph
errors that precede a pathname fault. Unexpected positive provider statuses are
converted to `-EIO`. The unchanged preparation consumer still checks the current
capture status and the complete binding before modifying its private output.

## Source lineage and compilation

The author checks the pinned original sources and exact reconstruction of the
retained capture functions. All nine original argv/env capture functions appear
in the new object under private names. Their bodies recover the original text
after the declared renaming is reversed.

This composition uses the published compiler's existing privileged-import
allowlist. Its external imports are the original user-copy planner, user-copy
terminal and pathname query. The complete original capture owner is internal
to the new object. The original source files and released compiler are preserved.

The ABI JSON records the source hash, imported signatures, per-function lineage,
regions, error order and consumer contract. Validation must bind the actual
compiled objects and their complete linked text. Standalone compilation,
a native component campaign and default-kernel execution are separate results.

## Integration scope

This component owns pathname capture and resident candidate selection for the
private preparation input. Its five-object graph has been compiled and statically
linked with the real user-copy terminal. The complete text and ABI bindings are
preserved in `validation/exec-path-static-link-v1-20261230/`. This static build
performed ten compiler invocations, four resolved external call relocations and
zero subject calls.

The current Python reference data passed 202 cases. Its 38 success results
comprise 32 inputs whose complete modeled request ranges are owned and six inputs
that succeed after a NUL-terminated owned prefix. The recorded scope is
`FUNCTION_CLOSURE_REFERENCE`: 223 exact function, class and constant fragments
from 20 pinned source files. The actual run and full fragment inventory are in
`validation/exec-path-function-closure-reference-20261230/`. This evidence checks
the reference data and does not execute the HIA implementation.

Native pathname/capture behavior, the sequential call into the original prepare
consumer, physical user copying and CPL3 execution still require their own
execution evidence. Native admission-gate execution is recorded as
`NOT_EXECUTED_BY_SCOPE`; it is not inferred from successful static linkage.

The next integration boundary is live image publication through the default
kernel's execve route. General filesystem traversal, symlinks, mutable cwd and a
general execution-permission model remain outside this bounded producer.
`runtime_qualified` and `default_runtime_adopted` remain false, and full Linux
acceptance remains `HOLD`.
