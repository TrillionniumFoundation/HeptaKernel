# Native dense RAM-file SEEK_DATA and SEEK_HOLE

`src/x86_vfs_dense_seek_syscalls.hepta` extends the separately qualified scalar
provider with origins 3 (`SEEK_DATA`) and 4 (`SEEK_HOLE`). Native HIA performs
the complete graph admission, saved-register decoding, dense-file decision,
shared-OFD publication, and full-width result construction. The original
`x86_vfs_scalar_syscalls.hepta` and its historical origin-3 discrepancy remain
unchanged. This is a new provider, not a relabeling of that older evidence.

The provider's host campaign passes **5,577 complete-call comparisons**,
including 848 actual Linux comparisons. Fourteen separately compiled incorrect
implementations return normally and are detected. This standalone campaign
records **zero guest executions**. Unified-router adoption and actual-exec
qualification must be established separately; full Linux acceptance remains
**HOLD**.

## Exact contract

The ordinary locked Core compiler produces `f0(readbuf, mutbuf, mutbuf) -> u32`.
The external buffers must be valid, disjoint, stable and exclusively owned for
the call. No arbitrary user-pointer or concurrent access contract is added.

| View | Exact bytes | Meaning |
| --- | ---: | --- |
| Saved registers | 128 | Existing kernel-owned register snapshot |
| Reply | 96 | Full u64 syscall result at byte 0, followed by 88 zero bytes |
| State | 8992 | Eight descriptors, eight OFDs and two fixed-capacity RAM inodes |

Malformed view lengths return Core status 1 with every buffer unchanged. A
correctly shaped, supported syscall returns Core status 0 even for a negative
Linux-style result. The full syscall number must be exactly 8 or 72; this
provider retains the old scalar entry's number contract. A common entry may
apply Linux syscall-number normalization before this boundary.

FD and seek origin use their low 32 bits; offset and result preserve 64 bits.
Graph validation remains the original owner admission. After that admission,
descriptor lookup precedes origin validation and origin validation precedes
offset validation. Ordinary SET/CUR/END paths and `fcntl(F_GETFD)` remain
unchanged. Other fcntl commands retain the old bounded provider's `-95` result;
that value is not claimed as general Linux fcntl behavior.

For this **dense RAM inode**, every byte below its current size is data,
including zero-valued bytes. EOF is its only hole.

| Request condition | Result | State effect |
| --- | --- | --- |
| Missing or out-of-range low32 FD | `-EBADF` | None |
| Valid FD, low32 origin outside 0..4 | `-EINVAL` | None |
| DATA/HOLE with a negative offset | `-ENXIO` | None |
| DATA/HOLE at or beyond EOF | `-ENXIO` | None |
| DATA with `0 <= offset < size` | `offset` | Publish the shared OFD cursor if changed |
| HOLE with `0 <= offset < size` | `size` | Publish the shared OFD cursor if changed |

The unsigned comparison used for DATA/HOLE treats negative signed offsets as
outside the file. An empty file has no admissible DATA/HOLE offset. The
existing generation contract is retained: only a changed cursor increments
the OFD generation; unchanged-position success still succeeds at UINT64_MAX;
a required generation increment at UINT64_MAX returns `-EOVERFLOW` without
mutation. This generation ceiling is an internal bounded-owner limit, not a
claim about Linux's internal file objects.

## Primary Linux basis and filesystem limits

The independently retained full `fs/read_write.c` comes from pinned Linux
commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Its 44,809 bytes have SHA256
`3b0f4859b379dce907d3836354bbc1d1fd8af98b84189630125126021f343f23` and Git blob
`ccaaa454dce0240a38c1cb0fa88896dd347b541f`, matching the pinned source tree.
The test checks both identities and the repository's Linux source lock.

The primary basis is
[`ksys_lseek`, `must_set_pos` and `generic_file_llseek_size`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/read_write.c):
FD lookup comes first, and the generic DATA/HOLE policy treats the range before
EOF as data. Actual host execution is recorded separately and ran on Linux
**6.18.64**, not the pinned kernel.

Sparse extent behavior is explicitly outside this dense contract. The
independent reference experiment also observes a 12,288-byte sparse file with
one byte written at 8192. On memfd, tmpfs and ext4, DATA(0) returns 8192 and
HOLE(0) returns 0. Those observations are preserved, not forced to match the
dense policy. Linux differential fixtures fully write and fsync their files;
they do not use ftruncate alone to invent a dense oracle.

## Source and native-code binding

`tests/vfs_dense_seek_syscall_support.py` first rechecks the original scalar
binding. It then proves byte-for-byte identity of all **23 retained helper
functions**, the renamed top-level entry body, and **17 unchanged blocks** of
the seek owner. Only the origin/position blocks change; four new blocks select
the dense policy and construct `ENXIO`. The generation, publication, ordinary
signed-offset arithmetic, graph predicates and flag helpers remain identical.

The new source contains 25 functions, 110 blocks, 600 operation/terminator
lines and 40,442 bytes, within the unchanged Core limits. The native object is
33,840 bytes. Its complete 33,258-byte text is identical in the executing
shared library and has SHA256
`35c06fccfb0c8e68179c44ae6c5b9fa6edbf3bd0699344544fb59e6b7ac6f11d`.
Every production and control object is compiled twice with an empty PATH,
has no undefined symbols, and is checked against the linked text. Compiler,
tool, source and imported test identities are read back before PASS.

## Host qualification

The final r3 campaign compares the complete immutable request, complete reply,
all 8992 state bytes and surrounding canaries. Every main call retains its
complete before, actual-after and expected-after bytes in a compressed trace.

| Main-call group | Calls |
| --- | ---: |
| DATA/HOLE size, signed-offset, cursor and generation boundaries | 2,736 |
| Every descriptor position, both inodes, access modes and append states | 768 |
| Crossed FD/origin/offset error precedence | 96 |
| Invalid complete-state graphs | 84 |
| New shape and unsupported-number cases | 21 |
| Unchanged legacy scalar/native comparisons | 760 |
| Persistent alias and independent-open history | 264 |
| Actual Linux memfd calls | 424 |
| Actual Linux regular-file calls | 424 |
| **Total** | **5,577** |

The actual Linux run additionally checks all three live descriptor cursors
after each call: **2,544 probes** distinguish shared dup aliases from separate
opens of the same inode. The recorded run used ext4 for the regular-file
directory. Another independently authored reference experiment retains 4,080
Linux-only cases across memfd, tmpfs and ext4; these overlap the same semantics
and are not added to the 5,577 native-call total.

Protected-memory execution adds 20 dense start/end-boundary calls, including
14 with read-only state, plus 18 retained scalar boundary calls and eight
retained read-only/inaccessible-tail calls. Six inaccessible view-shape
preflights execute across the dense and retained suites. The inherited
F_GETFD path still reads only the descriptor prefix when the remaining 8608
state bytes are inaccessible.

Fourteen distinct compiled controls cover absent origin support, EOF accepted,
wrong negative-offset errno, swapped DATA/HOLE decisions, full-width FD/origin
misdecoding, missing cursor/generation stores, generation wrap, a generation
consumed on no-op, skipped graph admission, a narrowed result and an unrelated
inode-tail write. Detection requires a normal return and an incorrect result
or complete-state difference; crashes and compiler refusals are not passes.

## Reproduction and retained failures

With the pinned Core compiler available:

```sh
make test-vfs-dense-seek-syscalls \
  HEPTA_COMPILER=/absolute/path/to/native-compiler \
  NATIVE_VFS_DENSE_SEEK_HOST_OUTPUT=build/new-dense-seek-host
```

An optional `NATIVE_VFS_DENSE_SEEK_REGULAR_ROOT` selects a filesystem for the
temporary regular-file oracle. The output directory must be new. Before the
main Makefile includes the new fragment, the same target can be executed with
`make -f Makefile -f tools/vfs_native_dense_seek_syscalls.mk`.

The [retained evidence](../validation/native-vfs-dense-seek-20261208/) contains
the full r1 failure, r2 PASS and final r3 PASS, every native/control object,
source snapshots, complete-call traces and the independent reference. R1
stopped in the test harness when it attempted to decode a zero-length legacy
request before checking its length; no kernel failure is attributed to that
harness error. R2 added the length guard and passed. R3 additionally binds the
Linux source lock and retains both inherited HIA owner sources. Repeated runs
are versions of the same coverage and must not be summed.

This increment does not provide sparse allocation tracking, persistent
filesystems, concurrent OFD ownership, general process isolation, arbitrary
user-pointer recovery, or full Linux lseek/filesystem equivalence. Standalone
host qualification does not establish guest adoption.
