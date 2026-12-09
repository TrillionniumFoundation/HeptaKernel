# Direct native writes after actual file exec

The separate write-user guest calls `native_vfs_write_user` with the real
4096-byte user window. Writes enter that native HIA function before the old
whole-page stage-in, unified arena router and stage-out. The existing native
sequential owner supplies admission, bytes, canonical state publication and
error ordering; the direct entry supplies a complete 64-bit syscall result.
The older guest profiles retain their original transport and evidence.

The production input contract is three disjoint borrowed roots of **224 / 4096 /
9024 bytes**. The input window is based at `0x600000`; the saved syscall RSI
selects an offset within it. This remains a bounded, exclusively owned RAM-file
profile. Arbitrary faultable user copying and full Linux acceptance remain open.

## Actual page removal around early-return calls

The guest derives an isolated copy of the existing unified fixture. Its static
ELF replaces six state-neutral `F_GETFD` probes with the following actual
post-exec writes. The original getter probes remain in their historical
profiles.

| Phase | Descriptor | Saved address | Count | Required result |
| --- | ---: | ---: | ---: | --- |
| 40 | 1, closed by exec | `0x600800` | 1 | `-EBADF` |
| 41 | 4, read-only | `0x600800` | 1 | `-EBADF` |
| 42 | 2, writable | 0 | 0 | 0 |
| 43 | 2, writable | `0x800000000000` | 0 | `-EFAULT` |
| 44 | -1 | `0x600800` | 0 | `-EBADF` |
| 45 | 2, writable | 0 | 1 | `-EFAULT` |

For each of these six calls, the test observer reads the currently installed
page-table identity, records the original 4-KiB leaf and clears the actual
`0x600000` leaf PTE. It executes `INVLPG` before entering the native HIA write
function. The separate `0x601000` user stack page and kernel memory remain
mapped. On return the observer requires the leaf still to be absent, restores
the exact old entry and invalidates that address again before readback or return
to CPL3.

This removal is explicitly **NON-HIA test fault injection**. It does not claim
a new kernel mapping owner or a general fault handler. Observational copies
are taken while the page is mapped, before and after the direct call; they do
not become the native owner's input. The native function's pointer remains the
real `0x600000` window while that window is absent.

All six calls return the expected value without a CPU exception. Every request,
user-window and 9024-byte canonical-state byte matches its independent model;
the early calls preserve the entire state. This establishes that those actual
early-error and zero-count paths do not dereference the supplied user window.

The later successful phase-70 write reads one real user byte, returns one and
publishes the shared cursor transition. It uses the mapped window directly and
also bypasses stage-in and stage-out. Its entire input page stays unchanged.
The rest of the mixed open/seek/read/positional-I/O/dup/close workload uses the
retained unified transport and is checked against the complete state history.

## Native incorrect controls

Two separate HIA control objects coexist with the unchanged production objects.
They are selected only at the first post-exec write, phase 40.

**Eager input access.** A HIA wrapper loads byte zero of its user argument before
calling the real write owner. On both PC and Q35 it produces a real CPL0 page
fault at `CR2=0x600000`, with a non-present-read error of zero. The observed RIP
must fall within the independently bound compiled control object and identify
its `movzbl (%rax),%eax` instruction. The observer records the CPU's six-word
hardware frame, the complete guarded request and canonical state while the
page is still absent. Both roots remain unchanged, and the faulted syscall
has no selected return. An arbitrary fault or timeout is not accepted.

**Incorrect errno extension.** Another HIA wrapper calls the production entry
and masks the returned result to 32 bits. It returns normally with
`4294967287` instead of the full-width `-9`. The complete selected return frame
contains that exact wrong value, all state remains correct and the real CPL3
ELF detects the mismatch at its exact `exec_bad` `UD2`. This separately checks
the 64-bit return boundary without relying on the eager-load fault.

## Results and independent reference

The first complete campaign passed all six QEMU processes:

| Variant | Boards | Raw captures per board | Selected returns per board | Result |
| --- | --- | ---: | ---: | --- |
| Production | PC, Q35 | 73 | 72 | PASS |
| Eager native input load | PC, Q35 | 41 | 40 | Exact native CPL0 page fault detected |
| Zero-extended errno | PC, Q35 | 41 | 41 | Exact wrong result returned and detected in CPL3 |

Each production guest has **7 direct write returns**, including **6 with its
input page absent**, and **59 remaining unified routes**. The positive pair
therefore records **146 raw captures, 14 direct writes and 12 unmapped-input
returns**. Its 118 remaining routes retain 236 native staging calls. No write
is credited as a staging call.

The same **3518-byte static ELF** also executes on the actual Linux **6.18.64**
host. The 37-call setup prefix agrees, actual `execve` enters identical ELF
bytes, all six new result comparisons pass and the program exits zero with
the expected complete beta contents. The host execution does not reproduce
the QEMU observer's temporary PTE removal. It is an independent syscall/result
reference, not a boot of the separately pinned target Linux baseline.

The production composition contains **15 native objects, 28 ABI records and
12 declared relocations**. The newly compiled direct entry binds to the existing
unchanged sequential owner; it does not duplicate or replace that owner.
Native prelink admission and static linking consume the same sealed memfd
bytes. Every relocated code byte, original object, source and tool identity is
reread. The model's complete before/after states are stored before QEMU runs.

## Reproduction and preserved scope

```sh
make test-guest-native-vfs-write-user \
  HEPTA_COMPILER=/qualified/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/qualified/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/qualified/syscall \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/qualified/link-views \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/qualified/subviews \
  QEMU=/qualified/qemu-wrapper \
  QEMU_BINARY=/qualified/qemu-system-x86_64 \
  NATIVE_VFS_WRITE_USER_GUEST_OUTPUT=/new/write-user-guest
```

The output directory must be new. The harness edits only its copied workspace,
retains original and derived fixture bytes, and rereads the unchanged live
inputs before accepting its report. Complete local evidence is retained under
[the write-user guest campaign](../validation/native-vfs-write-user-guest-20261208/).

The result closes the eager whole-page staging problem for this direct write
composition. Successful writes still require the requested bytes to be mapped
and stable. There is no exception-table recovery, partial-copy-on-fault behavior,
SMAP/user-access protocol, mapping-race proof or general multi-page copy. The
remaining syscall families retain their prior transport, and assembly bootstrap,
test observation and exec/exit glue remain. No complete syscall obligation or
whole-system acceptance gate is closed; full Linux acceptance is **HOLD**.
