# Shared regular-file O_NONBLOCK boundary owner

This candidate adds an ordinary HIA owner for the shared `O_NONBLOCK` bit
around the existing bounded file syscall implementation. The existing
`O_APPEND` owner and all of its open, write, positional-I/O, descriptor and
exec providers remain unchanged. This document specifies the component and
its composition obligations. The standalone ordinary host campaign was
observed to pass at the exact source revision recorded below; guest and
whole-runtime qualification remain separate.

The source is [disk_init_nonblock.hepta](../src/disk_init_nonblock.hepta);
its machine-readable contract is
[disk-init-nonblock-abi.json](../compatibility/disk-init-nonblock-abi.json).
Source SHA-256 is
`bda4e5cb5830e7e21c17599a4376cfd06a9bcdd274fc98c7857caf35551d96e6`.
Full Linux acceptance remains **HOLD**.

## The actual behavior gap

The existing [status-flags provider](native-vfs-status-flags-syscalls.md)
already stores shared `O_APPEND`, invalidates affected staged operations
through its canonical OFD epoch and implements `F_GETFL`.
The [post-exec guest campaign](native-vfs-status-flags-guest.md) separately
records actual native syscall execution of those operations through aliases.

The existing representation admits only 0 or 1024 in each canonical OFD
flags word. Several unchanged planners use a nonzero flags word to select
append. Writing 2048 into that word would break the representation:
some owners reject it, and nonzero-as-append helpers would choose the wrong
position. This candidate keeps that word unchanged and adds a separate
2048-or-zero field for each of the eight OFDs.

The existing [604-fixture Linux campaign](native-ofd-flags-linux-reference.md)
is a reference for regular-file `O_NONBLOCK`/`O_APPEND` interaction.
Its host and pinned-Linux observations did not execute this candidate.
The reference distinguishes shared description flags, per-descriptor
`FD_CLOEXEC`, an independent description's cursor, complete buffer contents,
file bytes, and sequential versus positional I/O. In particular, a
nonblocking regular-file write without `O_APPEND` must not be appended.

For these resident regular files, the new bit has no effect on when I/O
completes. The old I/O owners continue to choose their existing position,
length, permission, copying and error behavior. There is no new asynchronous
I/O engine or blocking-device support.

## Interface and storage

The two public functions are ordinary `disjoint.v1` HIA and have no imports:

| Export | Parameters | Machine argument words | Result |
| --- | --- | ---: | --- |
| `native_disk_init_nonblock_begin` | `raw: mutbuf`, `context: mutbuf` | 4 | `u64` |
| `native_disk_init_nonblock_end` | `raw: mutbuf`, `context: mutbuf`, `bridge_status: u32` | 5 | `u64` |

The exact roots are the existing 160-byte raw frame and 122,880-byte composite
context. Both lengths are checked before any payload read or write.
The roots must be authenticated, resident, stable, exclusively owned and
physically disjoint for the complete begin/provider/end interval. The
component neither extracts addresses nor verifies physical provenance.

The new allocation is context `[119040,119200)`, inside the existing root:

| Relative sidecar offset | Bytes | Meaning |
| --- | ---: | --- |
| 0 | 64 | Eight OFD words, each exactly 0 or 2048 |
| 64 | 8 | Active transaction: 0 when idle, 1 while armed |
| 72 | 8 | Incoming syscall number, low 32 bits |
| 80 | 8 | Incoming second argument / fcntl command, low 32 bits |
| 88 | 8 | Incoming first argument / descriptor, low 32 bits |
| 96 | 8 | Projected raw-frame word offset: 0, 80 or 88 |
| 104 | 8 | Complete original argument; zero when no projection is selected |
| 112 | 8 | Eight-bit mask of OFDs whose reference count was nonzero |
| 120 | 8 | Target OFD ID, 0–8; recorded only for syscall 72 |
| 128 | 8 | Whether open/openat selects the existing owned-path route |
| 136 | 24 | Reserved zero words |

All 96 transaction bytes must be zero before begin. A normal end clears them
again. The eight persistent words remain independent of the OFD's mutable
generation: reads, writes, seeks, dup and status changes can advance that
generation without ending the description's lifetime.

The canonical 9,024-byte VFS state at context 70,112 is **read-only to this
new owner**. Its eight 48-byte OFD rows still contain generation, inode,
cursor, access, append-only flags and references. The separate descriptor
flag sidecar retains its original generation/`FD_CLOEXEC` interpretation.

## Exact begin and end protocol

Begin first validates the two shapes, the eight persistent words and the
entire idle transaction. Any refusal at this stage leaves both roots
unchanged. It records the incoming values, target and live mask, then removes
only bit 2048 from the following raw argument:

| Incoming operation | Selected raw word |
| --- | ---: |
| open, syscall 2 | 80 |
| openat, syscall 257 | 88 |
| fcntl, syscall 72, command low32 equal to 4 | 88 |
| Every other operation | None |

The mask is the full-width value 18446744073709549567. High argument bits and
every other low flag bit are preserved. The original provider still decides
the failure or ignored-bit rules for access bits, `O_TRUNC`,
`O_LARGEFILE`, `O_CLOEXEC`, `O_DIRECT`, `O_NOATIME` and other
represented or unsupported flags.

The original frame provider runs once with exactly its old ABI and
canonical state. Its `u32` return is the **bridge status**, not the Linux
syscall result. The Linux result is the complete 64-bit raw RAX word at
offset 112. End requires those values separately:

| Operation outcome | New bit publication |
| --- | --- |
| Bridge status is nonzero | None |
| Bridge status 0, open/openat RAX in `[0,8)`, newly live target | Publish the original argument's bit |
| Bridge status 0, `F_SETFL` RAX exactly 0, same live target | Publish the original argument's bit |
| Bridge status 0, `F_GETFL` successful canonical result | OR the shared bit into the full result |
| Negative Linux errno, including failed open or setter | None |
| Other syscall or fcntl command | None |

A setter result whose low 32 bits are zero but whose full value is nonzero is
not success. A high-bit bridge status is not success either.
For a getter, the old result must equal the unchanged canonical
`32768 | (access - 1) | append` result before adding the sidecar bit.
The successful new getter result is written to raw offset 112, the existing
adapter-result word at context 79,272 and the old scalar-reply result at
context 70,016. The other reply bytes remain the old provider's bytes.

A NONBLOCK-only setter does not increment the canonical OFD epoch.
The new bit is outside the old I/O plan and does not alter regular-file I/O.
An otherwise valid old staged operation remains valid. An append change
still performs the old provider's original epoch transition.
This distinction depends on the exclusive current syscall interval and does
not claim concurrent publication semantics.

## Complete projection restoration

Begin may project the raw flag argument while the original provider captures
its private request snapshots. End restores the complete original argument;
it never leaves the caller's original flag word with bit 2048 stripped.

The restoration scope follows the actual existing capture path:

| Provider exit | Restored locations for a projected argument |
| --- | --- |
| Any normal provider return | The original raw word at 80 or 88 |
| Bridge status 0, including a negative Linux errno | Raw, saved frame at context 79,136, and packet at context 65,696 |
| Bridge status 0 on an owned open/openat pathname | Those locations and the private request at context 79,312 |
| Early nonzero bridge refusal | Raw only; uncaptured private snapshots retain their prior contents |
| Exec or any unprojected operation | No argument or request-snapshot restoration |

The saved/packet/request field offset is raw offset minus 48, so it is 32 or
40. The fixed-size packet owner copies all 128 saved-register bytes and has
only shape refusal. In the admitted fixed subviews it succeeds. The owned
open path first captures the saved frame and 136-byte private request, then
creates the same packet. Thus a Linux-level open error still has captured
snapshots to restore. Initial process or raw-frame bridge refusals precede
capture and must not cause synthetic snapshots to be written.

Owned-path selection uses the existing numeric start intervals
`[0x40000000,0x40008000)` and `[0x40200000,0x40240000)`.
This test selects which original snapshot was produced. It does not admit,
dereference or copy a pathname; the old planner and transfer providers retain
those duties.

Exec is never projected. A successful exec can replace the return frame, and
end does not restore the incoming frame or its arguments over that new frame.

## Lifetime contract

Reconciliation runs after every paired provider return, independently of the
bridge status and Linux errno. A sidecar bit survives only if that OFD's
reference count was nonzero both before and after the call. A free row or a
newly occupied row is cleared before a successful new-open or setter
publication is applied.

| Existing operation | Lifetime consequence |
| --- | --- |
| dup or `F_DUPFD[_CLOEXEC]` | The source remains live; aliases refer to its one shared sidecar word |
| dup2/dup3 to a different description | The existing source retains its bit; a target description losing its last reference is cleared |
| dup2/dup3 within the same description | No new OFD is allocated; that description retains its bit |
| close with other aliases | The row remains live and retains its bit |
| Final close | The row becomes free and its bit is cleared |
| close_range | Every row is reconciled; retained aliases preserve their shared bit |
| Successful exec | Surviving descriptions retain bits; final `FD_CLOEXEC` releases clear them |
| Exit cleanup, including a nonzero cleanup bridge status | Actual reference-count changes are reconciled |
| Later open reusing a freed slot | The slot starts with no inherited bit; only the new open's argument can set it |

The before/after mask is sufficient for the **frozen current operation set**.
It is not a general allocator-generation scheme. The original open paths
allocate a previously free OFD. Original replacement first adds a reference
to an already existing source and releases the different old target; it does
not allocate an OFD. Exec stages release counts and copies staged metadata,
without allocating a replacement description. No admitted single operation
closes a live description and allocates a new description in the same slot
before returning.

All top-level calls that can mutate descriptors or references must be
bracketed. Unobserved mutations, additional threads, a future combined
close-and-open operation, or a provider changed to allocate during exec
require a revised identity contract. A live-to-free-to-new-live transition
hidden inside one interval would not be detected by the live mask and is
expressly outside this version.

## Refusals and cleanup

The component has three kinds of failure, distinct from Linux errno:

| Boundary | Component result | Mutation |
| --- | --- | --- |
| Either exact root shape is wrong | Full-width -22 | Neither payload is read or written |
| Begin sees bad sidecar bits or a nonidle transaction | Full-width -5 | Neither root is changed |
| End sees invalid sidecar bits or malformed transaction | Full-width -5 | Neither root is changed |
| End has a valid transaction but projected argument, successful target or getter result contradicts the bound provider | Full-width -5 | Restore the projected argument, reconcile actual lifetimes and clear the transaction; publish no new bit |
| Valid paired end | Original `u32` bridge status, zero-extended to `u64` | Restore and clear transaction; apply the specified sidecar/result changes |

For a valid pair, ordinary Linux errors and every normal nonzero bridge
return leave the transaction idle and the raw argument restored.
An invalid transaction cannot authorize recovery writes; its diagnostic
refusal leaves it untouched. A second end without a new begin is invalid.
A second begin while armed is invalid. Neither constitutes a second provider
invocation.

A nonzero component result is a coordination refusal for its eventual
caller. It must not be confused with the raw syscall RAX. Runtime adoption
must preserve the existing bridge-status branches and fail-stop behavior.

## Original context-tail custody

The original usercopy-frame source uses 101 literal context range borrows.
The highest ends at 119,032, the end of
`rwf_ram_request=[114904,119032)`. Its legacy VM delegation receives only
`[0,81920)`.

The direct copies also stay below the proposed allocation on admitted paths:

- The legacy snapshot writes `[66016,70112)`.
- Vectored table imports write at most `[81920,98304)`.
- Vectored payload and commit copies use `[98304,102400)` and the existing
  4,096-byte stage.
- RWF RAM-request data ends at `114904 + 32 + count`, with
  `count <= 4096`, hence at or before 119,032.
- RWF hole filling uses the already admitted inode and file position, and
  writes within the old canonical file state.

The component ABI pins the original boundary and lifecycle source files.
Their source identities are reread by the builder. The separate host
campaign must additionally retain and bind the complete original native
object inventory and observe the whole roots. Source review does not
replace the existing native, physical-memory or guest receipts.

The preservation statement applies to admitted inputs and the immutable
original provider graph. It does not claim safety for an arbitrary corrupted
context or arbitrary substituted provider. The new 160-byte allocation
changes no stack reservation, memory envelope or compiler capacity.

## Native qualification and remaining integration

The builder
[disk_init_nonblock_build_support.py](../tests/disk_init_nonblock_build_support.py)
pins the complete new source and ABI, validates the released ordinary
disjoint compiler, compiles twice with an empty PATH and requires identical
native bytes. The standalone graph is one object, two ABI export records and
zero import relocations, admitted by the original native capacity-24 gate.

Both exports must refer to the same complete native text in the linked
library. The report rereads exact source-input closure, compiler identities,
input snapshots, object bytes, metadata, gate input/output/workspace and
linked bytes. It returns `COMPILED`, never a guest qualification.

Both exported entry paths are separately analyzed by the unchanged stack
engine. The standalone bound adds the real one-call return slot and retains
the existing `3 * maximum + 4096` policy and 65,536-byte comparison.
It does not include the architecture callback's entry debt, old bridge or
later return/fail-stop paths. Those remain mandatory whole-image obligations.

The separate ordinary host combination retains all 23 old unified-router
objects, 53 ABI records and 36 import relocations. Adding this no-import
object gives 24 objects, 55 records and the same 36 relocations, still within
the original capacity-24 gate. Python frame/saved layout transport around
those native functions is explicitly host transport; it is not execution
of the original privileged frame provider.

The host campaign is required to use legally owned buffers, ordinary return
values and the existing Linux reference. Whole-root and canary comparisons,
fresh saved observations and native HIA source controls provide the checks.
It adds no deliberate invalid-memory access or rewritten-machine-code
experiment. Real privileged-provider host calls and guest executions remain
zero in component/host receipts.

Only after that component campaign succeeds may a runtime candidate append
the one new object, bracket the actual current callback bridge on every
exit, bind the physical context tail, reprove the complete syscall stack,
and run the actual guest workloads. Current source/build artifacts do not
close those later obligations.

## Observed ordinary host result, 2026-12-14

[Run 49275154394, job 151603270300](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49275154394/job/151603270300)
completed successfully for source
`506516d3af60f22a36f3b9a797a5c1bb312c3b2c`. The saved final receipt records
36,459 original owner entries plus 27 compiled source-control entries,
16,396 original router calls, and 1,208 tested Linux host calls from 604 fresh
fixtures. The combined graph retained all 23 original objects and admitted
24 objects, 55 ABI records, and 36 relocations at the unchanged capacity 24.

The independent reread passed for 87,424 complete records and 85,789 guarded
root blobs without adding native or Linux executions. The measured standalone
maximum, including one call return slot, was 6,528 bytes; the unchanged
`3 * maximum + 4096` policy required 23,680 of the fixed 65,536 bytes.
That calculation does not prove the architecture callback or full syscall
stack.

[The evidence directory](../validation/nonblock-host-20261214/README.md)
preserves the complete original job log, exact CI receipt, API identities,
artifact identity, and scope. Privileged calls and guest executions remain
zero; `callback_stack_qualified=false`, `runtime_qualified=false`, and
`full_linux_acceptance="HOLD"` remain unchanged.
