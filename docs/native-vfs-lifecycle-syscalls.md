# Native VFS dup and close publication

The native raw-SYSCALL configuration can now perform the complete bounded
`dup` and `close` operation inside one HIA call: register decoding, graph
admission, planning, descriptor/OFD publication and result selection. The
existing six canonical VFS workloads retain their original syscall sequences.
The active assembly for these two paths only transports three views and
records the returned bytes. Full Linux acceptance remains **HOLD**.

This increment composes with [native raw capture](native-vfs-syscall-capture.md)
and the [native scalar owner](native-vfs-scalar-syscalls.md). It introduces
`src/x86_vfs_lifecycle_syscalls.hepta` and the optional
`HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS` macro. That macro requires native raw
capture. The qualified raw terminal continues to own SWAPGS, stack exchange,
raw frame capture and native IRET return; the existing frame adapter supplies
the saved-register view.

The qualified link omits `gopen_dup_f0`, `gopen_close_f0` and the already
retired scalar `gopen_flags_f0` exports. Their symbols are absent from the final
ELF and the Multiboot image binding. The `gopen_existing` assembly request
builder is also absent. Dup and close share one ABI call site. The metadata
bridge still stages ordinary open, but its active operation selector and
indirect dup/close backend selection have been removed under the new macro.
The remaining open bridge calls only the install backend directly.

## Three views and bounded ownership

The public Core entry remains `f0(readbuf, mutbuf, mutbuf) -> u32`.

| View | Exact bytes | Meaning |
| --- | ---: | --- |
| Saved frame | 128 | Immutable named-register frame from the native raw adapter |
| Plan/result | 96 | Private HIA plan during the call; on return, full 64-bit result at word 0 and 88 zero bytes |
| Canonical owner | 8992 | Existing eight descriptors, eight OFDs and two inodes, exclusively owned for this call |

The full syscall number must be 32 (`dup`) or 3 (`close`); upper bits of the
syscall number are not ignored. The descriptor argument uses the low 32 bits
of saved RDI. Wrong view lengths return Core status 1 before reading payload.
A correctly shaped unsupported number reads only saved word 0, returns Core
status 1 and touches neither output view. All supported operations return
Core status 0 with their Linux-style result or signed error encoded in reply
word 0. Malformed canonical graph state returns `-EIO` without state mutation.

The caller supplies live disjoint views, a stable saved frame and exclusive
canonical-state ownership. This interface receives kernel-owned captured
registers; it does not admit arbitrary user pointers. It does not add a lock,
an allocator, SMP publication, asynchronous cancellation or recovery from a
fault halfway through otherwise admitted stores.

## Replacing the staged trust boundary

The old path made separate native calls for owner preparation, a descriptor
backend and owner commit. Between those calls the assembly bridge constructed
and copied a 344-byte transaction, and the owner validated the backend reply
and staged descriptor table before publication. Those checks remain in the
unchanged original source for callers that still cross that boundary.

The new operation holds the owner through one closed HIA call:

1. Admit the exact view shapes and full syscall number.
2. Run the unchanged original graph validator, including descriptor/sidecar
   identity, OFD reference counts and inode-length bounds.
3. Call the unchanged `plan_existing` with the decoded scalar operation and
   descriptor. This performs live-FD, free-slot and generation admission.
4. If admitted, publish the three planned descriptor fields directly, then
   execute the retained original sidecar/OFD publication block.
5. Normalize the plan's answer into the 96-byte result view.

The plan and canonical owner are disjoint mutable views. No plan is received
from another component, no backend executes between admission and publication,
and no fallible admission follows the first canonical-state store. Removing
the external staged-table comparison therefore depends on this single-owner,
single-call contract. It would not be valid for an independently supplied plan
or a concurrent writer.

Dup chooses the lowest free descriptor, increments its generation, clears its
CLOEXEC flag, and adds a reference to the same OFD. It preserves the shared
cursor, access mode and append flag. Close clears and advances the descriptor,
removes its sidecar flag and reference, and clears the OFD's live fields only
when the last reference disappears. Both operations preserve inode metadata
and all inode data bytes. The existing generation exhaustion barriers are
retained, including the stricter destination generation barrier for dup.
There is no generation wrap or modulo reuse.

`tests/vfs_lifecycle_syscall_support.py` reconstructs the source binding. It
compares 23 original functions exactly, apart from private `lc_` prefixes. In
the 24th original function, `publish_owner`, it substitutes direct descriptor
publication for copying a staged table; the original `fields` block through
the function end remains unchanged except for obtaining the operation from
the saved syscall number. Three new functions implement entry admission,
operation decoding and result normalization. Retained generic helpers that
serve other original owner branches remain unreachable from the admitted
dup/close operations.

The resulting source has **27 functions, 93 blocks and 616 operation/terminator
lines**, within the pinned compiler's limits of 128 functions, 1536 blocks and
8192 instructions. The source is 44,044 bytes, below the unchanged 1 MiB input
bound. The native text is **34,001 bytes**. No foreign call, indirect owner
call, borrowed subview, overlapping mutable view or opaque instruction blob is
introduced. The existing compiler capability probes explain why normalized
requests cannot simply be borrowed from the same mutable reply workspace;
this slice instead passes decoded scalar arguments to the closed planner.

## Native host evidence

The host differential campaign executes **11,640 calls**. Every case compares
the complete saved input, 96-byte reply and all 8992 state bytes, with
surrounding canaries. Admitted graph operations also compare against the
independent object-identity model. The old reference is the separately compiled
original native owner, original dup/close backend and original commit, rather
than a rewritten version of the new algorithm.

| Group | Calls |
| --- | ---: |
| Every 8-FD occupancy mask, independent/shared OFDs, FD 0–9, dup/close | 10,240 |
| Source/destination/OFD generation boundaries | 48 |
| Seeded mixed alias and final-close lifetime traces | 1,280 |
| Malformed canonical state | 48 |
| Unsupported full syscall numbers | 9 |
| Wrong view lengths | 15 |

A live OFD generation of zero is invalid canonical state. The independent
operation model assumes an admitted graph, so those four boundary samples
explicitly expect the old owner's unchanged `-EIO` refusal; they are not
credited as successful model operations.

Protected-memory execution adds **29 calls**: 16 exact start/end boundary
placements, eight executions with every byte from offset 768 onward on
read-only pages, three all-inaccessible shape preflights, and two unsupported
numbers for which only saved word 0 is readable while both outputs and the
remaining saved frame are inaccessible. Refused operations also use read-only
canonical memory. The protected inode suffix allows the original validator's
metadata reads while trapping any accidental inode or data store.

Eleven separately compiled semantic controls change the FD register or width,
FD generation publication, close's descriptor clearing or refcount update,
shared cursor retention, final OFD clearing, CLOEXEC clearing, OFD exhaustion
admission, graph admission or the final inode-data byte. Every control returns
normally and differs from the original native composition. Compiler rejection,
a trap or a timeout is not counted as semantic detection.

Each source is compiled twice with an empty PATH. The emitted native object
must be identical, have no undefined symbols, and have exactly the same text
as the shared object that executes. The source adapters, original sources,
objects, mutation sources, protected-memory outputs and input hashes are
retained with the reports.

## Actual PC and Q35 execution

The original six mixed workloads execute with both native scalar and native
lifecycle ownership enabled. Their Linux host comparators retain the existing
profile exclusions and three O_TRUNC error-order differences.

| Workload | Raw calls per board | Dup per board | Close per board | Existing scalar calls per board |
| --- | ---: | ---: | ---: | ---: |
| Open/shared inode | 77 | 5 | 16 | 4 |
| Positional I/O | 94 | 3 | 15 | 2 |
| Shared OFD seek | 53 | 1 | 2 | 29 |
| Truncate | 61 | 1 | 7 | 10 |
| Descriptor replacement | 85 | 2 | 12 | 22 |
| O_TRUNC | 89 | 1 | 14 | 27 |

The 12 positive runs contain **918 native raw captures and returns**. They
include **158 native lifecycle calls: 26 dup and 132 close**, together with
188 calls through the unchanged scalar entry. A separate `L` observer record
contains each actual lifecycle phase, Core status and complete normalized
reply. The harness binds that record to the raw captured syscall and compares
the full raw return register frame. Existing refusal observers compare the
complete state and user page with their before-call snapshots; final observers
compare the complete expected canonical owner and namespace.

Nine compiled lifecycle controls also execute on both boards, for **30 actual
guest runs** in total. A wrong FD register is exposed when close(2) mistakenly
closes FD 0 and the following open returns the wrong lowest descriptor. Other
controls expose full-width FD decoding, a missing FD-generation advance,
incorrect descriptor clearing, refcount addition on close, a reset shared
cursor, a retained final OFD and a set CLOEXEC bit. The final-byte write control
completes the 77-call user scenario before the independent full-state observer
rejects the altered inode tail. Control execution is reported separately from
positive calls and contributes no Linux conformance credit.
The 18 control runs contain 476 additional raw captures and returns, 112
lifecycle calls and 54 inherited scalar calls, counted separately.

All builds run in an isolated copied workspace. Exact executing objects are
bound through ELF64 linking to the actual Multiboot image; the boot object
contains no SWAPGS, SYSRET or IRET instruction. Eighteen source preprocessing
comparisons cover six workloads in traditional capture, native raw capture,
and native raw plus scalar configurations. With the lifecycle macro off,
their normalized source bytes remain identical to the pre-increment tree.
Source comparisons do not count as device execution.

## Reproduction and limits

With the pinned compilers already qualified:

```sh
make test-vfs-lifecycle-syscalls test-guest-native-vfs-lifecycle-syscalls \
  HEPTA_COMPILER=/absolute/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/syscall-compiler \
  QEMU=/absolute/qemu-launcher QEMU_BINARY=/absolute/qemu-system-x86_64 \
  NATIVE_VFS_LIFECYCLE_HOST_OUTPUT=build/new-lifecycle-host \
  NATIVE_VFS_LIFECYCLE_GUEST_OUTPUT=build/new-lifecycle-guest
```

Output directories must be new. Retained evidence is under
`validation/native-vfs-lifecycle-syscalls-20261207/`. Repeated development and
final Make campaigns cover the same scope and must not be summed as additional
coverage. Early checker-only corrections remain recorded without qualification
credit; the final production HIA bytes are unchanged from the first host build.

The shared assembly dispatcher still selects finite syscall paths. Open/path
handling, read/write and positional copying, replacement, truncate and O_TRUNC
retain assembly coordination. General fcntl, process-wide FD ownership,
unbounded tables, persistent storage and SMP remain separate work. The
independent F_SETFD increment can reuse the scalar path; this campaign binds
the already qualified scalar source and makes no new exec claim.
