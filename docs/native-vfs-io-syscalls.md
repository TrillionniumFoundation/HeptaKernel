# Native canonical read/write coordination

`src/x86_vfs_io_syscalls.hepta` executes the bounded canonical VFS read/write
operation from saved x86-64 syscall registers. HIA performs descriptor routing,
permission and user-window admission, canonical graph validation, transfer-size
and epoch decisions, byte copying, and cursor/inode publication in one call.
The real guest fixture replaces the previous assembly coordination with a single
native call and signed-result transport.

The scope is the existing eight-FD, eight-OFD, two-inode canonical filesystem and
one **already mapped 4096-byte user window**. Full Linux acceptance stays
**HOLD**. Arbitrary user mappings, faultable copying, concurrent mutation, SMP,
exec-pin admission, positional I/O and vector I/O require their own integration.
This qualification does not combine the separate native openat or native exec
fixtures with the new read/write entry.

## Public ABI and error convention

The locked ordinary Core compiler exports the first function as `f0`:

```text
f0(saved: readbuf, user: mutbuf, canonical: mutbuf) -> u32
```

| View | Exact size | Contract |
| --- | ---: | --- |
| Saved registers | 128 bytes | Read-only; number at 0, RDI at 24, RSI at 32, RDX at 40 |
| User window | 4096 bytes | Existing mapped window represented by logical addresses `0x600000..0x600fff` |
| Canonical state | 8992 bytes | Caller-owned FD/OFD graph and two RAM inodes |

The views must be live and disjoint, and the caller must hold exclusive state
ownership throughout the operation. The view pointer represents the window's
base; saved RSI selects a byte offset within it. The syscall number is admitted
as the full 64-bit value 0 or 1. RDI uses its low 32 bits. RSI and RDX retain
their complete address and count values.

The return value is a signed errno encoded in `u32`, or a count from 0 through
4096. **It is not a Core status code.** Wrong view lengths and internal refusal
return `u32(-EIO)`, and an unsupported number returns `u32(-ENOSYS)`. The guest's
ABI bridge sign-extends EAX into RAX. Thus a shape error cannot accidentally
become a successful one-byte transfer. This encoding is qualified only for the
bounded result range here and does not establish a general ssize_t interface.

The entry preserves the existing decision order:

1. Check all three view lengths before reading payload bytes.
2. Check the full syscall number, narrow FD, and validate the addressed FD row
   and its read/write permission. Missing or disallowed descriptors give EBADF.
3. Invoke the unchanged native `guest_io_admit` scalar function for the fixed
   window. Counts over 4096 give EINVAL. Nonempty spans must fit entirely in the
   window. Zero count accepts a low canonical address without touching it.
4. Validate the complete canonical FD/sidecar/OFD graph and inode size bounds.
5. Check signed file-position headroom and compute the admitted transfer size.
6. Check the epochs needed for a positive transfer, then copy and publish.

The addressed-row check precedes user admission; complete graph validation
follows it. The tests retain this order even for malformed internal state mixed
with invalid user arguments. The fixed whole-window and bounded-capacity policies
are not claimed to describe every Linux read/write case.

## Transfer and publication

A read returns the smaller of the requested count and the remaining file bytes.
A write uses the current shared cursor, or the inode's current size when append
is enabled, and is bounded by the 4096-byte inode capacity. A nonempty write with
no remaining capacity returns ENOSPC. Extending a file zeroes the hole before the
new bytes. Writes preserve the complete user window; reads modify only the
returned byte span within it.

A positive read or write advances the shared OFD epoch and cursor once. A
positive write also advances the selected inode epoch, updates its size if it
grows, and copies the new bytes. The original descriptor rows, sidecars, other
OFDs and other inode remain unchanged. Shared aliases therefore observe the same
advancing cursor, while independent opens keep separate cursors.

Zero count, EOF and errors return without changing either the user window or the
canonical state. Saturated epochs are refused only when the original operation
needs to advance them. In particular, EOF and zero-count success remain possible
at saturated epochs. All validation for an admitted positive transfer completes
before its first store. This is refusal atomicity under the stated mapped-buffer
and exclusive-ownership contract; the entry does not implement recovery from a
new hardware fault or a concurrent unmap during copying.

## Original HIA retained and adapted

The source contains 38 functions and 158 blocks, producing 53,391 native text
bytes under the locked ordinary Core compiler. Its 27-function lifecycle closure
is retained byte-for-byte and supplies canonical validation and word access.
The original FD-route request/table read helpers and `guest_io_admit` function
are also retained verbatim. The original inode-base helper has only a function
rename.

`tests/vfs_io_syscall_support.py` records and checks two precise scalar adapters.
The FD-route adapter retains the original slot-shape, active-generation and
permission predicates. It supplies the current descriptor generation directly
and returns the routed errno instead of writing an intermediate reply. The
amount adapter retains the `io_headers` transfer-size and generation arithmetic;
it returns the internally computed amount or errno instead of validating a
caller-supplied staged result. The new HIA publisher performs the actual copy and
state update from this validated state.

This removes the intermediate assembly route/plan/backend/commit coordination
from the qualified read/write path. The original native route, admission,
canonical owner and RAM backend still serve as separately compiled host oracles.
The guest no longer links the obsolete standalone `gopen_route_f0`,
`gopen_admit_f0` or `gopen_ram_f0` exports. Other syscall paths remain part of the
existing fixture and are not newly credited to this entry.

## Native host qualification

The final host campaign compares the entire 8992-byte state and entire 4096-byte
user window for **3514 cases**. Saved inputs and surrounding canaries are checked
on every call. The reference follows the original route/admission/owner/RAM
pipeline; the report records the actual call count of each native oracle. The
six shape cases and eight unsupported-number cases exercise the new entry's
explicit contract before that pipeline. An independent object-graph model also
checks 2448 of the same cases; that overlap is not added to the 3514 total.

| Group | Cases |
| --- | ---: |
| Modes, append, size, cursor, count and user offsets | 2688 |
| Every FD with selected OFD/inode identities and an alias | 96 |
| OFD/inode generation boundaries, including zero transfer | 72 |
| Full registers and fixed user-window boundaries | 420 |
| Canonical-field perturbations with valid and invalid user arguments | 224 |
| Unsupported complete syscall numbers | 8 |
| Wrong view shapes | 6 |

A further 25-call history uses actual original native open/dup/close owners with
the new entry. It demonstrates alias and independent-open cursors, append,
partial completion at the inode capacity, ENOSPC, closure and slot reuse.

The protected-memory campaign has **27 calls**: twelve exact start/end-boundary
calls and fifteen additional protection cases. They include successful writes
from a physically read-only user page, reads with the complete inode suffix
read-only, writes with the other inode read-only, and six zero/EOF/error cases
whose declared user window is entirely inaccessible. Invalid shapes, an
unsupported number, an out-of-range FD and a high zero-count address also verify
that later payloads are not touched prematurely.

Fifteen separately compiled controls detect wrong FD/address/count registers,
missing FD narrowing, missing permission/window admission, omitted OFD epoch
publication, ignored append/user offset, omitted hole zeroing, missing epoch
headroom, publication at empty EOF, a positive status masquerading as an error,
and an unnecessary zero-count user store. Each control must return normally and
produce the expected observable disagreement; compiler refusal, crash and timeout
receive no control credit.

All objects are compiled twice with empty PATH and must match exactly. Undefined
symbols are rejected, and the complete object text must equal the executing
shared object's text. Inputs and execution-tool identities are reread at the end.

### Raw Linux comparison

The host also performs **432 actual raw Linux read/write calls**, each compared
directly with the same new native entry. The cases vary access mode, append,
cursor, count, high FD bits, invalid descriptors and null zero-count pointers.
They compare the result, all 4096 user bytes, actual file bytes and the actual
shared file position. Linux's unbounded regular-file capacity and other user
mapping behavior are not inferred from this finite comparison.

## Real PC/Q35 raw-SYSCALL qualification

The unmodified existing 77-call user program executes on both PC and Q35.
Each positive guest performs **30 native read/write calls: 22 reads and eight
writes**. Across the two boards there are 154 actual native raw captures and
returns, including 60 new native I/O calls. This includes invalid descriptors,
permission failures, zero count, EOF, fixed-window rejection, independent opens,
aliases, append and close/reuse behavior. Its existing raw Linux replay matches
69 calls; the original eight bounded-policy exclusions remain explicit.

An isolated copy of `gopen_io` is replaced with a small ABI transport: saved view
128, fixed user view at `0x600000` with length 4096, state view 8992, one native
call and `movslq` result transport. It makes no FD, permission, copy or publication
decision. The existing qualified native capture terminal still handles the raw
SYSCALL boundary. The boot object contains no assembly SWAPGS, IRET or SYSRET
site, and linked native bytes are checked against their original objects.

A separate linker wrapper emits a 26,496-byte record for each I/O call. It records
the exact pointers, view lengths, native unsigned 32-bit result, saved input,
complete user page and complete canonical state before and after the call. It
copies bytes to a diagnostic port and never writes owned state. The inspector
joins each record to the actual capture and full-width return, checks the exact
fixed user address, compares complete state and user effects against the
independent program history, and verifies the allowed write set.

Four compiled controls run on both boards. Ignoring user offset fails after the
first read; ignoring append fails after the subsequent shared-alias read;
omitting the OFD epoch reaches the end of the user program but fails the complete
state observer; skipping user admission returns EOF success at an address that
the fixed-window policy must refuse. Every control requires its exact call
count, expected first disagreement, terminal RIP/trace, marker and QEMU status.

The final guest qualification therefore has **10 VM runs: two positive and eight
controlled failures**. Successful development reruns are retained separately and
do not add coverage credit. No new compiler primitive, foreign target-code
injection, general user-copy facility or SMP publication guarantee is introduced.

## Reproduction and evidence

The complete reports, independent review and emitted/executed bytes are stored
under `validation/native-vfs-io-syscalls-20261207/`. Run the standalone include
before top-level integration, or use its targets directly after integration:

```sh
make -f Makefile -f tools/vfs_native_io_syscalls.mk -j2 \
  test-vfs-io-syscalls test-guest-native-vfs-io-syscalls \
  HEPTA_COMPILER=/absolute/path/to/ordinary-Core-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-profile \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-capture-profile \
  QEMU=/absolute/path/to/pinned-qemu-launcher \
  QEMU_BINARY=/absolute/path/to/pinned-qemu-system-x86_64
```

Use fresh `NATIVE_VFS_IO_HOST_OUTPUT` and `NATIVE_VFS_IO_GUEST_OUTPUT` directories.
The guest builder copies the actual source inputs to an isolated workspace and
rereads both the derived copy and the live original inputs. The shared assembly
files are not edited by this qualification.
