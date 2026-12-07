# Native VFS register-to-owner lseek and F_GETFD

The native raw-SYSCALL configuration now has an optional HIA owner for the
remaining register decoding, owner invocation and 64-bit result selection of
`lseek` and `fcntl(F_GETFD)`. The six existing canonical VFS workloads pass on
PC and Q35 through this path. Other syscall coordination remains in the
explicit assembly bridge, and full Linux acceptance remains **HOLD**.

This increment builds on [native raw syscall capture](native-vfs-syscall-capture.md).
The previously qualified raw terminal still owns SWAPGS, the kernel-stack
exchange, the complete raw frame and native IRET return. The existing HIA frame
adapter converts that frame to the 128-byte named-register view. With
`HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS`, the assembly bridge transports that
view, the result view and the canonical state to `x86_vfs_scalar_syscalls.hepta`.
HIA selects the syscall, decodes the arguments, calls the closed owner and
chooses either the signed error or the complete 64-bit result.

The new link omits the old standalone `gopen_flags_f0` export entirely. Both
syscall paths share one assembly ABI call site. The old request construction,
FD-generation lookup and result selection for these paths are absent from
the active assembly. The bridge still selects which finite syscall path to
enter, transports the views, records observations and rejects an internal ABI
failure. This does not claim the rest of `gopen_dispatch` has moved to HIA.

## Three-view ABI and ownership

The ordinary Core export is `f0(readbuf, mutbuf, mutbuf) -> u32`.

| View | Exact length | Contract |
| --- | ---: | --- |
| Saved registers | 128 | Read-only named-register frame produced by the native capture adapter |
| Reply | 96 | Word 0 is the complete Linux-style result bit pattern; the remaining 88 bytes are zero |
| Canonical state | 8992 | Existing eight-FD, eight-OFD, two-inode state owned exclusively for the call |

A supported, correctly shaped request returns Core status zero, including
ordinary negative syscall results. Wrong view lengths return Core status one
before reading any payload. With correctly shaped views, an unsupported
syscall number returns status one after reading only the saved syscall-number
word; it does not read state or reply bytes or change any view. The entry
supports syscall number 8 and number 72 only; it does not
alias a syscall number with arbitrary upper bits to either supported number.

`lseek` preserves the original owner contract: FD and whence are narrowed to
their low 32 bits, while the signed offset and result retain 64 bits. SET, CUR
and END use the same graph validation, descriptor lookup, overflow admission,
no-op behavior, OFD epoch check and cursor publication as the original owner.
See [the existing lseek contract](vfs-guest-open-seek.md).

For `fcntl`, the command is also narrowed to 32 bits. Only command 1,
`F_GETFD`, is implemented by this integration. Other commands retain the
existing finite guest path's `-95` result. This is the previous guest contract,
not a claim that every unsupported command has that result on general Linux.
HIA resolves the current generation before invoking the unchanged flag
validation and read logic. A valid getter performs no canonical-state stores.

The caller must supply live, disjoint views with stable read-only input and
exclusive state ownership. General user-pointer admission remains outside
this entry: it receives the kernel-owned saved frame produced by the qualified
capture path. Allocation, concurrency, SMP publication and recovery from a
fault in the middle of otherwise admitted stores are not added here.

## Closed composition and compiler limits

The pinned ordinary compiler accepts calls to functions in the same source.
It does not provide a foreign owner-call import, an indirect call or an opcode
that splits a borrowed view into independent subviews. Borrowing a normalized
request from a mutable workspace and simultaneously passing that workspace
as the owner's mutable reply is rejected. The recorded capability probes
exercise those refusals with the exact compiler; a refused source is not
credited as a semantic negative control.

This slice avoids that conflict by decoding the captured register view
directly at the typed owner entry. `tests/vfs_scalar_syscall_support.py`
reconstructs and compares every retained owner body:

- Six exact edits to the seek entry change the input length, map the three
  arguments to saved RDI/RSI/RDX and supply the operation/reserved constants.
  The descriptor-to-publication portion and all 15 dependent helpers retain
  their source bodies, apart from private function-name prefixes.
- The flags entry changes its input length, obtains the low-32-bit descriptor
  and its current generation in HIA, and admits the complete 8992-byte state
  with an explicitly fixed 384-byte descriptor/sidecar prefix. Its remaining
  validation and read bodies and its five helpers are retained with private
  names. The constant getter operation cannot reach the retained setter block.
- Three new HIA functions own syscall selection and result normalization.

The result contains **25 functions and 106 blocks**, below the compiler's
128-function and 1536-block limits. Its 585 operation/terminator lines and
roughly 39 KiB of source also remain within the unchanged 8192-instruction and
1 MiB input bounds. No compiler extension, target allocator, C translation or
opaque machine-code injection is used. The exact native text is 31,742 bytes.

The added state extent is specifically tested. F_GETFD is executed with the
first 384 bytes read-only and **all 8608 added tail bytes inaccessible**. It
still returns the expected flags, and the prefix remains unchanged. Invalid
FD and unsupported-command paths are also executed with the entire state
inaccessible. These observations establish the bounded memory accesses of
this adapter; they do not broaden the original flag owner's state validation
to unrelated inode or OFD fields.

## Native host evidence

The host campaign executes 856 cases. Valid cases compare the new native entry
with both an independent object-graph model and the separately compiled
original owner entry. Corrupt-state cases compare the exact old native
composition with the new one. Every call compares the complete saved input,
96-byte reply, 8992-byte state and surrounding canaries.

| Host group | Calls |
| --- | ---: |
| Signed seek boundaries and upper argument bits | 576 |
| OFD generation boundaries and no-op seeks | 24 |
| F_GETFD arguments, aliases and commands | 120 |
| Seek owner corruption | 24 |
| F_GETFD prefix corruption | 24 |
| Arbitrary unread F_GETFD tail | 64 |
| Unsupported syscall numbers | 9 |
| Wrong view lengths | 15 |

Additional protected-memory execution covers 18 start/end-boundary calls,
eight read-only/inaccessible-state calls and three inaccessible shape
preflights. Nine separately compiled semantic controls change argument
decoding, generation selection, command narrowing, result width, errno
selection, getter behavior, state-tail writes or owner validation. Every
control returns normally and is detected from incorrect results or bytes;
a compiler refusal, crash or timeout does not count as detection.

Each subject is compiled twice with an empty PATH. The complete executing
shared-object text must equal the emitted native object's text. The source
binding, input hashes, original owner objects, changed sources and results
are retained with the final report.

## Actual PC/Q35 evidence

All six original mixed workloads run unchanged through native raw capture
with the new scalar owner enabled. Each also repeats its existing Linux host
comparison. Those comparisons retain their older finite-profile exclusions
and the three observed O_TRUNC host error-order differences; they are not
converted into matches by this increment.

| Workload | Calls per board | New lseek calls per board | New F_GETFD calls per board |
| --- | ---: | ---: | ---: |
| Open/shared inode | 77 | 0 | 4 |
| Positional I/O | 94 | 0 | 2 |
| Shared OFD seek | 53 | 28 | 1 |
| Truncate | 61 | 9 | 1 |
| Descriptor replacement | 85 | 14 | 8 |
| O_TRUNC | 89 | 24 | 3 |

The 12 positive runs contain **918 real native raw captures and returns**.
Of those calls, **188 execute the new HIA scalar owner: 150 lseek and 38
F_GETFD**. The binary observer records each actual entry phase, Core return
status and complete reply; the independent harness checks the recorded result
against the unchanged scenario and verifies the full raw register return.

Seven additional compiled native controls each run on both boards: wrong
seek offset, wrong F_GETFD register, stale FD generation, 32-bit result
truncation, ignored errno, getter changed to setter and a write to the final
state byte. All 14 runs are detected at the required user or supervisor
observer. The tail-write control completes the 77-call scenario before the
independent full-state observer detects the changed byte. These control runs
contain 244 additional raw calls and 48 scalar-owner calls and are reported
separately from positive execution.

The total campaign is **26 actual guest runs**. It is built in an isolated
source workspace, with no generated files written into another campaign's
build directory. Every executing object is bound to the linked ELF64 and the
actual Multiboot image. The boot object retains no SWAPGS, SYSRET or IRET site.
Twelve normalized preprocessing comparisons, covering six workloads with
both traditional and native raw capture, preserve the old bytes when the new
macro is disabled. These source comparisons do not count as guest execution.

## Reproduction and remaining work

With the pinned Core, kernel and raw-capture compilers already qualified:

```sh
make test-vfs-scalar-syscalls test-guest-native-vfs-scalar-syscalls \
  HEPTA_COMPILER=/absolute/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/syscall-compiler \
  QEMU=/absolute/qemu-launcher QEMU_BINARY=/absolute/qemu-system-x86_64 \
  NATIVE_VFS_SCALAR_HOST_OUTPUT=build/new-scalar-host \
  NATIVE_VFS_SCALAR_GUEST_OUTPUT=build/new-scalar-guest
```

Output directories must be new. Retained evidence is under
`validation/native-vfs-scalar-syscalls-20261207/`. The development and final
Make runs repeat the same scope and must not be added together as coverage.

Open/path capture, metadata staging for dup/close/replacement, ordinary and
positional data copying, truncate and O_TRUNC orchestration still have active
assembly transport or coordination. Full assembly removal needs additional
closed HIA entries or a separately qualified view-composition extension.
Unbounded VFS state, process FD ownership, persistent filesystems, general
fcntl commands and the full Linux syscall contract remain open.
