# Common Linux-number snapshot before VFS dispatch

The independent raw file-exec profile now has a Core HIA entry that converts
the hardware's raw 160-byte frame directly into the VFS saved-register layout
while interpreting the syscall number as a signed low 32-bit value. Every
existing dispatcher downstream receives that canonical number. This closes
the number-adaptation gap for the bounded mixed workload, including its
non-I/O operations. It adds no syscall implementation or new Linux obligation;
full Linux acceptance remains **HOLD**.

`src/x86_linux_vfs_entry_snapshot.hepta` is a separate source from the original
`x86_vfs_syscall_frame.hepta` adapter. It uses the unchanged locked Core
compiler. The ordinary Core object entry `f0` is renamed to
`native_linux_vfs_entry_snapshot` by the existing symbol-only object transport;
the complete native text remains identical. The existing raw terminal,
GS setup, owner bodies, publisher, return constructor, compiler locks and
original raw/file-exec refusal guard retain their contracts.

## Entry contract

| View | Exact length | Contract |
| --- | ---: | --- |
| `raw: readbuf` | 160 | Original hardware capture, read-only throughout the operation |
| `saved: mutbuf` | 128 | Exclusive output in the existing VFS named-register order |
| `unused: mutbuf` | 0 | No payload; its pointer is never accessed |

The nonempty views must be live, disjoint and stable until return. The entry
checks all lengths before touching payload. It then admits the original user
selectors `CS=0x43` and `SS=0x3b`, RIP/RSP in `[4096, 2^47)`, the existing
allowed flag mask `0x250fd7` with required bits `0x202`, and the actual entry
bindings `RCX=RIP` and `R11=RFLAGS`. All checks precede the first output store.

| Status | Meaning | Output on refusal |
| --- | --- | --- |
| 0 | Valid capture, complete saved128 constructed | All 128 bytes written |
| 1 | Wrong view lengths | Unchanged |
| 3 | Invalid user selectors | Unchanged |
| 4 | Invalid RIP/RSP geometry | Unchanged |
| 5 | Invalid flags | Unchanged |
| 6 | Invalid RCX/R11 binding | Unchanged |

There is no operation selector or status 2 in this compact interface. The
original adapter's separate operation that changes RAX in the raw frame is
not part of this entry.

For the syscall number, the entry reads raw RAX at offset 112, retains its low
32 bits, and fills bits 32–63 from bit 31. The saved RAX word at offset 0
therefore equals the signed low32 value represented as 64 bits. Every other
saved field is copied from its named raw register. Raw RAX, including its
original high 32 bits, remains untouched. This is a direct raw160-to-saved128
construction; it does not require a mutable copy of the raw frame or an
assembly normalization step.

## Native host qualification

The host suite uses an independent Python integer conversion and named
register mapping. Its 493 complete-frame cases cover 256 random register
sets, 120 number/high-word combinations, selector and address boundaries,
all individual flag bits, independently broken RCX/R11 bindings, and each
view's exact-size failures. Number cases include positive low32 boundaries,
`0x80000000`, `0x80000011`, `0xffffffff`, and x32-number-bit patterns. This
normalization does not assert x32 ABI support.

The same 493 cases execute at both leading and trailing protected-page
boundaries: 986 calls. Raw input is read-only on every call; refused saved
outputs are also read-only. Complete accessible mapping canaries are checked.
Eleven malformed-length calls give every view an inaccessible address, and
one valid call supplies an inaccessible pointer for the zero-length unused
view. These demonstrate preflight without payload access and no use of the
zero-length third pointer.

Another 640 calls compose the actual snapshot and the separately compiled,
unchanged `x86_vfs_exec_return_frame.hepta`. Full selected160 frames must match
an independent model, both for ordinary coordinates and replacement exec
RIP/RFLAGS/RSP. Results include negative errno bit patterns, `0x80000000`,
`0xffffffff`, `2^32`, `0x0123456789abcdef` and `2^63`. The return constructor
receives the complete 64-bit result separately; number normalization is never
applied to it. RCX/R11 follow the selected RIP/flags, including exec changes.

Ten independently compiled semantic controls preserve high32, zero-extend a
negative low32, ones-extend a positive low32, choose the wrong R10 or RSP
source, or bypass a selector, address, flags, RCX or R11 check. Every control
must return normally and produce the precise recorded status/byte difference.
Compiler failures and crashes are not counted as detection.

## Actual mixed guest and Linux comparison

`tests/test_guest_native_linux_vfs_entry.py` copies the repository inputs into
an isolated workspace and derives the existing raw file-exec fixture there.
It changes the adapter ABI to the new read-only capture interface and records
each exact source transformation. It also injects two distinct incoming RAX
high words: `0x13579bdf` before exec and `0x80000000` in the new ELF. The live
architecture and original fixture files are not changed.

Both PC and Q35 complete the 58-call program: 38 calls in the initial image,
including the successful execve, and 20 in the actual published ELF. All 58
incoming syscall numbers have nonzero high32. The observed existing syscall
numbers are `1, 3, 8, 17, 18, 32, 59, 60, 72, 77, 257`: write, close, lseek,
pread64, pwrite64, dup, execve, exit, fcntl, ftruncate and openat. The guest
qualifies these existing operations in this composition; it does not claim
new behavior for unsupported numbers.

The observer checks the complete raw160 capture against independently built
register expectations, retaining the original high RAX word. It checks the
entire saved128 against a separate canonical expectation. Every returning
call then emits the unchanged raw160, constructor request, saved128 and
selected160; all are compared byte for byte, including full-width RAX,
RCX/R11 and preserved GPRs. The final exit has its own raw160 and complete
9024-byte canonical-state observation without a fabricated return frame.

The inherited real publication records check all 9024 canonical-state bytes,
9024 receipt bytes, 12288 materialized memory bytes, actual CR3 and user
mapping fields. The first instruction of the new ELF writes its actual
CPL3-entry snapshot, later observed at all 20 suffix calls. These repeated
reads are one distinct entry witness per successful exec, not 20 different
publications. Each normal board has 57 selected returns, 26 scalar calls,
five lifecycle calls and one real publication.

A new 64-byte `N` record observes the saved128 canaries immediately before
and immediately after **each** native snapshot invocation. Its fields are
phase, saved pointer, before-left, before-right, after-left, after-right,
returned status and reserved zero. The linker verifies exact adjacency and
all owned-span separations. The observer requires all four canary values,
status and pointer to match, including the final exit call. Later calls are
not needed to detect damage from the preceding snapshot.

The actual Linux comparison runs the identical 3420-byte ELF and checks exit
status zero plus final alpha/beta contents. Its 37 preparatory operations and
successful execve also call Linux with the nonzero prefix high word. The
published ELF independently carries the suffix high word. Its hash is bound
to the payload used in each guest image; this is not a low-number substitute
program or a model-only Linux result.

## Compiled guest controls and link binding

Two source-level controls affect only the suffix high word, allowing every
prefix operation and a real exec publication to complete first. One leaves
the suffix number's original high word in saved RAX; the other incorrectly
ones-extends its positive low32. Both compiled controls return zero normally,
preserve the complete original raw frame, and leave the other 120 saved bytes
correct. Their actual bytes are first executed in a native host call, then
linked into the guest.

On the first post-exec F_GETFD call, each wrong saved number reaches the
unchanged dispatcher and returns `-ENOSYS` (`-38`) instead of the expected
`-EBADF` (`-9`). The observer requires that exact number and result difference,
the full selected160 frame and correct immediate canaries. The actual user
program compares RAX and reaches its precise `exec_bad` CPL3 `UD2`; vector,
error, selectors, RIP/RSP, all fifteen GPRs and GS base are checked. Both
controls are detected on both boards, for six total guest executions.

The guest links 42 independently compiled native objects. Every native
source is compiled twice with an empty PATH and its entire native text is
bound to the final image. The original Core objects have no external native
relocations. The static linker consumes all 42 objects plus boot scaffolding
through fully sealed Linux memfds, checked against the recorded object hashes
and read back after sealing. Original object files are rechecked after linking.
The shared immutable-object helper and
all imported local observers/build modules belong to the frozen inputs.
This uses the existing Core linking contract; it does not claim a new
borrowed-view ABI admission or replace the separate linked-I/O profile.

## Reproduction and limits

```sh
make test-linux-vfs-entry-snapshot \
  HEPTA_COMPILER=/path/to/locked/core/native-compiler \
  NATIVE_LINUX_VFS_ENTRY_HOST_OUTPUT=/tmp/linux-entry-host

make test-guest-native-linux-vfs-entry \
  HEPTA_COMPILER=/path/to/locked/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/locked/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/path/to/locked/syscall \
  QEMU=/path/to/qualified/qemu-system-x86_64 \
  QEMU_BINARY=/path/to/actual/qualified/qemu-system-x86_64 \
  NATIVE_LINUX_VFS_ENTRY_GUEST_OUTPUT=/tmp/linux-entry-guest
```

The CI workflow reproduces the original Core/kernel/raw-capture locks and
uses the existing qualified QEMU package/hash. The local evidence in
`validation/native-linux-vfs-entry-20261208/` uses restored hash-verified
compiler/emulator artifacts and fresh executions; it is not a fresh compiler
bootstrap or a claim of remote CI success.

A fresh integrated Make invocation reran both host and guest targets. It
passed the 493 full-frame cases, 986 exact protected-boundary calls, 640
full-width return compositions and all six guest runs. The two normal guests
contribute 116 raw captures and 114 returns; the two exits correctly have no
return frame. The [integrated receipt](../validation/native-linux-vfs-entry-20261208/integrated-receipt.json)
and [originals archive](../validation/native-linux-vfs-entry-20261208/integrated-originals.tar.xz)
bind all current inputs and 1529 completely reread evidence members. These
are repeated verification of the same scope, not additional syscall coverage.

The fixture remains a single-BSP, exclusive-owner prototype with explicit
assembly orchestration. It does not qualify scheduler or signal state,
per-task GS, SMP, nested IRQ/NMI entry, dynamic user-buffer pinning, or all
Linux syscall families. The protected host campaign establishes the negative
low32 number branch; the actual guest workload uses positive supported low32
numbers. These distinctions remain visible in the reports and acceptance
status.
