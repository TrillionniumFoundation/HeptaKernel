# Cross-object native I/O after actual file exec

The existing `native_vfs_linked_io_dispatch` now has an actual-exec guest
qualification. The admitted HIA router calls the original sequential and
positional providers through their compiler-emitted ELF relocations. Both
paths use one immutable 128-byte saved request, one 4096-byte user window and
the same 9024-byte canonical state, including the active executable pin.

The qualification is reproducible with the existing locked Core, kernel,
raw SYSCALL and borrowed-view compilers:

```sh
make test-guest-native-vfs-linked-io \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/path/to/syscall-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  QEMU=/path/to/qualified/qemu-system-x86_64 \
  QEMU_BINARY=/path/to/qualified/qemu-system-x86_64
```

Use a fresh `NATIVE_VFS_LINKED_IO_GUEST_OUTPUT` directory for each run. A
launcher that selects a private runtime is supported when `QEMU_BINARY`
identifies the actual locked emulator executable. The dedicated linked-I/O
workflow now includes the guest campaign; its definition or a queued run
does not establish a remote CI pass.

## Executed workload and observations

The original 33-call positional-I/O program is retained except that its
separately qualified EOF probe becomes a nonzero sequential write. The
resulting 3738-byte static ELF is created through actual native positional
writes, entered by file-backed exec, and also executed unchanged on Linux.
The program checks its actual syscall results, preserved integer registers,
arguments, stack canary and copied bytes.

The completed local sealed-input r3 campaign recorded:

| Observation | Count |
| --- | ---: |
| Real QEMU runs, PC and Q35 | 6 |
| Normal guest runs | 2 |
| Controlled incorrect guest runs detected | 4 |
| Actual file-exec publications, including controls | 6 |
| Raw CPL3 captures in the normal pair | 142 |
| Calls through the native linked dispatcher in the normal pair | 38 |
| Those calls after actual exec | 32 |
| Sequential calls in the normal pair | 4 |
| Positional calls in the normal pair | 34 |

All four syscalls, `read`, `write`, `pread64` and `pwrite64`, execute through
the same HIA dispatcher after exec. The full before/after snapshots check
every request, user and canonical-state byte, not only the returned count.
Positional calls preserve the complete FD/OFD prefix; every call preserves
the complete executable pin. Each actual native entry and selected return
is joined to its immutable raw SYSCALL capture.

At phases 57 to 58, a sequential read's published shared cursor is present
in the next positional read's complete input state. At phases 68 to 69, a
sequential write publishes cursor 4 to 5 before the next positional call.
The written byte is still `Y`, so that transition specifically observes
cursor publication even when file contents remain equal. The final
canonical state is independently compared, including that cursor.

The same file executes on actual Linux after 37 raw setup calls. Linux's
program exit status and complete final file bytes agree with the bounded
guest workload. This comparison does not establish arbitrary Linux ABI or
filesystem behavior beyond the executed program.

## Admission, static linking and controls

The original standalone RAM/separate positional backends are absent from
the active link: `gopen_ram_f0`, `gopen_pram_f0` and `gopen_pio_admit_f0`.
The two assembly route labels converge on one ABI transport call to the
native HIA dispatcher. The request routing and all sequential/positional
file effects are performed by the admitted HIA objects. Their production
function bodies are unchanged.

Each static guest link performs its own native prelink admission. The
normal bundle has three objects, five interface records and two external
call relocations. A control guest adds one independently compiled router,
for four objects, eight records and four relocations; both routers call
the same production providers.

Before admission, the object snapshots must match the exact recorded
compiler outputs. The native gate, interface observation and static
linker consume one set of Linux memfds sealed against writes, growth,
shrinkage and seal changes. The complete final object text is compared
with those same snapshots. Only the declared `R_X86_64_PLT32` call
displacement operands may change, and each is checked against the actual
linked HIA target. The original object paths are reread afterwards.

Two controls are selected only after a real exec publication, so the
original native dispatcher still creates and installs the file image:

- `swap-providers` routes positional syscall 17 into the original sequential
  provider, which returns `ENOSYS`. The first exact model disagreement is
  phase 47; both boards observe the expected CPL3 `UD2` at `exec_bad`.
- `suppress-sequential-result` preserves the real provider's read copy and
  cursor publication but changes the dispatcher's returned count to zero.
  Complete user/state observations still match those actual side effects;
  the result disagreement is phase 57 and both boards observe the exact
  expected user fault.

The controls are separately compiled HIA code with retained objects,
relocation bindings, native gate receipts, complete raw traces and observed
fault frames. No Python callback implements a target file operation.

## Evidence and limits

The [qualification receipt](../validation/native-vfs-linked-io-guest-20261208/receipt.json)
binds the complete r3 output and all retained source, object, image, frame,
state, process and trace files in
[qualified-artifacts.tar.xz](../validation/native-vfs-linked-io-guest-20261208/qualified-artifacts.tar.xz).
The adjacent file index records every archived member's complete byte
length and SHA-256. Every member was read back through the archive.

After merging the shared sealed-object builder, the complete Make guest target
was rerun from the integrated source tree. All six normal/control runs passed
again with the same workload counts. `integrated-receipt.json` binds that
separate run, its current source inputs and `integrated-originals.tar.xz`.
The original r3 archive was recompressed to xz without changing its tar stream
or any member; the receipt retains the earlier gzip container identity.

The first unsealed guest composition, r1, passed the same six workloads.
Development r2 failed before any guest ran because this Python runtime did
not expose Linux's `fcntl.F_SEAL_*` constants. Its original failure report
and helper source are retained separately in the archive. The helper now
uses the Linux UAPI constant values when Python omits the names; actual
kernel sealing and seal readback remain mandatory. The successful r3 run
is a fresh campaign, not a relabeling of r2.

This fixture retains the original full-width syscall-number contract.
A separate [Linux-number guest composition](native-linux-vfs-io-guest.md) now
qualifies native request copying and low-32-bit normalization while preserving
the original raw capture; it does not change this strict fixture's contract.
The boot, some dispatch transport and independent observation still use
assembly. General faultable user copying, concurrent process ownership,
unbounded files and the remaining whole-kernel obligations remain open.
Full Linux acceptance remains **HOLD**.
