# Live paging-mode admission for native file-backed exec

`src/vfs_exec_image.hepta` now validates the processor's paging contract before
the privileged publication phase inspects page-table geometry or performs its
parent-entry CAS. A rejected mode returns the existing status 2 / `-EIO`
receipt. It leaves the live mapping, FD/OFD graph, both inodes and executable
pin/generation unchanged. The old CPL3 program can then retry in the valid
mode and complete its file-backed exec.

## Concrete gap and native change

The historical publisher checked IF, the active CR3, long mode, NX and every
admitted table/materialized-image byte. It did not check CR0.WP, CR4.LA57 or
CR4.PCIDE. That admitted operations outside the implementation's existing
four-level, untagged paging and supervisor write-protection contract.

The regression reconstructs the exact historical source, whose SHA-256 is
`1e8eb25fcadabadb3388dbae19b99842e13fe2391dcfd4c92b58ff08f5dff098`,
by removing only the new guard and its helper. It compiles both sources twice
with the locked kernel-profile compiler and an empty PATH, checks object
identity, and binds all 39 native objects to the linked guest machine text.

The new HIA `exec_paging_mode` helper requires:

| Register | Required bits | Refused bits |
| --- | --- | --- |
| CR0 | PE, PG, WP (`0x80010001`) | None beyond the required bits |
| CR4 | PAE | LA57, PCIDE (`(CR4 & 0x21020) == 0x20`) |
| EFER | LME, LMA, NXE (`0xd00`) | None beyond the required bits |

Unrelated CR4 flags are not rejected. The hardware campaign explicitly
enables PGE and completes the same launch. The existing bootstrap's OSFXSR
and OSXMMEXCPT bits also remain present during these executions.

CR0.WP matters because the native memory contract relies on supervisor
write protection. LA57 changes page-walk levels; the publisher's fixed
four-level interpretation does not support that topology. PCIDE changes
the address-space/TLB contract; this implementation has no general tagged
address-space or cross-PCID invalidation policy. Rejection makes the admitted
configuration explicit. These tests demonstrate unsupported-mode publication
in the old implementation; they do not claim a complete privilege exploit
or reproduce stale translations under a second PCID.

The guard runs inside `exec_publish`, after canonical preparation and staging
have succeeded but before any page-table reads performed by the publisher.
Preparatory reply bytes are allowed to change; canonical state and the live
mapping remain untouched on refusal. The nonprivileged phases 0, 1 and 3 do
not execute this helper.

## Hardware observations and retry

The independent optional assembly observer runs around the actual phase-2
HIA call. It changes real CR0 or CR4 values and records them immediately
before native execution. It never supplies a publication decision, receipt,
canonical mutation or syscall result. Its code is absent from ordinary
file-exec fixtures unless `HEPTAKERNEL_EXEC_MODE_OBSERVER` is explicitly set.

Each binary record retains the live/restored CR0, CR3, CR4 and EFER context,
the IF/DF state, the native return/status/errno, parent entries, old/new
directory identities, all 9024 canonical bytes before and after the call,
and both complete 4096-byte old-directory observations. The harness compares
the canonical bytes against the independent existing FD/OFD/inode model.
Only hardware-maintained A/D bits are excluded from directory comparisons.

For WP and PCID cases, the first attempted publication uses the deliberately
unsupported configuration. The observer restores the original hardware mode
after the native call, before the old program receives its result. With the
repaired source, that first attempt is refused without canonical mutation;
the next real `execve` syscall repeats the transaction and successfully
enters the runtime-written ELF. The new program verifies its CLOEXEC state,
remaining aliases/cursors, arguments, auxiliary vector, BSS, executable write
exclusion and subsequent file operations. It completes all 45 syscall frames.

| Actual mode | Historical HIA | Repaired HIA |
| --- | --- | --- |
| Four-level, WP on, PCIDE off | Successful launch | Successful launch |
| CR0.WP clear on first attempt | Incorrectly publishes under the unsupported mode | Status 2 / `-EIO`, unchanged state, successful retry |
| CR4.PCIDE set, PCID 0 on first attempt | Incorrectly publishes under the unsupported mode | Status 2 / `-EIO`, unchanged state, successful retry |
| PGE enabled | Successful launch | Successful launch |

Every row runs on both PC and Q35 with QEMU TCG `-cpu max`: **16 focused
executions**, including four historical wrong-mode publications and four
repaired refusal/retry executions. Historical wrong-mode controls must show
the exact canonical publication and parent change before the existing caller
detects its state mismatch at frame 24. A timeout, crash or arbitrary failure
is not accepted as that evidence.

The focused file-exec test does not activate LA57. Actual five-level topology
is covered by the related [anonymous publisher campaign](native-anon-paging-mode.md);
this source uses the same explicit bit contract. This is not evidence for
general five-level exec, nonzero PCIDs, SMP publication, recovery from
arbitrary kernel faults, process teardown or full Linux acceptance.

## Regression and retained evidence

`validation/native-file-exec-paging-mode-20261209/` retains:

- The final focused report, all native objects, linked images, source inputs,
  raw mode/state streams, guest logs and interrupt traces.
- The **18 original file-exec PC/Q35 executions**, including four semantic
  mutation controls, materialization/CAS/CLOEXEC refusals and old-code fault
  verification. These all pass with the repaired source and observer disabled.
- The identical 3089-byte program's actual raw Linux execve, including its
  23 prefix syscalls and successful new-program exit.
- **1685 native prepare/finalize checks**, including read-only request and
  canonical buffers. The exact privileged kernel object remains usable for
  its nonprivileged phases.

The archived local executions use the pinned QEMU ELF SHA-256
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`;
the report separately hashes its launcher and the kernel/compiler artifacts.
The Makefile target accepts an optional `QEMU_BINARY` for binding that pinned
underlying executable. Without it, the report hashes the supplied executable
and explicitly does not claim that pinned QEMU identity.

```sh
make -f Makefile -f tools/vfs_exec_paging_mode.mk \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  QEMU=/path/to/qemu-launcher \
  QEMU_BINARY=/path/to/pinned/qemu-system-x86_64 \
  test-guest-file-exec-paging-mode
```

The target rebuilds the ordinary guest, executes the original regression and
Linux oracle, then builds and runs the focused historical/current cases. The
existing file-exec workflow now invokes it alongside the host transaction
checks. Full Linux acceptance remains **HOLD**. Bootstrap, syscall transport
and independent observation remain explicitly assembly in this campaign.
