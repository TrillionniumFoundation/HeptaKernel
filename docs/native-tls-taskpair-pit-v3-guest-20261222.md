# Actual nonzero-TLS retained-pair PIT preemption

The fixed TLS PIT guest passes its complete **PC and Q35 matrix**. Eight
positive boots execute **68 actual PIT task transfers through 76 hardware
IRQs**, after 128 actual warmup syscall captures. Both tasks finish all eight
user observations in each positive boot. Six separate deliberately defective
boots execute ten IRQs and earn zero positive transfer credit. The saved
verifier rereads all fourteen executions and 337 frozen source inputs with
zero new guest executions.

This closes the fixed retained-pair combination of actual CPL3 interrupt
capture, nonzero FS/GS restoration, destination CR3 installation and selected
frame return. `default_runtime_connected` remains false and whole-Linux
acceptance remains **HOLD**. The complete records and their original identities
are retained in [the evidence package](../validation/tls-taskpair-pit-v3-guest-20261222/README.md).

## What executes

The image combines the additive
[TLS IRQ transfer](native-tls-taskpair-transfer-pit-v3.md), TLS-aware PIT
authority, the unchanged typed TLS restore graph, and the previously qualified
[actual PIT collector and return terminal](native-default-task-pit-guest.md).
All 21 complete HIA native object texts are bound to the linked image. The
typed subgraph contains 11 objects, 57 complete ABI records and 21 calls; the
remaining ten objects are separately qualified architectural terminals.

Seven image configurations are each linked as ELF64 and converted to the
ELF32 multiboot container. Both forms have identical loadable bytes, allocated
sections and symbol addresses. Native text totals **336,446 bytes** in every
image. The guest captures that complete subject text before and after execution,
and the observer compares both copies to the bound ELF text. The ELF binder
also compares every allocated transport byte after applying only its declared
relocations. The admitted typed objects and the raw terminal objects are
sealed while the exact inspected bytes are passed to the linker.

The assembly fixture supplies fixed boot configuration, callback orchestration,
hardware witness packing, user stimulus and observation transport. Actual
interrupt capture/return, TLS MSR writes, guarded CR3 installation, PIC EOI and
PIT arming execute the qualified HIA terminals. The ordinary HIA task and
transfer owners decide capture admission, scheduling, restore state and return
admission. This fixture is not the default runtime callback implementation.

The guest builder reuses the 21 already qualified subject objects. It compiles
and executes the unchanged ordinary native admission gate once per image:
seven gate compilations and seven gate evaluations. These are separate from
the prerequisite subject compilations and the real guest executions. Saved
verification repeats neither gate compilation/evaluation nor guest execution.

Publication also requires the additive saved checker
`tests/tls_taskpair_pit_producer_binding.py`. It invokes the unchanged original
verifier, requires the complete case/board matrix, and independently derives
the eleven typed roles and ten raw terminals from the five qualified reports.
Every image's recorded admission order and complete gate-ordered object array
must equal those exact qualified selections. This additional check closes the
saved verifier's formerly implicit producer-selection binding without changing
the frozen runner, source inventory, images or guest observations.

## Warmup and the first asynchronous return

Each boot performs sixteen actual CPL3 SYSCALL entries using the original
retained-pair stimulus. The first fifteen retain their previous semantics. The
last task-one operation is now native `getpid` number 39, returning task ID 22,
so execution can continue into the interrupt phase. Eight SET operations
establish and update the two owners' FS/GS bases; seven cooperative yields
exercise the original observe/restore/CR3/activate chain.

At the first PIT interrupt, task one is running and the authority capture
serial is 17. The transfer serial is 8 and its last observed authority serial
is 16. Task one's eighth user result is already recorded. Task zero's final
yield is still pending: its eighth user result must be produced by the first
IRQ selecting and actually returning to its saved syscall continuation.
Only then does task zero initialize its asynchronous register canaries and
TLS probe. The observer models this boundary explicitly, so an interrupted
task's original raw frame cannot substitute for the destination's selected
frame.

The tasks retain IDs 11/22, incarnations 101/202, ownership epochs 301/402 and
TLS generations 4/4. Their complete 1,280-byte owners remain unchanged across
every interrupt transfer. The final FS/GS bases are `0x40005200`/`0x40006200`
for task zero and `0x40005300`/`0x40006300` for task one. Their private physical
TLS pages hold distinct markers at those offsets. Actual user instructions
read those markers through FS and GS after every selected return.

## Exact interrupt ordering and evidence

The native entry preserves fifteen GPRs and the five-word privilege frame in
160 bytes. Its raw-frame address is `irq_top - 160`; the direct callback entry
RSP is `irq_top - 168`. The callback records that entry value before its own
stack frame. The HIA collector reads CR3, TR, FS/GS/KERNEL_GS MSRs, RFLAGS and
the configured TSS's RSP0/IST1 backing. Its 112-byte observation is checked
against the actual QEMU interrupt CPU snapshot and the protected task roots.

For each of the requested N transfers, the callback performs this sequence:

1. Capture actual hardware and the complete raw IRQ frame, then acknowledge
   PIC IRQ0. The captured PIC in-service byte must change from one to zero.
2. Build the 1,520-byte authority witness from hardware112, outgoing owner1280
   and immutable transfer config128. Capture the current frame and advance
   the authority serial while retaining the old selected slot.
3. Build the separate version-2 transfer witness128 and observe the current
   slot before scheduling. Require the other task to be RUNNABLE.
4. Schedule that other slot. Execute the unchanged typed restore chain,
   checking the full outgoing snapshot, both full-width provider statuses,
   both complete applied receipts and both frozen owner copies.
5. Collect hardware after TLS restoration while the original CR3 is still
   installed. Execute the guarded HIA CR3 switch. Collect hardware again,
   now under the destination root.
6. Activate the incoming owner using the same authority serial and the actual
   post-switch witness. Admit a return frame only while transfer state is
   ACTIVE for the selected task. Return that exact selected frame through the
   native IRQ terminal.

An extra N+1 terminal IRQ observes the final user continuation and publishes
the record. It performs no authority capture, schedule, TLS restore or transfer
activation. This terminal event has separate accounting; it cannot inflate the
number of completed transfers.

The 128-byte transfer witness contains version 2, CPU 0, actual root, active
kernel GS, FS and inactive user GS bases, zero FS/GS selectors, kernel flags,
TSS.RSP0/IST1, TR 32, raw-frame/entry-RSP geometry, authority serial and slot.
Its format differs from both the 112-byte collector and the original
version-1 syscall transfer witness. Kernel IF and DF must be clear throughout
the protected transition.

## Complete record and page checks

Each warmup and IRQ row is 32,768 bytes. The IRQ observer reconstructs every
byte, including untouched gaps and trailing space:

| Offset | Complete record component |
| ---: | --- |
| 0 | 128-byte identity, pointers, statuses and PIC observations |
| 128 / 256 / 384 | Hardware112 before restore, after TLS, and after CR3; each slot has sixteen zero padding bytes |
| 512 / 10,448 | Complete 9,936-byte protected root allocation before and after |
| 20,384 / 20,544 | Complete 160-byte original raw frame before and after |
| 20,704 | Complete 3,584-byte restored transfer state |
| 24,288 | Complete 3,584-byte observed transfer state |
| 27,872 | Complete 128-byte activation witness |
| 28,000 | Complete 160-byte selected return frame |
| 28,160 | Complete 152-byte user continuation probe |

The complete protected allocation includes authority1408, two owner1280 roots,
transfer3584, authority-witness1520, transfer-witness128 and binding64, with all
guards and spare bytes. The observer uses the independently written ordinary
models to produce expected transitions; accepted ordinary values supply no
hardware-origin credit on their own.

Each actual CPU event must be hardware vector 32, error zero, CPL3, and have
the expected instruction, all fifteen GPRs, RSP, exact live RFLAGS, CR0/CR3/CR4,
EFER, CS/SS, nonzero FS/GS bases, loaded TR cache, GDT and IDT. Captured IRQ
RFLAGS follow the exact saved-RF rule. The probe's PUSHFQ follows the exact
RF/VM-clear rule; no captured flags are silently ignored. The direction-flags
and arithmetic-flags cases exercise distinct live flag patterns.

Both entire private user-data pages, both entire private user stacks and all
four private TLS pages are compared. The actual user probe records fourteen
canary GPRs, distinct FS and GS markers, unaligned RSP, PUSHFQ and a completion
marker. RAX in the interrupt snapshot is the actual GS marker most recently
read by the user instruction. Stack comparison retains the warmup PUSHFQ at
the original top-minus-eight and the IRQ probe's separate top-minus-21 write.

All 5,120 page-table entries are compared and the complete roots are walked.
Both aliases of the protected config page are supervisor-only, read-only and
NX with CR0.WP active. User code is read-only executable; private data, stacks
and TLS are writable NX. No user mapping aliases protected roots, kernel
stacks, TSS, tables or the other task's private pages. Only architecturally
permitted accessed/dirty bits may vary. User code and TLS leaves must show
actual reads without dirty bits; private user stack/data leaves must show
actual stores.

## Actual matrix and negative controls

Each row below runs once on PC and once on Q35. Counts include only the eight
positive boots in this table.

| Case | Requested transfers per boot | User flags | Boots | Actual transfers | Hardware IRQs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Roundtrip | 2 | `0x202` | 2 | 4 | 6 |
| Repeated | 16 | `0x202` | 2 | 32 | 34 |
| Direction flags | 8 | `0x602` | 2 | 16 | 18 |
| Arithmetic flags | 8 | `0xad7` | 2 | 16 | 18 |
| **Positive total** | | | **8** | **68** | **76** |

The positive boots additionally execute 128 warmup captures, 64 actual SETs
and 56 cooperative root switches, with 128 completed user syscall observations.
These cooperative operations are separate from the 68 PIT transfers. The
positive IRQ paths make 212 actual HIA collector calls, 68 captures, 68
observations, 68 schedules, 68 typed restores, 68 CR3 switches, 68 activations
and 76 selected-frame gate calls.

Three deliberate defects each run on both boards:

| Control | Observed failure | Actual IRQs across both boots | Positive transfer credit |
| --- | --- | ---: | ---: |
| Skip destination CR3 | Activation returns full-u64 `-116`; transfer publishes FAILED with partial-write flag 1; no return gate is reached. | 2 | 0 |
| Skip activation | Transfer remains phase 6; selected-frame gate returns full-u64 `-11`; no user return occurs. | 2 | 0 |
| Return original raw frame | Logical/native state advances, but the actual destination runs the other task's GPR canaries and task zero never completes its pending eighth syscall result. | 6 | 0 |

Control verification reconstructs each expected failure history, including all
partially completed state and every unused zero row. It then invokes the
unchanged positive observer, which must reject the capture. The original-frame
control can reach a transport success marker; that marker is insufficient for
semantic acceptance. All six controls remain separate from positive counts.

The first PC preflight also passed, with two transfers and three IRQs. It is
diagnostic history and contributes no additional credit to the formal matrix.
Review of that saved capture rejects 82 targeted snapshot mutations and 14
CPU-trace mutations without executing any new subject or guest. Earlier
preflights stopped before guest execution on an omitted absolute assembler
symbol and an unsupported signed branch in the unchanged stack analyzer. The
fixture was corrected; the analyzer and its acceptance rules were preserved.

## Stack budgets

The complete linked call graphs, including callback transport and HIA
terminals, retain the original three-times-plus-4,096 margin:

| Entry | Measured maximum | Required reservation | Existing capacity |
| --- | ---: | ---: | ---: |
| Boot | 8,928 | 30,880 | 65,536 |
| SYSCALL | 16,816 | 54,544 | 262,144 |
| IRQ | 13,520 | 44,656 | 262,144 |

The 16,384-byte fault stack is unchanged. These runs do not qualify a fault
recovery path, nested IRQ/NMI, machine-check, SMP, migration or FP/SIMD state.

## Reproduction from qualified prerequisites

Use one source checkout, assertion-enabled Python and the locked native
compilers. Restore/build the five reports below before running the guest.
Compiler recovery is separate from guest execution; a different compiler or
edited saved report is not a substitute for an unchanged release gate.

| Make input | Required qualified report |
| --- | --- |
| `TLS_PIT_GUEST_NATIVE_REPORT` | Original TLS-aware default authority's eleven-object native graph, built by `tests/default_task_tls_authority_v2_build_support.py`. |
| `TLS_PIT_GUEST_TRANSPORT_REPORT` | Original five architectural terminals, built by `tests/tls_taskpair_transport_v2_build_support.py`. |
| `TLS_PIT_GUEST_AUTHORITY_REPORT` | Additive TLS PIT authority's native four-object graph. |
| `TLS_PIT_GUEST_TRANSFER_REPORT` | Additive IRQ-aware TLS transfer native object. |
| `TLS_PIT_GUEST_ZERO_TLS_REPORT` | Qualified zero-TLS actual PIT guest report, providing the complete IRQ-return, collector, PIC and PIT objects. |

The original graph/transport commands are documented in
[the retained-pair v2 procedure](native-tls-taskpair-cpl3-v2.md#reproduction).
Build the additive authority with `tools/default_task_tls_authority_pit_v3.mk`
and the transfer with `tools/tls_taskpair_transfer_pit_v3.mk`. Build the
zero-TLS actual PIT prerequisite using
[`tools/default_task_pit_guest.mk`](../tools/default_task_pit_guest.mk).
Each component retains its own compiler/source identity and saved verifier.
The expanded authority and transfer replace their original object roles in
this candidate only; shared export names must not be linked twice.

From the repository root, supply every report and both QEMU paths explicitly:

```sh
make -f tools/tls_taskpair_pit_v3_guest.mk tls-taskpair-pit-v3-guest-all \
  TLS_PIT_GUEST_NATIVE_REPORT=/absolute/qualified/tls-authority/report.json \
  TLS_PIT_GUEST_TRANSPORT_REPORT=/absolute/qualified/tls-transport/report.json \
  TLS_PIT_GUEST_AUTHORITY_REPORT=/absolute/qualified/tls-pit-authority/report.json \
  TLS_PIT_GUEST_TRANSFER_REPORT=/absolute/qualified/tls-pit-transfer/report.json \
  TLS_PIT_GUEST_ZERO_TLS_REPORT=/absolute/qualified/default-task-pit-guest/report.json \
  TLS_PIT_GUEST_QEMU=/absolute/qualified/run-qemu \
  TLS_PIT_GUEST_QEMU_BINARY=/absolute/qualified/qemu-system-x86_64 \
  TLS_PIT_GUEST_OUTPUT=/absolute/new/tls-taskpair-pit-v3-guest
```

The output directory must be new. The Make target first checks deterministic
source derivations and IRQ compiler source guards, then runs all seven cases
on both boards and finally performs saved verification. It forwards no subset
flags. Core/disjoint/kernel/capture/frame/IRQ compiler qualifications come from
the five original reports and are checked by their unchanged verifiers. The
original zero-TLS saved verifier runs in its own isolated Python process, so
imports from this larger TLS observer cannot change that earlier source set.

The QEMU executable is pinned by the runner to SHA-256
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
The command fixes TCG, `qemu64`, 64 MiB, no default devices/display/serial/monitor,
no reboot, and `-icount shift=0,align=off,sleep=off`. It records complete `-d int`
CPU traces and raw debugcon publications, and requires exit status 33. The
exact wrapper, binary and full argv are retained for every execution.

Saved replay needs no guest launch:

```sh
make -f tools/tls_taskpair_pit_v3_guest.mk verify-tls-taskpair-pit-v3-guest-saved \
  TLS_PIT_GUEST_REPORT=/absolute/completed/tls-taskpair-pit-v3-guest/report.json \
  TLS_PIT_GUEST_BINDING_RECEIPT=/absolute/new/tls-pit-producer-binding.json
```

This target runs the additive producer-binding checker, which internally calls
the original verifier once. Its receipt is separate from the frozen guest
report. The default receipt path is `$(TLS_PIT_GUEST_OUTPUT)-producer-binding.json`.

The archived original paths and hashes are provenance. Recreating those paths
or rebuilding fresh qualified reports is necessary for direct saved replay;
archive extraction does not rewrite old identities. Readback inventories can
be checked independently without executing the subject.

## Remaining default-runtime integration

The fixed guest uses retained loader-owned roots. Ordinary config/owner bytes
do not allocate physical memory or establish general task leases. Default
workspace claim, mapping activation, owner lifetime and eventual retirement
must be connected to the same actual contexts. In particular, the outgoing
kernel stack and incoming selected frame must stay valid throughout root
installation and return.

The default runtime builder still proves return through `captured_frame` and
binds its IRQ descriptor to `native_disk_init_timer_irq`. A separately
versioned default coordinator must adopt selected task return on both syscall
and IRQ paths, preserve the complete original syscall bridge arguments and
connect real wait/wake/exit cleanup. The combined default candidate must then
pass complete image binding, all full-image stack paths and its current
consumer/process lifecycle matrix. This publication does not promote that
candidate or change the default image.
