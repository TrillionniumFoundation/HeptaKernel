# Actual per-task callback observation and selected syscall completion

The V5 fixed guest passes all fourteen executions on **PC and Q35**. Its eight
positive boots execute 128 original HIA callback observations and **120
selected-task syscall completions**, followed by 68 retained-current returns
through 76 actual QEMU PIT hardware IRQs. The parent remains blocked in a real
`wait4`, with its eighth callback pending; the child completes all eight of its
syscalls. Six separate control boots each obtain one expected full-width `-5`
refusal. Their execution counts remain separate from positive qualification.

This connects the [ordinary callback coordinator](native-default-task-callback-tls-v4.md)
to actual CPL3 SYSCALL entries and native returns in the
[qualified V4 wait/retain guest](native-tls-taskpair-pit-wait-v4-guest-20261222.md).
The default runtime remains unconnected and full-Linux acceptance remains
**HOLD**. The [retained evidence package](../validation/tls-taskpair-callback-return-v5-guest-20261222/README.md)
contains the complete captures, producer inputs and independent reviews.

## Actual entry and completion

The fixture derives from the two exact V4 assembler files. Their original
16-row warmup, real wait4 transition, TLS ownership, CR3 switches, PIT retention,
private user pages and complete original observation prefix remain intact.
The new fixture adds two 512-byte runtime roots and two eight-byte captured
frame slots. Fixed supervisor symbols bind these roots to task zero and task
one. Initial byte fills, counters and guards are explicit fixture setup.

On each actual SYSCALL, the existing callback records the interrupted task,
the complete native frame address and callback RSP. The new fixed wrapper
selects that task's actual runtime and captured-slot pointers, then invokes
the unchanged `native_disk_init_callback_observe`. Its six scalar argument
words supply the two bounded roots and the actual frame/RSP values. The
geometry remains `syscall_top - 160` for the native frame and
`syscall_top - 224` for the original callback point.

The original HIA observer publishes the captured slot, runtime frame and RSP,
increments the observed count modulo 64 bits, and publishes phase 12. The
fixture records the complete 1,280-byte allocation both before and after that
call. Operational phase and count updates come from the original HIA owners.

After the original authority dispatch and any required TLS/CR3 transfer have
finished, the wrapper obtains the actual selected task and binds its runtime
root. Except for the child's first launch, it calls
`native_default_task_callback_return_tls_v4`. That coordinator:

1. Calls the original ACTIVE-transfer/selected-frame gate first.
2. Checks that the returned frame address equals the selected frame within
   the bound authority allocation.
3. Requires selected runtime phase 12 and an observed count equal to the
   completed count plus one modulo `2^64`.
4. Calls the unchanged callback-finish owner on the complete selected frame.
5. Returns the original gated frame address after the finish owner's zero
   status has been checked.

The finish owner copies the frame's full 64-bit RAX, increments the completion
counter, records the selected frame address and publishes phase 11. The native
SYSCALL return receives the selected frame pointer. A zero completion status
is handled inside the coordinator; it is never used as a frame pointer.

The first switch to the child occurs at warmup row two, before that child has
entered any syscall. This initial launch uses the original selected-frame gate
directly. It produces no callback completion. Later cross-task returns complete
the selected task's retained pending syscall, including earlier yields, using
that task's own runtime root.

## The pending parent survives every IRQ

The parent enters real syscall 61 with `wait4(-1, 0x40004100, 0, NULL)`. The
unchanged native wait provider makes it BLOCKED. At the end of warmup, each task
has entered eight syscalls; the parent has completed seven and the child eight.
With initially zero counters, the parent is at phase 12 with observed/completed
values 8/7, and the child is at phase 11 with values 8/8.

Every subsequent IRQ retains the child through the original PIT authority and
original selected-frame gate. These IRQs do not call the normal syscall
completion path. Both complete runtime roots, both captured slots and every
guard byte remain unchanged across all IRQs, including the terminal observation.
The parent frame and both nonzero TLS owners also remain unchanged under the
original V4 observer.

The new callback allocation is supervisor-writable under both actual CR3s.
Independent readback walks the retained page tables for its pages, verifies the
same physical mapping under both roots, and checks that it overlaps none of the
private user code, data, stack or TLS pages. The unchanged original observer
still compares all 5,120 page-table entries and the complete private pages.

## Complete runtime records

The V4 observation prefix keeps its original layout and interpretation. V5
appends a separate versioned header and complete runtime observations:

| Appended item | Layout |
| --- | --- |
| Header | 64 bytes, magic `HTLCBR05`, version 5 and exact record extents |
| Each of 16 callback rows | 128-byte header, three complete 1,280-byte allocations, 128 reserved zero bytes: 4,096 bytes total |
| Each IRQ row | 128-byte header and complete before/after allocations: 2,688 bytes total |
| Final allocation | All 1,280 bytes |

Each allocation contains two 512-byte runtimes, two eight-byte captured slots
and 240 guard bytes. Callback headers bind the entered and selected tasks,
actual frame/RSP, observation status, returned frame, selected runtime pointer,
initial-launch path and any expected refusal. The independent model checks
every byte, including fields that each HIA owner must preserve.

The original V4 observer still checks every warmup and IRQ root allocation,
all raw/selected frames, all native subject text before and after execution,
TLS reads, user-data pages, stacks, guards and full relevant IRQ CPU traces.
No acceptance mask hides an unexpected saved flag, runtime field or padding
byte.

## Controls and wrapping counters

Three deliberately invalid completion attempts run once on each board:

| Control | Actual attempt | Required result |
| --- | --- | --- |
| Duplicate return | Call completion again immediately after a successful phase-11 return. | Full-u64 `-5`; the entire runtime allocation stays unchanged. |
| Initial entry | Call completion for the child before its first syscall. | Full-u64 `-5`; the original initial-entry gate then supplies the frame. |
| IRQ return | Call normal syscall completion on an IRQ after the child's last syscall has completed. | Full-u64 `-5`; ordinary PIT retention continues without changing runtime bytes. |

These controls record the refusal and finish the fixed campaign. Each has
16 genuine observations, 15 accepted completions and one rejected completion
attempt. Across the six control boots, this is 96 observations, 90 accepted
completions and six refusals, followed by 18 IRQs and 12 actual retained-current
returns. Those counts receive **zero positive-behavior credit**. The unchanged
positive model rejects each control's recorded refusal history.

The positive counter-wrap case initializes both observed and completed counters
to `UINT64_MAX`. Each task's first actual observation and completion wraps to
zero. The completed histories still contain eight observed calls per task and
seven/eight completed calls, while the final stored counter words are 7/7
observed and 6/7 completed. The pending-count relation is checked modulo 64 bits
throughout, and all non-counter runtime bytes retain their original semantics.

## Formal matrix and native identity

Each positive case executes once on PC and once on Q35:

| Case | PIT returns per boot | Boots | Actual observations | Accepted completions | IRQs | Retained-current returns |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Completion | 2 | 2 | 32 | 30 | 6 | 4 |
| Repeated | 16 | 2 | 32 | 30 | 34 | 32 |
| Counter wrap | 8 | 2 | 32 | 30 | 18 | 16 |
| Direction flags | 8 | 2 | 32 | 30 | 18 | 16 |
| **Positive total** | | **8** | **128** | **120** | **76** | **68** |

The complete native subject has **24 original objects and 355,230 linked text
bytes**. Fourteen objects form the typed graph with 66 ABI records and 26
declared calls; ten are the complete qualified architectural terminals. The
coordinator object retains both of its exports, but this guest executes its
RETURN export. Actual full-bridge/descriptor cleanup and the post-bridge
COMPLETE export remain outside this guest's execution evidence.

Each of the seven image configurations performs one ordinary admission-gate
compilation and evaluation. The guest runner compiles zero replacement subject
objects. Qualified compiler identities and all original object bytes come from
eight explicit producer/predecessor reports. A version-specific binder checks
all 24 complete texts and all metadata, accepts only the 26 declared typed
rel32 calls, and refuses raw-terminal or other-section relocations. Exact typed
role order and complete raw-terminal selection are also required.

Both ELF64 and ELF32 forms preserve identical allocated/loadable bytes. The
independent full-matrix review binds all 24 objects in both forms of all seven
images: **336 complete object bindings**. All fourteen frame captures total
22,992,056 bytes. The original saved verifier passes fourteen executions and
355 frozen source inputs with zero new compiler, native-subject or guest
executions.

The original stack capacities remain unchanged:

| Entry/path | Measured maximum | Required, `3 * maximum + 4096` | Capacity |
| --- | ---: | ---: | ---: |
| Boot | 8,928 | 30,880 | 65,536 |
| SYSCALL, all cases | 16,816 | 54,544 | 262,144 |
| Positive IRQ paths and other controls | 13,520 | 44,656 | 262,144 |
| Deliberate IRQ-completion control | 15,520 | 50,656 | 262,144 |

The extra rejected completion call explains the larger control IRQ bound.
The fault stack remains 16,384 bytes, with fault recovery outside this campaign.

## Reproduction with explicit qualified inputs

Recover the locked core/disjoint compilers and the original TLS, architectural
transport, PIT authority and transfer reports using the
[V3 procedure](native-tls-taskpair-pit-v3-guest-20261222.md#reproduction-from-qualified-prerequisites).
The complete [V4 wait/retain report](native-tls-taskpair-pit-wait-v4-guest-20261222.md#deterministic-derivation-and-reproduction)
is a required predecessor. Build the additive coordinator using its
[native procedure](native-default-task-callback-tls-v4.md), then build the
unchanged [callback observer](native-disk-init-callback-observe.md) with the same
qualified compiler identities:

```sh
python3 -I -S -B tests/disk_init_callback_observe_build_support.py \
  --core-compiler /absolute/qualified/core-compiler/native-compiler \
  --disjoint-compiler-dir /absolute/qualified/disjoint-compiler \
  --output /absolute/new/callback-observe
```

The QEMU binary remains pinned to SHA-256
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
The runner fixes TCG, `qemu64`, 64 MiB, PC/Q35, no default devices, no display,
serial or monitor, deterministic `-icount shift=0,align=off,sleep=off`, debug
capture and CPU traces. Supply the qualified wrapper and binary explicitly.

From the repository root, use a fresh output directory:

```sh
make -f tools/tls_taskpair_callback_return_v5_guest.mk tls-taskpair-callback-return-v5-guest-all \
  TLS_CALLBACK_RETURN_V5_GUEST_NATIVE_REPORT=/absolute/qualified/tls-authority/report.json \
  TLS_CALLBACK_RETURN_V5_GUEST_TRANSPORT_REPORT=/absolute/qualified/tls-transport/report.json \
  TLS_CALLBACK_RETURN_V5_GUEST_AUTHORITY_REPORT=/absolute/qualified/tls-pit-authority/report.json \
  TLS_CALLBACK_RETURN_V5_GUEST_TRANSFER_REPORT=/absolute/qualified/tls-pit-transfer/report.json \
  TLS_CALLBACK_RETURN_V5_GUEST_ZERO_TLS_REPORT=/absolute/qualified/default-task-pit-guest/report.json \
  TLS_CALLBACK_RETURN_V5_GUEST_CALLBACK_REPORT=/absolute/qualified/callback-tls-v4/report.json \
  TLS_CALLBACK_RETURN_V5_GUEST_CALLBACK_OBSERVE_REPORT=/absolute/qualified/callback-observe/report.json \
  TLS_CALLBACK_RETURN_V5_GUEST_WAIT_GUEST_REPORT=/absolute/qualified/tls-pit-wait-v4-guest/report.json \
  TLS_CALLBACK_RETURN_V5_GUEST_QEMU=/absolute/qualified/run-qemu \
  TLS_CALLBACK_RETURN_V5_GUEST_QEMU_BINARY=/absolute/qualified/qemu-system-x86_64 \
  TLS_CALLBACK_RETURN_V5_GUEST_OUTPUT=/absolute/new/tls-callback-return-v5-guest
```

This target runs deterministic source checks, the complete seven-case/two-board
campaign, then the original saved verifier in order, including under `make -j`.
No case or board subset flags are forwarded. Compiler recovery and prerequisite
builds remain separate from the guest invocation.

For saved verification alone:

```sh
make -f tools/tls_taskpair_callback_return_v5_guest.mk verify-tls-taskpair-callback-return-v5-guest-saved \
  TLS_CALLBACK_RETURN_V5_GUEST_REPORT=/absolute/completed/tls-callback-return-v5-guest/report.json
```

This version's original verifier already includes exact qualified producer
composition, complete case/board cardinality, both ELF forms and every saved
observation. The older V3/V4 producer checker remains unchanged. Frozen reports
and their source inventories are preserved byte-for-byte; delivery-only files
are documented separately.

## Remaining default-runtime work

This campaign qualifies physical fixed-root binding for actual callback
observation and selected pending-syscall completion. The roots are still
loader-owned fixture allocations. General task leases, physical dual contexts,
the complete real syscall bridge, actual descriptor cleanup, child exit and
wait completion/wake/reap need their own connected default-runtime path and
acceptance evidence. Nested interrupts/NMI, SMP, migration and FP/SIMD transfer
also remain outside this fixed single-CPU campaign.

No default image, original HIA owner, earlier qualification, syscall coverage
status or whole-Linux acceptance gate is replaced by this publication.
