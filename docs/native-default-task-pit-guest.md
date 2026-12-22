# Default-frame HIA PIT guest: reproduction and integration boundary

**The fixed two-root PC/Q35 guest campaign passes.** Its ten positive boots
complete 84 actual task transfers through 94 hardware PIT IRQs. Four separate
transport-control boots are detected as incorrect. The original saved verifier
rechecks all fourteen executions without launching another guest. The
[complete evidence bundle](../validation/default-task-pit-guest-20261222/README.md)
retains the exact R4 source closure, objects, images, traces and full memory
records, together with earlier attempts at their original identities.

This qualifies the explicit fixed two-root transport. Default runtime adoption
remains false and full Linux acceptance remains `HOLD`.

The campaign connects the
[default-frame PIT authority](native-default-task-authority-pit-v2.md), a
privileged HIA architectural-witness collector and the separate
[IRQ selected-frame return terminal](native-irq-switch.md). The execution is
a real external PIT IRQ from CPL3: collect current hardware,
save the interrupted task through the HIA authority, select the other retained
task, install its CR3, and restore the selected complete frame through the
compiler-emitted IRQ return. The multiboot setup, fixed callback and observation
transport remain declared assembly fixtures.

## Components and responsibilities

| Component | Source and responsibility |
| --- | --- |
| Ordinary task owner | `src/default_task_authority_pit_v2.hepta`: validates the full raw frame and witness, updates authority state, and selects a retained task. |
| Architectural collector | `src/default_task_irq_observe.hepta`: reads actual privileged registers and configured TSS backing, then writes witness112. |
| IRQ entry and return | `src/x86_native_irq_switch.hepta`: captures the original frame, calls the trusted callback, checks its selected frame, and performs the selected `IRETQ`. |
| Guest transport | `tests/fixtures/default_task_pit_v2.S` and `.ld`: construct the fixed two-root guest, supply the callback and retain complete observations. |
| Build and execution | `tests/test_default_task_pit_guest.py`: admits toolchains and input reports, binds whole native text into both ELF forms, checks stacks and launches QEMU. |
| Independent observation | `tests/default_task_pit_guest_observer.py`: checks the complete memory records and CPU trace against independently reconstructed configuration, frames and authority transitions. |

The ordinary graph retains its three objects and original raw-wait and terminal
providers. Its prior native host campaign is separate evidence; its controlled
hardware records do not supply guest execution credit. The IRQ-switch compiler
also has a separate release qualification. Compiling its terminal supplies no
hardware IRQ credit by itself.

## Collector contract

The collector exports six scalar SysV arguments:

```text
f0(frame:u64, witness:u64, tss:u64, entry_rsp:u64,
   fs_selector:u64, gs_selector:u64) -> status:u64
```

Its caller must already own the complete fixed extents and authenticate the
TSS backing against the loaded TSS. The fixed callback supplies the real entry
RSP before its prologue and reads the live FS/GS selectors. These scalar values
are trusted wrapper inputs, not a generic proof that an arbitrary pointer or
supplied observation is authentic.

The collector reads RFLAGS first and refuses if IF or DF is set or fixed bit 1
is absent. Before any witness store, it reads actual CR3, TR, FS_BASE, GS_BASE
and KERNEL_GS_BASE, together with TSS.RSP0 at offset 4 and TSS.IST1 at offset
36. Success returns zero; a flags refusal returns full-u64 `-5`. The complete
112-byte witness has these words:

| Offset | Value |
| ---: | --- |
| 0 / 8 | Version 1 / IRQ kind 2 |
| 16 | Actual CR3 |
| 24 / 32 | TSS.RSP0 / TSS.IST1 |
| 40 | Zero-extended TR selector |
| 48 / 56 / 64 | Active GS_BASE / inactive KERNEL_GS_BASE / FS_BASE |
| 72 | Original raw160 frame address |
| 80 | Direct IRQ callback entry RSP |
| 88 | Actual kernel RFLAGS |
| 96 / 104 | Caller-read FS / GS selectors |

The direct entry saves 160 frame bytes and CALL adds eight bytes, so the
qualified geometry is `frame = TSS.RSP0 - 160` and
`entry_rsp = TSS.RSP0 - 168`. The IRQ path preserves arbitrary interrupted
RCX/R11 values; the syscall-specific equality constraints do not apply. The
current owner requires zero user FS/GS bases and selectors. Nonzero TLS needs
its own integration with the qualified TLS ownership and restoration paths.

The collector's exact source derivation, ABI and double-compilation builder are
`tools/author_default_task_irq_observe.py` and
`compatibility/default-task-irq-observe-abi.json`. The builder requires the
unchanged kernel compiler release, compares two empty-PATH outputs, examines
the complete emitted text and measures the export under the existing 65,536-byte
standalone stack policy. Its saved verifier launches neither a compiler nor the
privileged subject.

## Toolchain and emulator prerequisites

Run all commands from the repository root with Python assertions enabled.
Fresh build and execution directories must not already exist. Keep compiler
recovery separate from the guest run; the guest must consume a qualified
release rather than recreate or silently replace one.

The compiler map is a JSON object whose values are absolute qualified compiler
directory paths. The guest reads `HEPTA_KERNEL_COMPILER_DIR` and
`HEPTA_USER_FRAME_COMPILER_DIR`. The authority input additionally requires its
qualified Core and disjoint compiler releases. Each compiler is admitted
against its own original lock and retained qualification artifacts; a path
alone is insufficient. The separate IRQ-switch release directory is passed
explicitly and is checked against
`compatibility/hia-irq-switch-toolchain-lock.json`.

If the IRQ-switch compiler needs reconstruction, use its separate workflow:

```sh
make -f tools/irq_switch.mk bootstrap-hia-irq-switch \
  HEPTA_IRQ_SWITCH_UPSTREAM_ROOT=/absolute/path/to/pinned/Hepta \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  HEPTA_IRQ_USER_COMPILER_DIR=/absolute/path/to/irq-user-compiler \
  HEPTA_IRQ_SWITCH_COMPILER_DIR=build/pit-irq-switch-fresh/compiler

make -f tools/irq_switch.mk verify-irq-switch-toolchain \
  HEPTA_IRQ_SWITCH_COMPILER_DIR=build/pit-irq-switch-fresh/compiler
```

The Hepta source must match the pinned commit
`565ee9bb13c06e6aaf748611747617379b76c4c2`. Consult the
[IRQ-switch reproduction contract](native-irq-switch.md) for the native release
readback campaign and predecessor requirements.

Provide both the command used to launch QEMU and the actual QEMU executable.
They may be the same path when no environment wrapper is needed. The runner
requires the original locked executable SHA-256:

```text
d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067
```

Both file identities and the exact launch arguments are retained. A wrapper
must invoke that executable and preserve the runner arguments. The arguments
select TCG, `qemu64`, 64 MiB, no default devices, no display/serial/monitor,
`-no-reboot`, and `-icount shift=0,align=off,sleep=off`. The runner supplies
the ISA debug-exit device, binary debugcon destination, kernel image and full
interrupt trace destination. The Make entry forwards no arbitrary emulator
arguments and always runs the declared case matrix on both `pc` and `q35`.

## Build and execute

The Make fragment is additive and usable directly; it does not require a
change to the top-level Makefile or the default runtime selection.

First build the ordinary authority against the current complete source
closure. In particular, adding the separate IRQ-switch release lock changes
the authority builder's globbed lock inputs. Preserve an earlier report and
archive; build a fresh report for the expanded closure instead of editing the
older report or relaxing its verifier.

```sh
make -f tools/default_task_authority_pit_v2.mk \
  build-default-task-authority-pit-v2-native \
  PIT_V2_ROOT=build/pit-guest-fresh/authority \
  PIT_V2_CORE_COMPILER=/absolute/path/to/core/native-compiler \
  PIT_V2_DISJOINT_COMPILER_DIR=/absolute/path/to/disjoint-compiler

make -f tools/default_task_pit_guest.mk default-task-pit-guest-all \
  PIT_GUEST_ROOT=build/pit-guest-fresh \
  PIT_GUEST_NATIVE_REPORT=build/pit-guest-fresh/authority/native/report.json \
  PIT_GUEST_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  PIT_GUEST_COMPILER_MAP=/absolute/path/to/compiler-env.json \
  PIT_GUEST_IRQ_COMPILER_DIR=/absolute/path/to/irq-switch-compiler \
  PIT_GUEST_QEMU=/absolute/path/to/qemu-launcher \
  PIT_GUEST_QEMU_BINARY=/absolute/path/to/qemu-system-x86_64
```

The `all` target runs four stages in order even if the caller uses `make -j`:
source guards, collector build, actual guest execution and saved verification.
It consumes the prebuilt authority report; it does not rebuild compilers or
rerun the earlier ordinary host campaign. Each stage is separately callable:

| Target | Work performed |
| --- | --- |
| `check-default-task-pit-guest-source` | Exact authority/collector derivation checks plus the authority and IRQ-switch source-contract tests. |
| `build-default-task-irq-observe` | Two actual collector compilations and complete object/stack inspection. |
| `verify-default-task-irq-observe-saved` | Read-only collector report and artifact verification. |
| `test-default-task-pit-guest` | Verify input reports/releases, compile the six support terminals twice, construct the images, and execute the complete PC/Q35 campaign. |
| `verify-default-task-pit-guest-saved` | Original authority and collector saved verifiers, followed by complete saved guest replay. |

The default collector report is `$(PIT_GUEST_ROOT)/observe/report.json` and the
guest report is `$(PIT_GUEST_ROOT)/guest/report.json`. Override
`PIT_GUEST_OBSERVE_REPORT` or `PIT_GUEST_REPORT` only to identify an existing
saved record explicitly. Saved replay adds zero guest executions and zero
native compilations:

```sh
make -f tools/default_task_pit_guest.mk verify-default-task-pit-guest-saved \
  PIT_GUEST_ROOT=build/pit-guest-fresh \
  PIT_GUEST_NATIVE_REPORT=build/pit-guest-fresh/authority/native/report.json
```

Retain the original absolute-path dependencies and qualified tools for strict
saved verification. A fresh checkout at another location should perform a
fresh build/run; it must not rewrite an old report's identities to make it
look current.

## Actual acceptance and evidence boundary

The R4 runner completes the following matrix on both PC and Q35. Transfers and
IRQs in this table are per board:

| Case | Actual selected task transfers | Actual hardware IRQs | Result |
| --- | ---: | ---: | --- |
| Roundtrip | 2 | 3 | PASS |
| Repeated | 16 | 17 | PASS |
| Direction flags | 8 | 9 | PASS |
| Arithmetic flags | 8 | 9 | PASS |
| User-stack boundary | 8 | 9 | PASS |
| Bypass root switch control | No positive credit | 2 | Wrong CR3 refused on the next authority capture; positive observer rejects the incomplete history. |
| Original-frame return control | No positive credit | 3 | Positive observer detects incorrect task GPRs after the first transfer. |

The ten positive boots supply 84 HIA PIT-owner entries, 84 actual CR3 switch
calls, 94 witness-collector calls, 94 PIC acknowledgements and 94 user-probe
observations. The four control boots have ten additional actual IRQs and zero
positive execution credit. The extra observation IRQ at the end of each
positive boot performs no further PIT-owner transition.

| Complete observations across positive boots | Checked count |
| --- | ---: |
| Raw-frame bytes | 15,040 |
| Selected-frame bytes | 15,040 |
| Authority bytes | 146,432 |
| User-probe bytes | 13,536 |
| Private user-data pages | 81,920 bytes |
| Private user-stack pages | 81,920 bytes |
| TSS backing | 1,040 bytes |
| Guard words | 80 |
| Page-table words | 46,080 |
| Complete binary snapshots | 747,552 bytes |

The frozen authority R2 build contains six actual compiler invocations, the
collector R2 build contains two, and the guest R4 build contains twelve for
six support terminals. These twenty invocations remain attributed to their
three original reports. The separate IRQ-switch compiler bootstrap and earlier
attempts are not added to this successful guest build count. The guest binds
ten native objects and four declared external relocations into each image.

The observer compares all fifteen interrupted GPRs, all 160 raw-frame bytes,
all 160 selected-frame bytes, complete authority transitions, user continuation
probes, both private user-data and stack pages, TSS backing, guards and all
4,608 entries in the nine page tables. It checks CPU-trace IRQ provenance and
the loaded TSS cache, observes both distinct CR3 roots, and permits only the
specified hardware Accessed/Dirty changes to present page-table entries.
Recorded PIC acknowledgement and continuation observations must agree with
each authority-selected task. The final observation IRQ performs no additional
PIT owner transition.

The runner binds the entire native text from each original object into both
ELF forms, allowing only the four declared authority-provider relocations.
Its measured boot bound is 11,968 bytes, requiring 40,000 bytes under the
existing three-times-plus-4,096 margin. Its IRQ bound is 12,752 bytes,
requiring 42,352 bytes under the same margin.
The fixed fixture reserves boot/fault/syscall/IRQ stacks of
65,536/16,384/262,144/262,144 bytes. Fault and syscall entries are not executed
by this campaign; no complete default-runtime stack claim follows from these
isolated boot/IRQ checks.

Independent full-matrix review rereads all 215 frozen source inputs, all ten
object bindings in seven images and both ELF formats, and all fourteen complete
CPU traces and snapshots. It separately confirms the root-switch control's
full 1,408-byte refusal preservation and the original-frame control's incorrect
task registers. That review and the delivery saved replay add zero native
subject calls and zero guest executions.

The retained history is explicit: R1 stops during input qualification, R2
stops on the runner's ELF-record lookup before guest execution, and R3 is the
successful first PC roundtrip. The saved R3 observation also supported an
independent observer review that corrected the CR4 PCIDE/LA57 mask and refused
24 altered saved records/traces. These observations add no new guest boots.
R3's one boot, two transfers and three IRQs remain outside R4's formal totals.

## Concrete next integration blockers

1. **Physical task and workspace authority.** Replace fixed fixture-owned
   roots/contexts with authenticated default task leases. Connect the existing
   physical workspace claim, owner-v2 mapping/retirement graph and activation
   terminal; prove disjoint physical aliases and lifetime of both the outgoing
   callback stack and selected frame across CR3 changes. The numeric config256
   and ordinary authority checks do not grant physical ownership.
2. **One owner across IRQ and the complete syscall lifecycle.** The current
   default callback still restores `captured_frame`, and terminal process exit
   still reaches the single-process halt path. A separately versioned HIA
   coordinator must bind actual contexts, retain all six syscall argument words,
   delegate through the original complete bridge, join wait/wake/exit cleanup,
   and select the same bound task on both syscall and IRQ return. Logical
   cleanup receipts cannot stand in for actual resource reclamation.
3. **TLS and architectural state continuity.** Integrate qualified nonzero
   FS/GS ownership/restoration with the actual destination CR3/TSS/descriptor.
   The zero-TLS fixed guest does not qualify FP/SIMD state, nested entry, NMI,
   SMP or migration. Those require explicit state, exclusion and recovery
   contracts before expanding the execution domain.
4. **The combined default image and its acceptance matrix.** Add the new
   objects and callback transport through an explicit candidate builder, bind
   complete image text/metadata and physical placement, and remeasure all four
   full-image stack paths without increasing their budgets. Run the current
   default consumers and process lifecycle workloads against that one frozen
   source/image before promoting it. Earlier runtime results retain their own
   source and image identities.

The next bounded increment after a successful fixed two-root campaign is an
owned default callback coordinator with an explicitly retained pair, complete
syscall dispatch and wait/exit sequencing. Physical lease admission and
selected-frame lifetime must be supplied before that candidate can claim
default process integration. Fork/clone, dynamic task creation and general
reclamation remain subsequent implementation work.
