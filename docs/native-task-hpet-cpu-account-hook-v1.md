# Owned HPET sample to task accounting hook v1

`native_task_hpet_cpu_account_hook_v1` connects a trusted HPET sample and an
owned task state to the existing complete clock/accounting transaction. Its
native implementation is `src/task_hpet_cpu_account_hook_v1.hepta`; the ABI is
`compatibility/task-hpet-cpu-account-hook-v1-abi.json`.

The current evidence establishes the ordinary native hook and its complete
provider graph, followed by eight executed PC/Q35 guests connecting the QEMU
HPET device to the original clock/CPU/accounting owners. The default kernel
runtime has not adopted this hook, and full Linux acceptance remains **HOLD**.

## Contract and state ownership

The export accepts three disjoint roots:

| Root | Exact bytes | Meaning |
| --- | ---: | --- |
| `sample: readbuf` | 64 | Complete sample returned by the original HPET producer |
| `control: readbuf` | 16 | Full-width version `1` and requested CPU phase |
| `state: mutbuf` | 2064 | Exclusive clock, CPU, accounting, and private transaction state |

The state root has this layout:

| Byte range | Bytes | Meaning |
| --- | ---: | --- |
| `[0, 64)` | 64 | Immutable initialized clock domain |
| `[64, 192)` | 128 | Public CPU interval owner |
| `[192, 520)` | 328 | Public task accounting owner |
| `[520, 1944)` | 1424 | Private original transaction workspace |
| `[1944, 2064)` | 120 | Private transaction request packet |

The hook checks all three declared extents before reading payload data. An
extent mismatch returns `1`; a version other than the full 64-bit value `1`
returns `2`. Both local refusals preserve the entire state root.

After those checks, the hook copies all 64 sample bytes into its private packet.
It obtains the TID, task incarnation, and CPU revision from the owned CPU state,
and obtains the accounting revision from the accounting owner. It adds the
requested phase and invokes the complete `native_task_cpu_clock_account_v1`
export with disjoint domain, packet, and original 1880-byte workspace views.
Every loan ends before the full 64-bit provider status is returned.

The original transaction validates domain/sample consistency, owner identity,
canonical state, phase transitions, revisions, and checked time arithmetic.
Provider refusal preserves the public 520-byte prefix; private scratch and
packet bytes may change. The hook does not undo a successful HPET hardware
sample when the later accounting transaction refuses.

The caller must still establish the actual current task, exclusive state
lifetime, trusted hardware sample, and truthful requested phase. A byte packet
alone does not authenticate these facts. This version does not add scheduling,
interrupt entry/exit, migration, or concurrent owner access.

## Complete native graph

The builder compiles each complete source twice with the qualified compiler,
compares the resulting objects, applies the existing ordinary native admission
gate, and binds every linked text byte and relocation. The graph contains the
new ordinary hook, the seven unchanged ordinary providers, and the original
privileged HPET producer:

1. `task_hpet_cpu_account_hook_v1.hepta`
2. `task_cpu_clock_account_v1.hepta`
3. `task_cpu_clock_step_v1.hepta`
4. `hpet_clock_domain_v1.hepta`
5. `hpet_epoch_ns_values_v1.hepta`
6. `task_cpu_intervals_v1.hepta`
7. `task_cpu_accounting_publish_v1.hepta`
8. `task_accounting_owner.hepta`
9. `x86_hpet_counter_v1.hepta`

No provider is reduced to a selected function prefix. The controlled accounting
object also retains the complete publisher; its successful post-store return
alone is replaced by `2^32` to check full-status propagation and public rollback.

The fresh build completed with status `BUILT`. Its greatest synchronous native
stack requirement, including the existing threefold capacity multiple and
4096-byte reserve, is **44,848 bytes**. The fixture provides 65,536 bytes with a
512-byte bottom guard. This establishes the fixed synchronous graph bound;
asynchronous stack use remains unqualified.

## Executed host-native evidence

`tests/test_task_hpet_cpu_account_hook_v1.py` loads the linked complete ordinary
eight-object graph and calls the actual native export. It never loads or calls
the privileged HPET provider on the host.

The fresh campaign returned `NATIVE_HOOK_PASS` after **45 native calls**:

- 42 production cases cover valid and invalid full-width phases and versions,
  all three malformed declared extents, owner identity/revision mutations,
  exhaustion, noncanonical states, and valid high-word identities.
- Three calls use the complete controlled publisher and observe its `2^32`
  refusal through the hook without partial public publication.

Each case saves the full 64-bit returned status and complete before/after roots,
checks independent oracle results, preserves the two read roots, and checks
disjoint buffers with 64-byte guards. The harness checks the actual loaded
native text against the linked ELF before calls and again after the campaign.
Saved replay revalidates the journal without new native calls.

Observed hardware samples, privileged host calls, and guest executions are all
**zero** in this host campaign. Its input samples are test data, not a claim of
hardware execution.

## Executed hardware fixture

The assembly fixture initializes the original HPET owner, clock domain, CPU
owner, and accounting owner through their complete native exports. The fixed
current task has TID `37` and incarnation `0x8000000000000005`; the clock
incarnation is `0x8000000000000009`. It maps HPET at `0xfed00000` as a supervisor,
uncacheable, non-executable 4 KiB page and keeps one BSP with interrupts disabled.

All measured execution is CPL0 kernel time. The normal fixture performs seven
kernel transitions, one exit transition, and one refused post-exit transition.
It does not label any kernel execution as USER or IRQ time.

The completed matrix has four images on both PC and Q35. All **eight guest
executions and 126 outer native export returns** were captured and independently
checked, with status `QUALIFIED_HARDWARE_ACCOUNTING`:

| Image on each board | Returns per guest | Observed result |
| --- | ---: | --- |
| Zero counter epoch | 24 | Eight accepted transitions; post-exit transition returns `9` with public state preserved |
| Counter epoch `0x12345678fffffff0` | 24 | Same committed time and revisions, including the counter high word |
| Complete publisher high-word status | 8 | Exact `4294967296` return; CPU/accounting public owners remain at revision `1` |
| HPET device-binding refusal | 7 | Original HPET return `8`; hook is not called; all owners remain unchanged |

Both normal counter epochs on both boards publish `2,782,550` ns of kernel time
and leave CPU/accounting revisions at `9`. USER and IRQ accumulators remain
zero. The final rejected post-exit transaction preserves the public state even
though the earlier hardware sample succeeded. The original HPET period was
`10,000,000` fs in all eight guests. These are results for this fixed QEMU
configuration, not timing measurements from physical hardware.

The runner captured complete owners and private workspace around each call,
counter brackets, page tables, loaded text, control registers, stack guard,
device registers, and QEMU HPET MMIO trace. Its saved oracle checks the original
HPET and accounting semantics independently. Replay passed with process and
target loading disabled: eight recorded guests, 126 recorded returns, and zero
fresh guest/native/process calls. All 15 saved semantic mutation controls were
rejected. They cover initial identities, sample period/counter/count, public CPU
and accounting values, private packet identity, HPET owner, full-width status,
rollback, supervisor mappings, native text, and the bottom stack guard.

The first socket-based attempt stopped before any `cont` command because this
execution environment denied `socket(AF_UNIX)`. Its failed report records zero
completed guests. A separate paused QMP probe exposed an interpreter-selection
mismatch and was correctly refused by the original launcher. Running with the
admitted interpreter on `PATH` then passed the same unmodified gate.

The dedicated runner now uses QEMU's QMP standard-input/output channel through
inherited pipes. It keeps greeting, request IDs, events, error rejection, and
bounded waits; every stdout byte is retained and compared with the complete
received-message journal. The successful campaign was freshly rebuilt to bind
this runner and its updated dedicated observer. The original HPET transport,
hardware oracle, isolation producer, compiler locks, and binding gates were not
modified.

The original qualified QEMU isolation and runtime-binding gates remain required.
If a host cannot supply the expected read-only system path, the caller must
provide it inside a permitted namespace before preparing and running that
unchanged isolation producer. This does not authorize weakening its checks.

## Reproduction

Use the qualified core, disjoint, and kernel compiler profiles and fresh output
directories outside the repository:

```sh
python3 -I -S -B tools/build_hpet_cpu_account_hook_v1.py \
  --output "$BUILD" \
  --core-compiler "$CORE_COMPILER" \
  --disjoint-compiler-dir "$DISJOINT_PROFILE" \
  --kernel-compiler-dir "$KERNEL_PROFILE"

python3 -I -S -B tests/test_task_hpet_cpu_account_hook_v1.py \
  --build-report "$BUILD/report.json" --output "$HOST_RUN"

python3 -I -S -B tests/test_task_hpet_cpu_account_hook_v1.py \
  --verify-only "$HOST_RUN/report.json"

python3 -I -S -B tools/run_hpet_cpu_account_hook_v1.py \
  --build-report "$BUILD/report.json" \
  --qemu "$QUALIFIED_ISOLATED_LAUNCHER" \
  --qemu-binary "$QUALIFIED_QEMU_BINARY" --output "$GUEST_RUN"

python3 -I -S -B tools/run_hpet_cpu_account_hook_v1.py \
  --replay "$GUEST_RUN/report.json"

python3 -I -S -B tools/run_hpet_cpu_account_hook_v1.py \
  --saved-checks "$GUEST_RUN/report.json" --output "$SAVED_CONTROLS"
```

The reports bind exact source snapshots, objects, compiler profiles, tools,
images, and captured artifacts. Retain those artifacts and their qualified
dependencies; a report by itself is insufficient for replay.

Following this fixed hardware campaign, runtime adoption still requires real
current-task ownership and lifecycle integration, truthful CPL3 syscall and IRQ
phase boundaries, migration/concurrency handling where applicable, and the
project's broader Linux acceptance gates.

## Persistence after the local execution

The completed local run produced a 3,921,706-byte checkpoint with SHA-256
`1058f98cfdba7bcd6f29833388f2c6e193eda624fe7838a5630191b92b3db2c8`.
A subsequent executor disconnection prevented its Library upload; that upload
returned an explicit transport error. The observed eight-guest and fifteen-control
results above describe that completed local execution. They do not assert that
its raw memory and protocol captures are available from this commit. The source
changes were separately preserved as Git objects. A fresh hosted execution with
retained raw artifacts was required for a durable independently replayable capsule.
The hosted run below now supplies that separate evidence; the missing local raw
observations were not reconstructed from this summary.

## Complete hosted campaign and mode-preserving checkpoint

[Run 53253762569](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53253762569)
at commit `281ade94d63396980712690ef9f21fe09e7c0272` completed successfully on
the Ubuntu 24.04 runner. It restored and qualified all thirteen original compiler
profiles and the original QEMU runtime, loaded the distribution's unchanged
Bubblewrap AppArmor policy, and retained the original HPET binding gate. Both
required policy profiles remained in enforce mode and all five observed global
restriction values were unchanged, including the enabled unprivileged-userns
restriction.

The original isolation preparation binds 171 complete runtime files. The
unchanged HPET transport reports the 169 files declared inside the runtime
manifest; adding the manifest itself and the original launcher gives the same
complete 171-file inventory. This campaign compares every resulting file
identity with the original isolation report, while retaining the original
fourteen-dependency check. It does not modify the producer, transport, runtime,
compiler hashes, or namespace rules.

| Fresh hosted observation | Result |
| --- | --- |
| Complete original/new HIA objects, freshly compiled and linked | 9 |
| Ordinary host-native hook calls | 45 |
| Actual PC/Q35 guests | 8 |
| Outer native export returns | 126 |
| Saved semantic mutation controls rejected | 15 |
| Saved replay fresh guest/native/process calls | 0 / 0 / 0 |
| Maximum stack requirement with the original threefold margin and reserve | 44,848 bytes |

The final report records `HPET_CPU_ACCOUNTING_CI_PASS`, the guest campaign
records `QUALIFIED_HARDWARE_ACCOUNTING`, and the separate no-execution replay
and saved controls pass. These are fixed CPL0/BSP hardware-producer results:
`user_or_irq_cpu_time_exercised=false`, `default_runtime_integrated=false`,
and whole-Linux acceptance remains `HOLD`.

The complete raw artifact is
[18448590273](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53253762569/artifacts/18448590273),
named `native-hpet-cpu-account-53253762569-1`, with 104,239,126 ZIP bytes and
SHA-256 `fbc834b005ff7da02e8fcf0465f028e23ef38c243cb6ae1f51a64e4dda57a005`.
It includes all restored profiles/runtime files, source snapshots, compiler and
tool identities, complete objects/images, command journals, host calls, guest
memory and QMP/device captures, saved replay, all controls, and every command
receipt from this hosted attempt. This GitHub artifact has a thirty-day retention setting;
the link is not a claim of permanent storage.

Because loose files uploaded by `upload-artifact` lose executable modes, the
same artifact also contains `checkpoint.tar`, its complete member manifest,
a readback receipt, and restoration instructions. The tar is 292,392,960 bytes
with SHA-256 `2a9b43a4c61f31a6eaba8ba4684f7f52781216d235c27e584068b4718d7ed7c4`.
All 4,595 members, including 4,416 files and 99 executable files, were read back
and checked for exact payload hashes, inventory, type, mode, owner/group IDs,
and stored timestamps. A second source inventory confirmed that the payload
had not changed while archiving. The loose raw directory remains a fallback.
Restoring modes does not relocate absolute report paths or qualify different
external host tools.

The preceding [run 53252379577](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53252379577)
at `457995d5e7d738837dab94831f6469a52bb7b642` stopped after the unchanged
HPET gate passed, because the workflow incorrectly expected the transport's
169 manifest payloads to total 171. It ran zero guests. That failed attempt
and its successful mode-preserving archive were retained independently as
[artifact 18447431825](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53252379577/artifacts/18447431825):
99,330,033 ZIP bytes, SHA-256
`620dd9780e4519571bbf3cb81cffdc395696a71ebb82003ab4c21289a67650a9`.
The subsequent workflow change corrects the inventory accounting and adds
explicit full-inventory readback; it does not weaken a gate or turn the
failed attempt into a guest success.
