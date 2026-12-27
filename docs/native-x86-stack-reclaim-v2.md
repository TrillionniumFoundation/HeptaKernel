# Native old-stack reclamation v2

## Result and boundary

**PASS for a bounded, closed caller:** execution runs on four claimed pages in
the existing native owner pool, retires those pages, and calls the unchanged
native `hia_restore_frame`. The nonreturning restore transfers execution to a
physically separate permanent control stack. Only after admitting the actual
incoming register state does the native v1 recycler scrub the old stack pages,
advance their generation, and make them available for actual reuse.

The accepted campaign contains **16 actual HIA compiler executions and eight
actual QEMU boots**. The native case passes on PC and Q35. Each of three
negative controls is detected on both machines. Each positive boot makes
52 native owner calls, reuses all four old stack pages, then scrubs and releases
those same pages a second time. A separate saved-report replay adds zero boots.
All 25 isolated admission, report, transcript and retained-physical-evidence
test methods pass locally and on the execution host, with no skips.

This fixture composes the existing [v1 native page recycler](native-x86-page-recycle-v1.md)
with the qualified restore provider used by [terminal restore v5](native-x86-owner-terminal-restore-v5.md).
Both native sources remain unchanged. It does **not** change the original v5
task stacks or adopt reclamation in the production runtime. General SMP grace
periods and full Linux acceptance remain **HOLD**.

## Sources and execution attribution

| File | Responsibility |
| --- | --- |
| [`src/x86_native_page_recycle_v1.hepta`](../src/x86_native_page_recycle_v1.hepta) | Unchanged native claim, retirement, quarantined scrub and next-generation publication |
| [`src/x86_native_kernel_frame.hepta`](../src/x86_native_kernel_frame.hepta) | Unchanged native terminal restore, including the full register bank and `IRETQ` |
| [`tests/fixtures/x86_native_stack_reclaim_v2.S`](../tests/fixtures/x86_native_stack_reclaim_v2.S) | Independent assembly boot transport, closed caller, admission checks, reuse writes and observations |
| [`tests/fixtures/x86_native_stack_reclaim_v2.ld`](../tests/fixtures/x86_native_stack_reclaim_v2.ld) | Separate physical placement of the page arena, control stack, frame and observations |
| [`tests/negative/x86_native_restore_return_v2.hepta`](../tests/negative/x86_native_restore_return_v2.hepta) | Actual compiled returning-provider negative control |
| [`tests/test_x86_native_stack_reclaim_qemu_v2.py`](../tests/test_x86_native_stack_reclaim_qemu_v2.py) | Compiler admission, complete provider binding, actual guests, raw QMP capture and saved replay |
| [`tests/test_x86_native_stack_reclaim_v2.py`](../tests/test_x86_native_stack_reclaim_v2.py) | Independent instruction and evidence corruption controls; no guest execution credit |

The initial boot transition uses an assembly `LEA` into `RSP` followed by a
`JMP` to the task entry. It has no cross-stack `CALL` and no retained task-resume
frame. This transport, the decision to reclaim, and observer code are not
credited as HIA implementation. The claim/retire/scrub state transitions and
the terminal register/stack transfer execute the native HIA providers.

The provider binding covers the **complete** compiler-produced `.text`,
including private implementation and public wrapper. Renaming the public
symbol and adding a private-return observation symbol must preserve every text
byte. Linking and ELF32 conversion must preserve those complete bytes.

| Provider | Complete text bytes | SHA-256 |
| --- | ---: | --- |
| Frozen v1 recycler | 6,636 | `ddbe56f128f464b5646db1610afe202a4be1573e67d988a20bf144551e8b2e13` |
| Qualified restore | 300 | `cff46eafd3a1e9fe2da10036041e67ab41f15fca0c4fce0a27b5e24d9e2b07b8` |

The pinned compiler emits each provider twice per case with `PATH` empty; the
two complete ELF objects must match. Replayed objects must be relocatable
x86-64 ELF, export only `f0`, have no relocation sections containing entries,
and have no additional allocated state. The accepted compiler executable is
`b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`.
The saved executable receipt must also identify `compiler-rebuilt-2` inside
the independently validated compiler directory. A different executable, or
an identical-byte copy in another role, cannot replace that receipt.

Saved verification also assembles the frozen observer source with the recorded
`cc`, links it with the admitted complete native provider objects using the
recorded `ld`, and converts the result with the recorded `objcopy`. The
reconstructed observer object, complete ELF64 guest and complete ELF32 boot
image must each match their retained bytes. This happens once per case:
**four ordinary `cc` invocations, four `ld` invocations and four `objcopy`
invocations per full saved verification**. The producer's final verification
and the separate verification process each perform that work. These are
ordinary assembly/link/conversion operations; each saved verification adds
zero HIA-provider compiler executions and zero guest boots.

The verifier binds the shared campaign root, per-case observer/image paths,
provider source/input/link objects and compilation outputs, and each machine's
logs, QMP journal and physical dumps to their actual roles. Fresh identities
on redirected logs or substituted objects do not make those roles valid.

## Actual old-stack lifecycle

The owner ledger is still at `FS_BASE + 3584`, and the 64-page physical pool
starts at `FS_BASE + 45056`. Four consecutive aligned pages at the beginning of
that pool form the 16 KiB task stack. The remaining 60 pages are initialized to
a distinct pattern and must remain unchanged. The control stack is a separate
64 KiB region in static fixture BSS, beyond the complete page pool, with
guards on both sides. Frame and observation storage are outside the reclaimable
stack.

| Phase | Active stack | Four old-page ledger words | Physical observation |
| --- | --- | --- | --- |
| Boot initialization | Permanent control stack | Free generation 5: `5120` | Entire pool initialized |
| Native claim | Permanent control stack | Owned generation 5: `5121` | All four native claims succeed |
| Task retirement | Actual four-page task stack | Retired generation 5: `5633` | Actual task `RSP` captured; all four native retirements succeed |
| Native terminal restore | Permanent control stack | Still `5633` | Incoming register bank and actual `RSP` admitted before stack use |
| First native recycle | Permanent control stack | Free generation 6: `6144` | All 16 KiB independently checked zero |
| Actual new-owner reuse | Permanent control stack | Owned generation 6: `6145` | All 16 KiB written with `0xdeadbeefcafebabe`, checked and copied into permanent observation storage |
| Second native retirement/recycle | Permanent control stack | Free generation 7: `7168` | All 16 KiB checked zero again; retained dump confirms final state |

Retirement prevents new claims while the task completes its last instructions.
It does not itself imply that the current stack is safe to scrub. This closed
fixture has no concurrent reclaimer: the first recycle call occurs only after
the native terminal transfer and independent control-entry admission.

The task deliberately places old-stack addresses in `RBP` and `R12`. Its
permanent restore frame replaces all 15 general registers with known values
outside the old stack, including `RBP = 0`. The complete 160-byte frame also
contains the control entry, kernel selectors, `RFLAGS = 2`, and the permanent
control-stack top.

### Admission before stack use

The first control-entry instructions are 16 RIP-relative stores: all 15
incoming general registers followed by actual `RSP`. No incoming register is
clobbered before its capture. The next instructions compare `RSP` with the
exact separate control-stack top and branch to a stack-free refusal path on a
mismatch. The remaining admission checks validate the captured register bank
and selectors. The first admitted stack operation is the explicit `PUSHFQ`
used to observe flags.

The runner binds the exact capture instruction encodings and destinations.
It disassembles the complete 490-byte pre-admission region and rejects stack
memory access, changes to `RSP`/`RBP`, calls, returns, pushes and pops. It also
binds the first `RSP` comparison and refusal destination. Assembled negative
unit fixtures exercise wrong register width, wrong capture register,
premature stack access, premature calls, wrong admission target and wrong
refusal branch.

### Old return records and reachability

The terminal caller directly calls the unchanged public restore wrapper. With
the old stack top denoted by `S`, the outer return word is at `S - 8`. The
wrapper has an 80-byte frame, so the private-call return word is at `S - 104`.
The runner derives that private slot from the admitted native wrapper and
binds the linked private-return symbol to its actual machine-code offset.

After control-stack admission, the observer reads both old return words as
data and compares them with the exact outer and private return sites. There
is no return path from the qualified terminal restore, no saved resumable
frame for this task, and no scheduler or interrupt resume root in this closed
caller. The original return words are therefore inert data before recycling;
the complete four-page scrub subsequently removes them. A returning native
provider reaches a dedicated unexpected-return handler and is refused before
any recycle call.

The old physical mapping remains available to the recycler and independent
observer. Static address labels and recorded address values remain data;
they are not registered execution contexts. This is a bounded control-flow
reachability result, not a proof that all possible virtual aliases or arbitrary
stale pointers in a general kernel have been removed.

The 52 native calls per positive boot are four initial claims, four retirements,
four recycles, four new-generation claims, 12 stale-generation refusals, four
retirements, four recycles, 12 more stale-generation refusals, and four refusals
to recycle already-free generation-7 pages. The reused pattern is checked
after the stale operations, so those refusals must preserve the new owner's
physical contents.

## Actual negative controls

| Case | Changed input | PC / Q35 observation | Refusal boundary |
| --- | --- | --- | --- |
| `native` | No mutation | `THP` / `THP` | Four pages reused and released again |
| `returning-restore` | A separate HIA provider returns normally | `TUF` / `TUF` | Unexpected old continuation; eight owner calls, no handoff admission, no recycle |
| `old-stack-target` | Actual restore-frame `RSP` targets the old task stack | `TAF` / `TAF` | First control-entry `RSP` check; no stack use there and no recycle |
| `old-generation` | Native recycler publishes the previous generation | `THGF` / `THGF` | First page's wrong ledger generation; nine owner calls, no successful page-reuse credit |

The negative providers and frame are actually compiled or linked and booted.
They are not mocked native success results. Each negative guest retains its
physical ownership state and refusal counters. A negative control's `PASS`
means that its defect was detected; it contributes no successful old-page
reuse credit.

## Retained observations and replay

Each guest ends in the fixture's `CLI`/`HLT` loop. The runner stops the VM over
QMP, records the CPU state, checks paused status, saves physical image and BSS
ranges, and quits. It retains every exact QMP send/receive line, including
request IDs, replies and events. Replay rejects missing, repeated, overlapping
or out-of-order responses and binds CPU/status text and both dump requests to
those raw records. Capabilities, continue, stop, both physical saves and quit
must each have the exact empty-object acknowledgement; arbitrary return
payloads are refused even when the wire file identity is recomputed.
Request and response IDs must be integers, so JSON booleans cannot alias
numeric IDs during comparison.

For each guest, `image.bin` retains 12,288 bytes beginning at physical
`0x100000`; replay compares every allocated non-BSS ELF section with the
loaded bytes. This includes both complete native providers, the complete
restore frame and observer code. `bss.bin` retains 405,776 bytes, including the
page tables, all 64 page-owner entries, all 64 physical pages, both stacks,
guards, register observations, counters and reuse snapshot. The GDT access
bits are initially set so descriptor loads do not change the retained image.

Independent physical checks cover the full four-page zero range, full reuse
snapshot, every unrelated pool byte and ledger entry, control guards, actual
old and new stack observations, register replacement, native call counts,
refusal state and final generation. CPU checks bind the final kernel
selectors, page-table root, paging controls, disabled IF/DF, stack and terminal
loop PC.

The isolated evidence tests deliberately recompute an altered dump's local
identity before replay. They still reject residual return data, stale
generations, old-stack register roots, partial reuse, unrelated-page and ledger
damage, guard damage, and changed loaded provider/frame bytes. These are
semantic refusals rather than digest-mismatch-only tests.

The [checked-in evidence directory](../validation/native-stack-reclaim-v2-20261226/README.md)
contains the plain report and a 162-member archive with source, two compilations
per provider, linked objects and images, raw QMP transcripts, physical dumps,
per-machine receipts, unit/replay logs and an exact member manifest. The final
native ELF32 image is 17,572 bytes with SHA-256
`5b1a6d87c0bdb163079854649147bf144a661ffc0a35d64921e713bed026311b`.

Two earlier attempts remain recorded as **FAIL**. The first rejected objdump's
`cmpq` spelling before any boot; the second reached `THP` but rejected the CPU's
GDT accessed-bit update. Their reports and exact counts are included under
`diagnostics/`. They are not counted in the accepted eight-boot campaign.

The preceding r3 and r4 campaigns remain immutable with their original `PASS`
reports. Review exposed permissive QMP acknowledgement and compiler-role
checks in r3, then an underbound observer object/source/link relationship in
r4. The accepted r5 campaign reran all 16 HIA compiler executions and eight
boots with these checks and the remaining artifact-role checks fixed. Its
archive preserves both earlier reports, original verifiers and precise review
records without rewriting that history. The negative tests cover 36 invalid
command acknowledgements, substituted compiler/observer identities, rehashed
complete-code corruption and redirected artifact roles.

## Reproduction

Local archive and instruction/evidence controls:

```sh
python3 -I -S -B tests/test_x86_native_stack_reclaim_v2.py
```

A fresh native campaign requires the qualified compiler directory and captured
QEMU runtime used by the report:

```sh
python3 -I -S -B tests/test_x86_native_stack_reclaim_qemu_v2.py \
  --compiler-dir /path/to/kernel-compiler \
  --qemu-runtime /path/to/qualified-qemu/runtime \
  --output /path/to/new-stack-v2-output
```

The output directory must not already exist. Each compiler attempt and guest
launch is counted when its process is created. Attempt diagnostics survive
failure. Any final replay failure persists aggregate `FAIL`; a stale `PASS`
report is not left behind.

The complete saved-report replay verifies source, compiler qualification,
captured QEMU member identities, recorded absolute binutils identities, native
objects, reconstructed complete observer/images and all physical observations.
It executes the four ordinary assembly/link/conversion checks described above
and requires the retained execution paths and tools:

```sh
python3 -I -S -B tests/test_x86_native_stack_reclaim_qemu_v2.py \
  --verify-report /path/to/retained/build/report.json
```

The archive-backed isolated tests run locally without QEMU or the HIA compiler.
They do not substitute for that complete host-bound saved-report replay and
earn no new native execution credit. The QEMU capsule is a captured,
package-owned runtime whose members and pinned executable are checked; it is
not described as a newly signed qualification.

## Remaining prerequisites

The explicit fixture premises are one BSP, IF=0, masked PIC, no DMA/NMI,
no scheduler/IRQ resume roots for the task, and a permanent disjoint control
stack. Under these premises, v2 closes the constructed task's actual
restore-to-old-stack-reuse boundary.

Production adoption still needs task-stack allocation from the owner pool,
complete accounting and removal of scheduler, interrupt, exception and other
resume roots, a sound concurrent quiescence protocol, alias/lifetime handling,
failure recovery, and integration with real allocation users. General SMP,
NMI/IST, DMA ownership and the permanently retained original v5 task stacks
remain outside this fixture. The old executable identity mappings are not
unmapped here. No Linux userspace, syscall or broad subsystem coverage is
claimed by these results.
