# Actual CPL3 task-pair wait4 options v2

The retained campaign is **PASS** for the explicitly bounded, preinstalled
parent/normal-SIGCHLD-child pair. All 64 legal combinations of `0xe000000b`
were issued through actual CPL3 SYSCALL after child exit, and eight additional
live-child blocking cases were observed through wakeup. The complete 72-case
matrix ran on both PC and Q35: **144 guest boots**, **768 actual SYSCALL
entries**, including **464 wait4 syscalls**, and **1,056 native owner entries**.

This completes the actual caller integration for this bounded increment.
Default wait4, fork/clone, general scheduling, resource reclamation and full
Linux acceptance remain unqualified. It does not implement stopped/continued
child events, non-SIGCHLD clone children, ptrace, process groups or arbitrary
usercopy. Two preinstalled resource slots remain retained after termination.

## What changed

`src/task_pair_syscall32_authority_v2.hepta` changes exactly the planner import
and its one call from `native_task_wait4_plan` to `native_task_wait4_plan_v2`.
Every other authority source byte is preserved and checked before building.
The previous planner v2 object and complete terminal owner object are reused
without changes. Historical versions, old pins and the default runtime are
unchanged.

The actual path is SYSCALL capture, protected raw160 frame, HIA authority,
planner v2, original terminal plan/consume/publish providers, fixed mapped-page
four-byte status copy, protected continuation selection and IRET. The fixture
retains actual PIT and CR3 ownership changes and normal HLT completion.

The image builder preserves the complete three-object ordinary graph through
capacity-24 admission and binds all 19 native objects in both ELF encodings.
It checks whole original text with only declared rel32 relocations, all 12 ABI
records, 3,936 metadata bytes, complete boot sections and physical roots.

## Observed results

| Observation | Full matrix |
| --- | ---: |
| Cases / boards / guest boots | 72 / 2 / 144 |
| Native owner entries | 1,056 |
| SYSCALL entries | 768 |
| Actual wait4 / exit / exit_group / yield syscalls | 464 / 216 / 72 / 16 |
| Actual PIT entries | 144 |
| Completed syscall returns | 480 |
| Clone-only normal-child exclusions | 32 |
| Subsequent actual `__WALL` override reaps | 32 |
| Restored blocked parent continuations | 16 |
| Bounded child executions terminated | 144 |
| Complete trace rows | 912 |
| Complete trace bytes compared, including slack | 25,657,344 |
| Complete final authority bytes compared | 184,320 |
| Parent and child page bytes compared | 3,538,944 |
| Fixed mapped-page status copyout bytes | 576 |

The 480 planner imports include 16 wakeup rechecks of a previously blocked
wait. They are not 480 distinct wait4 SYSCALL instructions. Provider counts are
attributed from the complete bound control flow; they are not independent
provider-entry instrumentation.

A separate development smoke boot exercised high-register-bit
`WUNTRACED | WCONTINUED | __WCLONE`, observed -ECHILD, and then reaped through
another actual wait4 adding `__WALL`. It has six syscall entries and seven
trace rows and is not added to the full-matrix totals above. Total retained
guest executions are therefore 145 including that separately labeled smoke.

The independent observer checks every defined saved GPR, FLAGS and RIP, full
before/after authority and parent page, raw planner input, provider plan and
reply, final user pages, immutable loaded code, actual page tables, GDT/TSS/IDT,
TR cache and the actual IRQ event. Only the architecturally undefined logical
AF bit is taken from observation. QMP reads memory after normal HLT. No guest
exceptions, debugger writes, deliberate faults or modified-code execution are
used as successful execution mechanisms.

## Stack and native identities

The original stack rule remains three times measured use plus 4,096 bytes.

| Stack | Maximum measured bytes | Required bytes | Reservation bytes | Minimum margin bytes |
| --- | ---: | ---: | ---: | ---: |
| Boot | 7,536 | 26,704 | 65,536 | 38,832 |
| Fault | 96 | 4,384 | 16,384 | 12,000 |
| Syscall | 18,352 | 59,152 | 262,144 | 202,992 |
| IRQ | 11,328 | 38,080 | 262,144 | 224,064 |

The independent standalone graph requirement is 58,672 bytes under its
unchanged 65,536-byte reservation. Final image graphs are remeasured rather
than using that standalone value as an entry-stack proof.

| Artifact | SHA256 |
| --- | --- |
| New authority source | `14f04e2234bde12208ca9d3fc469fe87f3fb3ccd49459b9d4b14ee9dd7183d0f` |
| New authority object | `e565c0c76593964f7f56af25dfeea8b669a477b6aa1099b5885134f7420c2c88` |
| New authority original text, 55,379 bytes | `407863e9d953794a8cd7c4274988bbe7b190302410fccdbc3541250625bad033` |
| Preserved planner v2 object | `78643c66925f886ffaf167c9b118ed3940b98a20c7edcd8d285d0489bbd9629b` |
| Preserved terminal owner object | `dbbb8256df53978a8441a05b6fbc0699e6124ec41ec6467de9023ae6961c6ffb` |

## Linux comparison

The retained real Linux oracle ran on x86-64 Linux `7.0.0-38-generic` on ai395.
It performed 576 forks, 576 actual raw wait4 calls, 384 waitid WNOWAIT
observations and 384 cleanup waitpid calls. No unissued live blocking request
is counted as a Linux call. This is a host Linux comparison, not a pinned Linux
guest comparison.

304 observed guest outcomes are compared with the appropriate issued Linux
records, using 132 distinct Linux records across those comparisons. The checks
compare return class, status-write decision and normal-exit status encoding.
Host PIDs and exit codes differ from the fixture; the complete guest byte
oracle separately checks its exact fixed PID and configured exit code.

## Complete QEMU identity before and after the campaign

The per-attempt guest driver stores the wrapper identity. Its companion
closure evidence binds the actual binary and all runtime files:

- `qemu-before-report.json` is the unmodified complete original restoration
  report, created before the campaign, with SHA256
  `fd7e105177525df7dc6fae5c29affc9ab6aca7bf2c9efa9c043fdba3c74e2191`.
- `qemu-after-verify.stdout`, `.stderr`, `.command.json` and
  `qemu-after-verify.json` retain the complete original verifier result after
  the full campaign. It returned `QUALIFIED_RUNTIME_READBACK_PASS`, reread all
  171 runtime files totaling 86,022,181 bytes, and revalidated 1,504 source
  archive members. It launched zero new QEMU, guest or HIA compiler processes.
- `qemu-closure.json` joins these identities with the original restore job and
  full-campaign job. The original restoration report and runtime were not
  modified.

The actual QEMU binary SHA256 is
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`;
the wrapper SHA256 is
`ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6`;
and the runtime manifest SHA256 is
`05fa6f0487ada1243c86ec37d84eba601d4e703228053250ebc7f22fdfa98a24`.
The exact full original verifier was invoked with `python3 -I -S -B` and
`--verify-only`; its code identity is retained by the before/after reports.

## Archive integrity and saved replay are separate checks

The two ordered `raw-evidence.tar.xz.part-*` files reconstruct a 4,159,272-byte
XZ archive with SHA256
`0ada1d83fbb30a8df754e770adf9286b4188215db77b83aee67a00a03499727d`.
Each volume is at most 2 MiB. `volumes.json` records both individual hashes,
lengths and offsets. The archive contains 5,931 payload files totaling
701,121,269 bytes plus its additional payload manifest. It retains all source
snapshots, native objects and admission files, all images and stack proofs,
raw QMP/CPU/IRQ/kernel/user evidence, Linux observations, models and receipts.

`archive.json` records complete archive **byte and mode readback**. The
companion QEMU closure files in this validation directory were captured after
that archive was made and are delivered alongside it. Reassembly was reread
and compared with the complete archive hash after transfer.

`replay.json` records a separate full semantic saved replay: PASS, with 1,056
original owner entries reviewed and zero new owner entries or guest boots.
**That replay read the original absolute source, image, attempt and readonly
tool paths on ai395. It was not a replay from an independently extracted
archive. No portable, standalone-directory replay is claimed.**

The retained original campaign is at
`/home/qq/heptakernel-pair-options-v2-20261230`. Its strict saved replay is:

```sh
cd /home/qq/heptakernel-pair-options-v2-20261230/source
python3 -I -S -B tests/test_task_pair_wait4_options_v2_guest.py --replay /home/qq/heptakernel-pair-options-v2-20261230/run-r1
```

Reassembly and the following checksum check validate archive bytes, not new
execution or an independent semantic replay:

```sh
cat raw-evidence.tar.xz.part-000 raw-evidence.tar.xz.part-001 > /tmp/task-pair-wait4-options-v2-evidence.tar.xz
sha256sum /tmp/task-pair-wait4-options-v2-evidence.tar.xz
```

## Repository entry for a fresh complete campaign

The root integration adds `test-task-pair-wait4-options-v2`. It invokes the
same native builder, full 72-image builder and unfiltered 144-guest driver.
Use a new output directory and the already qualified read-only capsules:

```sh
make test-task-pair-wait4-options-v2 \
  HIA_TASK_PAIR_WAIT4_V2_CORE_COMPILER=/home/qq/heptakernel-3b2c594b33d8-runtime104-20261230/baseline102/toolchains/profiles/core/native-compiler-rebuilt-2 \
  HIA_TASK_PAIR_WAIT4_V2_DISJOINT_COMPILER_DIR=/home/qq/heptakernel-3b2c594b33d8-runtime104-20261230/baseline102/toolchains/profiles/disjoint \
  HIA_TASK_PAIR_WAIT4_V2_OUTPUT=/home/qq/heptakernel-pair-options-v2-new-campaign \
  QEMU=/home/qq/heptakernel-3b2c594b33d8-qemu-20261230/runtime/run-qemu
make replay-task-pair-wait4-options-v2 \
  HIA_TASK_PAIR_WAIT4_V2_OUTPUT=/home/qq/heptakernel-pair-options-v2-new-campaign
```

This entry was added after the retained direct-CLI campaign; a Make dry run or
source import check is not counted as another execution. The twelve delivered
implementation/test source files remain the exact frozen bytes tested here.

The local executor lost `/tmp` during early preparation. No new task-pair guest
had run at that point. Sources were reconstructed in persistent workspace, and
all retained qualification above was freshly executed in the independent,
durable ai395 directory. Previous versions and the earlier standalone planner
v2 delivery were not changed by this increment.
