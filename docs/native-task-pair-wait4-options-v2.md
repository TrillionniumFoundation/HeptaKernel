# Bounded CPL3 wait4 options v2

This additive graph routes actual CPL3 task-pair wait4 through
`native_task_wait4_plan_v2`. The new authority preserves all source bytes of
`task_pair_syscall32_authority.hepta` except its planner import and call name.
Historical sources, contracts, pins, targets and the default runtime remain
unchanged. The exact source transformation is checked before every build.

## Behavior and boundary

For the preinstalled single-thread parent and ordinary SIGCHLD child, all 64
combinations of `0xe000000b` are admitted. WUNTRACED and WCONTINUED do not suppress
a normal terminal event. `__WNOTHREAD` does not change this one-thread parent's
selection. `__WCLONE` without `__WALL` returns -ECHILD and preserves the normal
child and its terminal ledger; `__WALL` overrides that exclusion. WNOHANG keeps
its live-child behavior. The provider still validates complete freshness and
ownership; no result is fabricated around a failed provider.

The path preserves actual SYSCALL capture, protected raw160 frames, authority
validation, unchanged terminal planner/consume/publish providers, four-byte
mapped-page status copy, blocked-parent continuation, PIT switching, CR3
ownership and IRET return. Both slots and memory roots are preinstalled and
retained after termination. This increment does not implement stopped or
continued events, non-SIGCHLD clone children, ptrace, process groups, arbitrary
usercopy, fork/clone, resource reclamation, general scheduling or default Linux
process behavior.

## Qualification

The guest matrix tests all 64 option combinations after the child executes
exit/exit_group, plus eight non-WNOHANG live-child blocking cases. Initial
WNOHANG, final repeated wait, high register bits, any/exact PID, exit status,
register preservation and status bytes are checked. Each clone-only exclusion
is followed by an actual wait4 adding `__WALL`, which must reap the preserved
child. The complete matrix runs on both PC and Q35 with qualified QEMU.

An independent observer compares complete raw frames, authority, planner data,
provider replies, trace slack, both user pages, immutable native/boot text,
page tables, descriptors and architectural state. Only read-only QMP is used,
with memory capture after normal HLT. Exceptions are failures. No deliberate
fault, debugger write, machine-code mutation or host model is used as guest
execution evidence. Provider attribution is from bound control flow, not
independent provider-entry instrumentation.

All three ordinary objects pass the unchanged capacity-24 prelink gate and
complete-text, relocation, metadata and standalone-stack checks. The final
19-object image binds 16 original bootstrap objects and measures boot, syscall,
IRQ and fault paths under the original four-stack budgets and the original
three-times-plus-4096 margin. No historical pin is relaxed.

The Linux comparison executes the existing real raw-syscall oracle with fork
children and WNOWAIT observations on the host. It is not a pinned Linux guest.
Records distinguish real wait4 calls, cleanup waitpid calls and unissued
blocking requests. Cross-comparison binds return class, status-write decision
and normal-exit encoding; the guest's exact PID and exit code are independently
checked against complete observed bytes.

## Commands

Use new output directories for every campaign and retain them on durable
storage. CORE and DISJOINT name already verified original compiler capsules.

```sh
python tests/task_pair_wait4_options_v2_native.py --output NATIVE --core-compiler CORE --disjoint-compiler-dir DISJOINT
python tests/task_pair_wait4_options_v2_build.py --output IMAGES --native-report NATIVE/report.json
python tests/test_task_pair_wait4_options_v2_guest.py --output RUN --image-report IMAGES/report.json --qemu QUALIFIED_QEMU
python tests/test_task_pair_wait4_options_v2_guest.py --replay RUN
```

A filtered run is smoke evidence only. Reports retain false default wait4,
fork, resource-reclamation and general-scheduler qualifications. Saved replay
checks retained bytes without issuing new guests or subject entries.
