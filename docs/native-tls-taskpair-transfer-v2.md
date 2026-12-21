# Retained-pair TLS transfer protocol v2

## Current qualification

This is a separately versioned **ordinary HIA state machine** for retaining and
restoring two tasks' nonzero FS / user-GS state. It is an implemented prerequisite
for a protected two-task switch. The original zero-TLS default-task authority,
task-pair authority, TLS owner, and their tests remain byte-for-byte unchanged.

The current batch compiled the source twice with the qualified native disjoint
compiler, admitted the complete object with the unchanged mixed TLS gate,
executed all seven ordinary exports through a normal host shared library, and
independently replayed every saved byte record. It does not execute privileged
instructions on the host and does not claim any actual two-task switch.

| Observed item | Result |
| --- | --- |
| Ordinary graph | 1 object, 7 ABI records, 0 external calls |
| Original gate capacities | 24 objects and 1,024 ABI records, separately |
| Native compilation | Two complete byte-identical objects, empty PATH |
| Fixed component stack policy | 36,256 required bytes within 65,536 bytes |
| Ordinary subject calls | 1,858 |
| Accepted synthetic data controls | 146 |
| Refused synthetic data controls | 1,712 |
| Same-allocation subject calls | 96 |
| Complete owner word-drift controls | 1,120 |
| FAILED-state reentry refusals | 90 |
| Controls ending FAILED with possible partial writes | 948 |
| Full backing bytes compared | 12,188,480 |
| Full guard bytes compared | 1,189,120 |
| Saved records independently replayed | 1,858 |
| Synthetic completed activations | 16 |
| Privileged host calls / actual task switches / new guest boots | 0 / 0 / 0 |

The stack policy retains the original three-times measured call requirement plus
4,096 reserve bytes. No instruction decoder, admission policy, compiler lock, or
stack limit was weakened. The capacity fields come directly from
[the unchanged TLS gate lock](../compatibility/hia-tls-prelink-lock.json).

The complete records, native objects, linked ELF, host shared ELF, independent
oracle, source closure, compiler identities, commands, and archive-member reread
are under
[the qualification capsule](../validation/tls-taskpair-transfer-v2-20261221/README.md).
Historical failed development attempts are retained separately and are not
counted as passing subject executions.

Whole-Linux acceptance remains **HOLD**. This component neither changes the
default production image nor supplies SMP, migration, asynchronous task switching,
allocation, a complete Linux syscall surface, or a complete kernel rewrite.

## Why a separate version is needed

The retained default-task capture previously requires user FS, inactive user GS,
and both selectors to be zero. Its original source and checks still enforce that
scope. The single-task TLS SET path can update its own original owner record and
generation, but it cannot restore another task by pretending the incoming cache
matches the outgoing hardware.

The new protocol freezes both complete original 1,280-byte owner/frame work roots.
It checks each task identity, incarnation, CPU, ownership epoch, generation,
active kernel-GS descriptor, settled phase, last status, cache, and original
frame-tail state. It binds the outgoing cache to a separately supplied entry
witness and later requires a fresh original hardware snapshot to agree.

Restoring cached bases is not another Linux SET operation. Neither task's original
owner root is writable through these exports. Task generations, incarnations,
epochs, and cached bases remain unchanged by restoration. A separate nonwrapping
transfer serial advances only after both SET receipts and the destination
activation witness have passed.

The prior real single-task CPL3 capture remains independently qualified at commit
[1b1ba0f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1b1ba0f2244d6df82d76d0d79fd7b4fa301468d5).
GitHub Actions
[run 50864010256](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50864010256),
job 156997884934, completed successfully, including its actual CPL3 capture step
and complete reread step. That is evidence for the published single-task path;
none of those boots are counted again as v2 two-task qualification.

## ABI and protected-origin obligation

[The authored ABI](../compatibility/tls-taskpair-transfer-v2-abi.json) and
[HIA source](../src/tls_taskpair_transfer_v2.hepta) define seven exports:

| Export suffix | Inputs | Required phase | Successful result |
| --- | --- | --- | --- |
| initialize_v2 | config read-only, state mutable | Entire state zero | ACTIVE, task 0, transfer serial 1 |
| observe_v2 | entry witness read-only, state mutable | ACTIVE | CAPTURED |
| prepare_v2 | outgoing and incoming roots read-only, state mutable | CAPTURED | PREPARED, both roots frozen |
| snapshot_ready_v2 | Same roots | PREPARED | SNAPSHOT_READY |
| fs_finish_v2 | Same roots | SNAPSHOT_READY | FS_APPLIED |
| gs_finish_v2 | Same roots | FS_APPLIED | TLS_READY_AWAITING_CR3 |
| activate_v2 | Incoming root and activation witness read-only, state mutable | TLS_READY_AWAITING_CR3 | ACTIVE on destination task |

Every full export name starts with **native_tls_taskpair_**. Root lengths are
128 bytes for configuration, 128 bytes for the witness, 1,280 bytes per original
owner/frame work root, and 3,584 bytes for transfer state. Invalid shapes return
the full u64 representation of -EINVAL without changing any root.

Configuration carries both retained task identities/incarnations/epochs, distinct
CR3 roots, active kernel GS, syscall/IRQ/fault stack tops, and the TSS selector.
The witness carries actual CR3, active kernel GS, FS, inactive user GS, selectors,
kernel flags, TSS RSP0/IST1, TR, raw-frame and callback-stack locations, the
default-authority capture serial, and logical selected slot.

These are ordinary data inputs. An accepted caller-created configuration or
witness does not authenticate a task, privilege level, CR3, MSR, or physical page.
A subsequent protected image must establish the immutable configuration, complete
alias/page permissions, CR0.WP, root ownership, actual capture origin, and the
single-CPU exclusion boundary. This batch does not provide that origin proof.

The current selector scope is zero for FS and GS selectors, while their bases may
be nonzero and below the existing Linux-compatible address limit. This retains
the exact distinction between selectors and bases.

## Ordered writes and refusal boundary

The state machine requires this sequence:

1. Observe a strictly newer authority capture serial and the current configured
   root/descriptor/stacks.
2. Validate and freeze both complete settled task roots. Pending, failed, stale,
   malformed, or generation-inconsistent owners refuse preparation.
3. Compare a fresh original snapshot with the observed outgoing cache and bind
   the full current snapshot return.
4. Apply the original typed SET_FS terminal, then bind its current full u64 return
   and all 16 receipt words.
5. Apply the original typed SET_GS terminal, then bind its current full u64 return
   and all 16 receipt words.
6. Await installation of the destination CR3 by a qualified transport. No success
   from the GS receipt gate alone authorizes task activation or user return.
7. Check the actual destination root, TLS bases, active kernel-GS descriptor,
   stack/TR witness, unchanged incoming owner, logical slot, and same captured
   authority serial. Only this step advances the transfer serial and publishes
   ACTIVE for the destination.

Both receipts bind the original option and MSR, requested base, all before/after
base and selector words, active kernel GS before/after, phase, version, and status.
A surviving old APPLIED receipt cannot authorize a nonzero current return. The
host controls explicitly include returns whose low 32 bits are zero and high
32 bits are nonzero.

The two architectural writes are not atomic as a pair. After any attempted SET
whose result, receipt, or frozen-root consistency is uncertain, the state becomes
FAILED and conservatively records that a partial write may have occurred. It
does not rewrite either task's cache to disguise the discrepancy. FAILED refuses
subsequent observation, preparation, finish, and activation calls.

Snapshot failure is recorded separately with no SET write yet attempted.
Pre-attempt shape, phase, ownership, and hardware-data refusals do not grant any
return permission. There is no retry, rollback, owner reset, or automatic recovery
API in this version. A recovery mechanism requires its own hardware-state proof.

The intended subsequent integration is a cooperative retained pair on one CPU.
Maskable interrupts must remain excluded across restore/CR3/activation. NMI,
machine-check, nested exception, preemption, task reuse, and migration behavior
remain explicit external boundaries until separately implemented and qualified.

## Reproduction

Use the existing exact qualified producers. The builder checks the original core
lock and the full disjoint compiler qualification before compiling.

~~~sh
python3 -I -S -B tools/author_tls_taskpair_transfer_v2.py --check
python3 -I -S -B tests/tls_taskpair_transfer_v2_build_support.py \
  --core-compiler /absolute/qualified/core-compiler/native-compiler \
  --disjoint-compiler-dir /absolute/qualified/disjoint-compiler \
  --output /absolute/new/transfer-native
python3 -I -S -B tests/test_tls_taskpair_transfer_v2_host.py \
  --native-report /absolute/new/transfer-native/report.json \
  --output /absolute/new/transfer-host
python3 -I -S -B tests/tls_taskpair_transfer_v2_build_support.py \
  --verify /absolute/new/transfer-native/report.json
python3 -I -S -B tests/test_tls_taskpair_transfer_v2_host.py \
  --verify /absolute/new/transfer-host/report.json
~~~

The final two commands perform saved verification and record replay. They do not
invoke the subject functions again. Host receipt/witness injections are explicitly
recorded synthetic fixtures, not privileged provider executions. All native text,
metadata, guards, spare backing bytes, read-only roots, full returns, and saved
input/output records are checked.
