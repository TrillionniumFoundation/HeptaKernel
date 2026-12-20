# Native getrusage through the existing owned-page transport

`native_task_getrusage_owned_copyout` composes the unchanged getrusage values
provider, disk-init owner planner and privileged copy terminal. It stages all
144 rusage bytes, plans the original destination and retains the existing
fixed-size fstat output policy. This additive component does not route the
default syscall, acquire live accounting or qualify a guest.

The released User-view contract4 export takes six machine argument words:
`(readbuf288 request, readbuf65600 owners, mutbuf4640 work) -> u64`.
Request words are version1@0, raw who@8, original destination@16 and the three
SELF/CHILDREN/THREAD raw88 records at24/112/200. Only the selected record is
validated, through the original low32 selector rule.

| Work offset | Bytes | Purpose |
|---:|---:|---|
| 0 | 288 | Original values-step workspace |
| 288 | 4096 | Stage; only its first144 bytes change |
| 4384 | 64 | Original planner request |
| 4448 | 192 | Original plan |

All roots are stable resident ordinary allocations. Owners is the exact
existing context, aligned4096; work is aligned8, giving aligned8 plan and
aligned4 stage. The original physical ownership/CR3/identity-mapping/IF/DF
requirements remain. The request's backing must also be physically disjoint
from every destination page: that root is not passed to the terminal, so
wrapper-root disjointness alone cannot establish this requirement.

Shape/version refusal returns full64 `-22` and preserves all roots. Nonzero
values-provider status is forwarded full64 before owner/address planning.
Success stages144 bytes, preserving3952 stage bytes, and writes exactly
`HKUCQ001,1,1,original_destination,144,0,0,0` into the planner request.
Known planner `-22/-5/-14` statuses are forwarded; other nonzero statuses become
`-5`. The original terminal must return its exact planned prefix, at most144:
144 returns0, 0–143 returns`-14`, and any terminal error/mismatch returns`-5`.
Private work can change on late refusal. Partial output is retained; no rollback,
atomic publication or general Linux fault-recovery behavior is claimed.

The production graph has six complete objects: the new contract4 caller,
ordinary values-step/rusage/planner/ownership objects, and the original raw
privileged terminal. Unchanged gate24 admits only the four-object ordinary
graph (eight ABI records, six exports, two relocations,2688 metadata bytes).
The caller separately has four contract4 records and three relocations. Mixed
boundaries retain their original metadata and structural observers; there is no
new general mixed-profile native gate or conversion to ordinary metadata.

## Explicit syscall-stack reference scope

The standalone 65,536-byte profile remains **HOLD**. Its retained six-object
build failed with 72,880 required bytes under the original capacity rule
`3 * (reachable stack bytes + 8) + 4096`. A separate minimal three-root
forwarding probe, containing only a call to the unchanged planner, required
67,504 bytes. The original planner alone required 65,104 bytes. These failed
standalone results are preserved; the later build does not relabel them PASS.

The separate profile
`heptakernel.owned-syscall-transport-component-stack.v1` binds the unchanged
`arch/x86_64/disk_init_boot.S` declaration
`syscall_stack: .skip 262144` and the unchanged
`compatibility/disk-init-boot-stack-abi.json` policy. The ABI records complete
source and policy identities, the exact declaration and its digest. Analysis
retains the original three-times capacity multiple and 4,096-byte reserve,
and compares this component's complete export graphs against that existing
262,144-byte reservation. Compiler output, stack checker and gate24 remain
unchanged. The ordinary gate's own 65,536-byte workspace is also unchanged.

This profile establishes only whether the separately linked component graph
can fit within the source-declared reservation. It does not bind a runtime
image, include the actual syscall caller or interrupt nesting, establish stack
ownership, or qualify the complete runtime stack. Production and host-double
reports explicitly retain `standalone_65536_status: HOLD`,
`integrated_caller_stack_proved: false` and no real production-copy credit.

## Ordinary host evidence and remaining integration

The real terminal is compiled and inspected only. Ordinary host checks execute
the exact caller and real ordinary providers with a clearly labeled terminal
double; simulated destination writes earn no physical/privileged/guest credit.
Production and host-double artifacts remain separate. Source closure and
tool/object gates run before and after the campaign; per-entry checks use a
frozen source manifest rather than repeating recursive import discovery.

Run `python3 -I -S -B tools/author_task_getrusage_owned_copyout.py --check` for
deterministic source/ABI reproduction. Fresh builds retain both empty-PATH
compile outputs, full sources, original gate artifacts and all linked-text
bindings. Saved readback adds no native calls. Default integration still needs
real current-task accounting, frame routing, whole-image ownership/stack proofs
and guests. Timer ticks and lifecycle ledgers cannot replace those accounting
sources. Full Linux acceptance remains **HOLD**.
