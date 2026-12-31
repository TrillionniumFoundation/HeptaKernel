# Brk preparation to the selected runtime

This map binds the existing sources at
`c00202925f89aa977697f3b6fe039ef58b37a809` and identifies the next caller seam
for `native_disk_init_brk_prepare_v1`. It is a source review, not a new
transaction or guest execution receipt. Syscall 12 and whole-Linux acceptance
remain unqualified by the preparation component.

## Selected runtime boundary

`tools/build_disk_init_user_entry_runtime_v1.py` composes runtime105 by retaining
the complete 104 predecessor objects and adding initial user-entry publication.
The default adoption is recorded in
[runtime105-restored-default-adoption-v1.md](runtime105-restored-default-adoption-v1.md).
That existing execution receipt covers 24 guests and 696 syscall entries and
returns; it does not exercise this new brk path.

The retained `src/disk_init_vm_frame.hepta` routes only low32 syscall numbers
9, 10 and 11 into its VM path. Number 12 follows the ordinary VFS delegation.
The VM path first checks process32 at context offsets 79280 through 79311,
captures the raw 160-byte frame through the existing adapter, writes the normalized
request at 384, and calls `native_disk_init_anon_syscall` with pool 12288,
claim 12288 and context 40960. Adding a number comparison alone would leave the
owner version, physical publisher and usercopy contracts inconsistent.

## Existing physical components

The repository already contains an inactive connected candidate:

| Source | Existing responsibility |
| --- | --- |
| `src/disk_init_shared_vm_coordinator.hepta` | Initialize the shared owner; retain anonymous transactions; coordinate brk planning, staging, allocation/release, shadowing, publication and commit |
| `src/disk_init_brk_publish.hepta` | Validate the complete heap snapshot and actual PT0, change only the admitted heap span, reload the same CR3 |
| `src/disk_init_arena_anon_zero.hepta` | Original privileged physical zero owner |
| `src/disk_init_shared_usercopy_plan.hepta` | Produce HKUCP002 plans from both ownership books and the global mapping epoch |
| `src/disk_init_shared_usercopy_transfer.hepta` | Revalidate the v2 plan, selected ownership and actual page-table leaves before transfer |

The shared coordinator's source SHA-256 is
`34374d2c10796fd8090998484b062b99cdb248922be7c58d4558a8c0da7e55ba`.
Its exact source passed native compilation and the ten-object static graph
check at source `126b8ea6b2a41528c1f13c7352194abd2fbd2e51`. The retained
[compile/static evidence](../validation/shared-vm-components-8180-20261216/coordinator-compile-static/README.md)
records the following original-policy results:

| Entry | Function bound | Requirement including one external CALL | Intended stack |
| --- | ---: | ---: | ---: |
| Initialization | 17,272 | 55,936 | 65,536 |
| Anonymous syscall | 24,168 | 76,624 | 262,144 |
| Brk syscall | 22,920 | 72,880 | 262,144 |

The formula is `3 * (function_bound + 8) + 4096`. Actual surrounding caller
debt was not included. The campaign made zero subject calls, privileged
executions, library loads and guest boots. It establishes no physical
publication or transaction outcome. These earlier bytes and receipts remain
credited without being relabeled as qualification of a changed graph.

## Direct preparation consumer

In the existing coordinator, `bc_plan` reads requested break at context+400,
borrows state+752 for 64 bytes and plan+816 for 128 bytes, then directly calls
`native_disk_init_brk_plan`. There is no call to the new RLIMIT admission or
preparation export in this source.

A separately versioned coordinator can replace that seam with the ordinary
preparation export. Its six-word interface consumes request 168, state 64 and
output 160. Only disposition 0 authorizes copying output[32:160] into the
existing plan region and continuing to receipt-plan interpretation. Disposition 1
or 2 returns the previous break and must skip plan interpretation, finish,
allocation, release, zeroing and publication. The preserved old plan must never
be mistaken for a fresh plan after such a refusal. Private component failures
remain distinct from a Linux brk result.

The current wire contract leaves 1280 through 2047 outside its declared regions,
which is enough for the request and output. A successor must explicitly bind
any such allocation in its author and ABI, prove all sibling loans disjoint,
and end them before copying or reusing the parent context. This document does
not allocate that gap or change the frozen contract. No seventh machine
argument or extra unbounded root is needed.

Reusing the complete original planner object and adding prepare, admission and
the scalar data-limit object would make the ordinary graph ten objects,
fourteen ABI records and three external relocations. These are source-derived
expectations, not a prelink result. The changed VM caller and complete physical
graph need fresh object binding and stack measurement.

## Missing input authority and runtime gates

The existing shared context stores accepted ELF ranges, the absolute byte
ceiling and HIABRK01 state. Its frozen contract contains no selected PID,
incarnation, limit generation or RLIMIT_DATA owner. The preparation capture
needs those actual protected values, matching expected identity/generation,
the accepted image's start_brk/end_data/start_data and the exact current brk
state. Numeric agreement between caller-supplied copies does not authenticate
the current task. The absolute ceiling at state+40 cannot replace RLIMIT_DATA.

The next runtime caller must supply that capture from stable protected process
and limit state, bind it to the captured syscall and preserve custody through
the transaction. Existing task-authority and domain-VM candidates are separate
integration work; their ordinary supplied-observation checks are not actual
CR3/TSS/GS or current-task provenance.

Activation must replace the anonymous owner/init, all PMM occupancy consumers,
publisher and both usercopy sides together. Both books share one physical
pool; their global mapping epoch is `anonymous_generation + (heap_generation - 1)`.
Heap-only changes preserve anonymous parity and history. Byte-only changes
advance only the byte-state epoch. Real zero completion and successful page
publication must precede official logical commit; an outcome-zero scalar is
not evidence that either happened.

The exact final image must reprove boot 65536, fault 16384, syscall 262144 and
IRQ 262144 under the unchanged margin, including actual caller debt and return
paths. Fresh guest evidence must cover query, refusals, same-page changes,
growth, zeroed data, ordinary read/write through the new heap, shrink and
anonymous/usercopy coexistence. This map does not recreate the previously
stopped native transaction campaign or count static inspection as execution.
