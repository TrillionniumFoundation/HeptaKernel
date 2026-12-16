# Inactive MM-policy payload from a complete ELF and explicit observations

The source component `native_disk_init_mm_policy_payload` builds one 192-byte
private data record. It retains the complete frozen ELF admission and fixed
layout rules, distinguishes the admitted data file end from the BSS memory end,
and joins that accounting with a validated bounded brk state, two resource-limit
pairs, VM-generation observations and two locking observations.

This is a data producer under explicit trusted-caller preconditions. It does
not resolve a current task, authenticate an MM, hold a lifetime reference,
acquire a lock, enforce a resource limit, or authorize a capability. An input
address, PID, generation or canonical Boolean is not authority. There is no
capability or "authorized" field and no default locking value.

The authored source SHA256 is `4ec25ede8ea0310e5cdea856f8c0c10ec143d4f9d0d908721990bb4b92f7acbb`. Its source graph has
16 functions, 98 blocks, 699 typed instructions, 89 local call sites and 100 control-flow edges. These are static source counts. Native compilation, subject/library
execution, guest execution and runtime activation remain unqualified by this
source package.

## Public transport

The fixed public signature is:

```text
native_disk_init_mm_policy_payload(
    image: readbuf,
    observed: readbuf,
    payload: mutbuf
) -> u32
effects(read, write, trap)
```

The complete ELF input is 176 through 65,536 bytes. The observation packet is
exactly 144 bytes and the output is exactly 192 bytes. All are real, stable,
resident allocations for the whole call. The two readonly inputs may alias
each other. The mutable output must be disjoint from both readonly roots and
active frames, and must have one exclusive writer with no concurrent observer.

The released `hepta.hia.program.link-views.v1` compiler consumes six machine
argument words for these three views. Its existing lock and capacities are
unchanged. The program uses no subview instruction, allocation, external import,
privileged instruction or native terminal. Bounded base-offset readers provide
the private reuse interface.

## Exact record fields and units

Every field is one little-endian u64. The output consists of the original
48-byte ELF-accounting record followed by all 144 observation bytes, unchanged.

| Output offset | Observation offset | Field | Units or source |
| ---: | ---: | --- | --- |
| 0 | - | ELF magic HIELFAC1 | Format discriminator |
| 8 | - | ELF version 1 | Format |
| 16 | - | start_data | Admitted virtual address |
| 24 | - | end_data | Admitted p_vaddr + p_filesz maximum |
| 32 | - | start_brk | PAGE_ALIGN of admitted p_vaddr + p_memsz maximum |
| 40 | - | elf_memory_end | Admitted memory end before page alignment |
| 48 | 0 | brk magic HIABRK01 | Original format |
| 56 | 8 | brk version 1 | Original format |
| 64 | 16 | brk epoch | Byte-break history |
| 72 | 24 | minimum_break | Virtual address |
| 80 | 32 | current_break | Virtual address |
| 88 | 40 | absolute_address_ceiling | Virtual address, legacy resource_byte_limit field |
| 96 | 48 | heap_arena_start | Virtual address |
| 104 | 56 | heap_arena_end | Exclusive virtual address |
| 112 | 64 | DATA soft | Bytes, not an address |
| 120 | 72 | DATA hard | Bytes, not an address |
| 128 | 80 | MEMLOCK soft | Bytes |
| 136 | 88 | MEMLOCK hard | Bytes |
| 144 | 96 | global mapping epoch | Existing shared-VM history |
| 152 | 104 | anonymous generation | Existing mmap book history |
| 160 | 112 | heap generation | Existing heap book history |
| 168 | 120 | active anonymous table | 0/1 table selector |
| 176 | 128 | locked_vm_pages | Caller observation, pages |
| 184 | 136 | default_locked | Caller observation, canonical 0/1 encoding |

The fixed accepted image is ET_EXEC, zero bias, two PT_LOAD records and no
randomized break. Its data starts at 0x40004000 and its memory ends at
0x40008000. The actual data file size remains derived from the same complete
image. An all-BSS data segment has end_data equal to start_data, while start_brk
still reflects memory size. A caller cannot substitute three numeric ELF
accounting fields for this image admission.

The original brk validator remains logically unchanged. A mechanical base
argument adapts its eight word reads; the original reader is retained verbatim.
The additional fixed-profile checks require minimum_break and arena_start to be
0x40008000 and arena_end to be 0x40048000. The old absolute ceiling remains
inside that arena and is never converted into a byte soft limit.

Each soft limit must be unsigned-less-than-or-equal to its corresponding hard
limit. Zero, UINT64_MAX and a soft limit below existing usage remain
representable. Neither pair is compared with current_break, the absolute
ceiling or inferred data usage. The record is not a setrlimit/prlimit request,
and pair validity does not authorize a hard-limit increase.

The generation projection requires nonzero anonymous and heap generations,
a nonoverflowing `global = anonymous + (heap - 1)`, and
`active = (anonymous - 1) & 1`. It also retains the existing shared-VM
projection `heap_generation <= brk_epoch` and
`heap_generation == 1 => current_break == 0x40008000`.
This validates the supplied projection, not the complete 5,184-byte owner
union, page tables or physical backing. An exhausted but valid epoch may be
copied; this component increments no generation.

locked_vm_pages is retained at full width without deriving it from the mmap
book, heap book or PMM allocation count. Those are different kinds of
accounting. default_locked is checked only for canonical encoding. Its truth
must come from the actual MM policy owner; zero is not silently supplied to
skip a locking check.

## Refusal and publication order

The public function checks exact shapes, then all observation constraints.
It next calls the unchanged complete ELF admission, original fixed-header
profile and original layout policy, in that order. Only then does the original
accounting publisher write output bytes 0 through 47. A fixed loop copies
observation bytes 0 through 143 into output bytes 48 through 191.

All ordinary status refusals precede the first output store. Both inputs
remain readonly on every path. Successful output covers every byte, including
all original brk fields and both limit pairs. The input packet need not be
pre-zeroed and the old output is not required to be empty.

The two publication routines have no fallible decision after their stores
begin under the stated allocation and stability preconditions. The copy loop
has indices 0 through 143, so the maximum output index is 191. This is a
source-level bounds argument, not observed native behavior or a hardware-fault
rollback claim.

| Status | Public builder meaning |
| ---: | --- |
| 0 | Complete 192-byte payload written |
| 1 through 13 | Original complete ELF admission refusal, unchanged |
| 64 | Original fixed program-header geometry refusal |
| 65 | Original fixed layout refusal |
| 128 | Root shape refusal |
| 129 | Original brk-state or added fixed heap geometry refusal |
| 130 | DATA or MEMLOCK soft/hard pair order refusal |
| 131 | VM-generation projection refusal |
| 132 | default_locked is outside 0/1 |

These are private u32 component diagnostics, not Linux syscall results.
There is no partial-success status and no physical commit result. The complete
record is written bytewise; no magic word creates atomic publication. The
caller must hold the appropriate guard throughout every read and copy.

## Private format-validation interface

The same source includes five functions for exact reuse by the separate,
inactive task/MM policy lifetime component:

```text
mm_policy_payload_format_validate(root:readbuf, base:usize) -> u32
mm_policy_observations_validate(root:readbuf, base:usize) -> u32
mm_policy_brk_valid_state(root:readbuf, base:usize) -> bool
mm_policy_read_word(root:readbuf, base:usize, offset:usize) -> u64
brk_read_word(buffer:readbuf, at:usize) -> u64
```

The first validator checks a 192-byte interval and the second checks a 144-byte
interval. Both first establish sufficient root length and then
`base <= length - extent`, before any payload read. The format validator
reuses the observation validator at base+48. This admits the agreed lifetime
proposal payload at base 128 in a 320-byte root and the stored payload at base
160 in a 352-byte root without requiring an unsupported subview operation.

The brk validator and offset reader are private callees of those checked
paths; their bounds rely on the preceding interval checks. They are not
independent arbitrary-address APIs. The final original word reader is
unchanged. Function hashes and the precise brk adaptation are recorded in the
ABI and derivation.

The format validator additionally checks the complete six-word ELF record:
fixed magic/version/start_data/start_brk/memory_end, and end_data between the
fixed data start and memory end. It returns private status 133 for an
inconsistent ELF record. It cannot establish that those numeric fields came
from an admitted image. Only the public builder performs complete ELF
admission. The format validator is a reuse-only private function, not an
additional public export or a function executed by the public builder.

## Real producer and lifetime obligations

The source audit is pinned to HeptaKernel commit
`ca1ff26fa72498891a666b31bd0fc8cc703a75b3`. It found these concrete boundaries:

| Data or association | Existing producer or field | Remaining actual caller obligation |
| --- | --- | --- |
| Accepted ELF accounting | native_disk_init_elf_accounting; complete input image | Hold the same admitted executable image and bind it to the selected task/MM lifetime |
| Current brk state | shared-VM context [752,816) | Obtain it from the MM-owned context under the same guard as all other observations |
| Mapping projection | context offsets 360, 272, 8752 and 280 | Validate the complete live shared owner/context; these four integers alone cannot authenticate it |
| DATA/MEMLOCK pairs | Existing DATA snapshot represents a supplied pair; no live group limit owner | Resolve the same task's limit owner, serialize updates, and provide both actual pairs |
| locked_vm/default_locked | No live producer in the current bounded VM ABI | Add an MM accounting/flag owner; do not infer defaults from allocation geometry |
| Task incarnation | task-terminal ledger128 carries parent/child incarnations | Authenticate the actual executing child and keep its lifetime pinned |
| Current process state | frame bridge's process32 has state/status/syscall/cleanup only | It is not a task/MM identity or a resource-policy root |
| Scheduler generation | IRQ frame publication selects a frame slot | It is not a task incarnation, MM identity or limit generation |

The relevant current sources are
[src/x86_vfs_frame_bridge.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/ca1ff26fa72498891a666b31bd0fc8cc703a75b3/src/x86_vfs_frame_bridge.hepta),
[src/task_terminal_wait.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/ca1ff26fa72498891a666b31bd0fc8cc703a75b3/src/task_terminal_wait.hepta),
and
[src/disk_init_shared_vm_coordinator.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/ca1ff26fa72498891a666b31bd0fc8cc703a75b3/src/disk_init_shared_vm_coordinator.hepta).
In the last source, sc_global_valid, ac_state and sc_heap_state define the
projection used here; native_disk_init_brk_syscall still has no current-task,
resource-limit or credential resolver.

The intended future producer sequence is to resolve and pin the real current
task/MM and associated limit/credential roots, hold exclusive serialization,
validate the live owner union/context, capture the observation packet, build
this payload from the same immutable executable image, and publish or replace
the private lifetime record while retaining that guard. A later consumer must
check the complete expected record and maintain the same protected lifetime
through its policy decision. Detached snapshots cannot authorize later work.

The separate lifetime component may advance a checked private association
epoch, retain a tombstone and reject a stale expected record. That counter is
neither an MM identity nor the existing global mapping epoch, brk epoch, live
limit generation or credential generation. Those real producer/lifecycle
associations remain open. Comparing two unauthenticated buffers, pointers,
PID numbers or generation values cannot establish them.

Linux's actual owners are distinct: the pinned task_struct references its MM
and signal state; limits reside in signal_struct, while MM accounting carries
start_data/end_data/start_brk/brk/locked_vm and the default VMA flags. The
pinned do_prlimit uses a task lifetime reference and serialization, permits
soft limits below current use, and separately checks permission for a hard
limit increase. capable(CAP_IPC_LOCK) derives from current credentials and
namespace policy. No input Boolean here replaces any of those mechanisms.

Primary source references are pinned to Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:
[mm/mmap.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c),
[kernel/sys.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c),
[include/linux/mm_types.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm_types.h),
[include/linux/sched/signal.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/sched/signal.h),
and
[kernel/capability.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/capability.c).
This proposed exclusive snapshot protocol is a bounded implementation choice,
not a claim that Linux uses one atomic cross-domain snapshot.

## Reproduction and evidence boundary

```sh
python3 -I -S -B tools/author_disk_init_mm_policy_payload.py --check
```

The deterministic author checks frozen source/ABI/compiler-lock identities,
reconstructs the source, resolves every SSA operand, type-checks all calls and
control-flow edges, checks effects and fixed interval/copy-loop assertions, and
rereads inputs and
generated text. It preserves nine original ELF helper bodies and the complete
original word reader, and reverses the mechanical brk base adaptation to
confirm its original predicates.

It does not interpret the HIA program, call a compiler or linker, load a native
library, run a subject or guest, change the shared VM/runtime route, or update
any coverage level. A separate source-model check, compilation receipt or
native qualification must retain its own identity and cannot be inferred from
this author's PASS. Actual MM/task ownership, concurrent snapshot safety,
resource-limit enforcement, capability checks, physical effects, complete
caller stacks and syscall/architectural return remain unqualified. Full Linux
acceptance remains HOLD.
