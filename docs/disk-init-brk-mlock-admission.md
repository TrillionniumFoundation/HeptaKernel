# Brk growth plan and mlock admission

This inactive closed HIA component binds the fixed heap planner's complete
128-byte plan to the same policy, brk state and raw request used by the data
admission prefix. It adds the original mlock numeric decision only for a
plan whose exact recomputed decision is growth (2). It writes no input byte.

It does not establish a complete Linux brk implementation, prove that a
planner was actually called, or activate a runtime hook. The fixed heap
geometry is not Linux get_unmapped_area(MAP_FIXED).

## Interface and order

`native_disk_init_brk_mlock_admission(policy:readbuf[192], context:readbuf[40960], cap_ipc_lock:u64) -> u32`

The five machine words use the unchanged link-views profile. The roots are
read-only and may overlap. The caller must retain stable bytes, a live same-MM
association and authoritative current-task limit/credential observations.
The capability scalar is the authenticated result of capable(CAP_IPC_LOCK),
encoded as 0 or 1; its presence is not evidence that such a producer exists.

The original nine-function data admission prefix runs first, including the
raw minimum and RLIMIT_DATA relation before page classification. Its statuses
are returned unchanged. The next step recomputes all 16 original plan words
from context brk64 at752 and the full-u64 raw request at400, and compares them
against context[816:944]. A mismatch returns138. All original plan decisions,
page rounding, absolute ceiling and byte-epoch refusal semantics remain.

Only an exact growth decision2 reaches the unchanged mlock scalar. The call is
`native_linux_mlock_future_ok(policy184, cap_ipc_lock, context880, policy176, policy128)`.
Context880 is the page-rounded span in bytes. Context888 is a page count and
is not passed as bytes. Policy176 is already pages; policy128 is a soft limit
in bytes. The original function shifts bytes and the soft limit right12,
adds pages modulo2^64, and compares unsigned values. It has no extra infinity
shortcut or overflow rejection. Invalid Boolean scalar encoding is refused
by the original scalar, including when is_vma_locked is zero.

Status0 means only that this admission imposes no additional denial. For a
non-growth plan it skips the mlock scalar, including capability encoding;
it does not turn the original planner's refusal4 into successful brk. Status2
means the original mlock scalar returned0. Status1 and128..137 retain the
preceding data/policy admission meanings. All statuses preserve every byte.

## Exact current insertion boundary

The pinned b19f8349 composed source calls bc_receipt_begin and bc_plan in its
original native_disk_init_brk_syscall plan block. The full-u64 zero comparison
of bc_plan selects decision. A future new composed route can insert a
growth-only gate on that edge before bc_receipt_plan, epoch/staging, capacity,
bc_allocate (which reaches the original PMM and ac_zero) and bc_publish.

bc_receipt_begin has already written private receipt bytes976..1168, and the
planner has written816..944 at that point. The helper's zero-store guarantee
does not assert that the whole coordinator previously made no scratch writes.
No current VM body, provider, active entry, boot or callback is changed here.

Linux7595a62 mm/mmap.c checks raw minimum/data first, then distinguishes the
same-page/shrink cases. Growth calls check_brk_limits, whose get_unmapped_area
MAP_FIXED check precedes mlock_future_ok. This component supplies only the
fixed-profile plan/data binding and numeric mlock predicate. A genuine Linux
placement check, task/credential/limits producers, locked-page accounting,
MM synchronization, later VMA checks, physical effects and active routing
remain separate obligations.

## Source lineage and qualification

All nine data-admission function bodies and the entire original mlock scalar
body are unchanged. Six read-only planner helper bodies are adapted only by
declared function/call symbol substitutions. State reads add the fixed752
bias; plan reads add816. Their inverse substitutions recover each complete
original body. No numeric expression or validator decision is weakened.
The retained word reader is byte-identical in both predecessors.

The internal plan loop visits indices0..15. State reads remain within64
bytes and plan reads within128 bytes; the fixed additions cannot overflow.
There are no imports, stores or loans. Source 9d3349e18edee9ef43a46003c986a101791727c8 is
44526 bytes; the unchanged parser reports 19
functions, 112 blocks and 616 statements.
Authoring parses source only and executes zero HIA or native entries.

No compiler, linker, library, provider, privileged route or guest execution
is claimed by this source delivery. Any later bounded source-model evidence
must name its exact source, driver and unchanged interpreter separately.
