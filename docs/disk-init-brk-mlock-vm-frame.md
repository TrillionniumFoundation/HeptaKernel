# Inactive brk growth mlock VM candidate

This separate source adds native_disk_init_brk_mlock_syscall to the pinned
b19f8349 composed VM source. The new public interface is
`(policy:readbuf[192], system:mutbuf[65600], cap_ipc_lock:u64) -> u64`, five
machine words. All81 predecessor function bodies remain byte-identical.
All19 closed mlock admission bodies are present with their exact original
bytes, including the nine bodies already shared with b19.

No original source, active boot route, callback, validator, compiler, effects
rule or import allowlist is changed. This candidate is neither executed nor
activated by this delivery. The old exported brk/data routes still exist and
can bypass it. Complete Linux brk qualification remains HOLD.

## Source control flow

The new entry retains the preceding data wrapper's exact input sizing,
raw minimum/data admission, current-break refusal and full-u64 transport
return expressions. A successful prefix enters an inline copy of the original
native_disk_init_brk_syscall control-flow graph. Every original instruction,
guard, provider call, comparison, scalar calculation and non-growth edge is
recovered exactly by the recorded inverse transform.

The inline path executes the real original ac_config, ac_owner_live, ac_state,
ac_live_table, phase and syscall checks. It then calls bc_receipt_begin and
bc_plan. Only the original full-u64 comparison to zero reaches the added
growth selector. A non-growth plan goes straight to the original decision
block. It never calls the mlock admission helper or evaluates capability.

For decision2, the closed helper revalidates the data/policy binding and all16
original plan words before the original mlock predicate. A zero helper status
continues at the original decision block, before bc_receipt_plan and every
epoch/staging/capacity/allocation/zero/publication operation. A status2 denial
uses the unchanged bc_failure with private status-11/EAGAIN, encoded as full
u64 18446744073709551605, and returns the original current brk as u64. Other
helper failures use the original internal failure path. The added source
does not substitute any physical provider, success outcome or return value.

## Block-local loans under the unchanged profile

The original disjoint overlay deliberately refuses live derived loans at a
CFG transfer: loan_transfer returns fail85 if its active-loan count is nonzero.
The new source therefore does not carry pool/claim/context subviews between
blocks and does not add policy/capability to a nine-word provider signature.

Only the system root, policy root, capability scalar and existing scalar
arguments cross edges. Inside each inline block, exactly the original roots
used by that block are borrowed from the system's existing fixed ranges:
pool[40960:53248], claim[53312:65600], context[0:40960]. Original nested loans
remain inside the block. All added loans end in reverse order before that
block's branch, jump or ret. The parent system is not accessed while a derived
view is live. Metadata imports and exports all remain within six machine
words; the new export uses five.

The author statically checks exact operand/call/edge types, constant ranges,
same-parent disjointness where mutation is involved, ended-view uses, and a
zero derived-loan count at every terminator. The new entry has 45
blocks and 486 distinct SSA values/parameters,
within the original2048 current-function capacity. This source check is not
an assertion that the original compiler or a native entry has run.

## Preservation and refusal boundary

Removing appended bodies and the single added export recovers the entire
predecessor b19 source. Removing the per-block literal borrow scaffolding,
restoring original view parameters/edges, and applying inverse SSA renaming
recovers the complete original provider function. The data wrapper's
instructions outside its replaced invoke body are only SSA-renamed.

Raw data admission refusal still occurs before writes. Mlock refusal occurs
later: bc_receipt_begin has already written the192 private receipt bytes at976,
and bc_plan has written128 private plan bytes at816. The original brk state,
official ownership union, publication and active mapping tables are unchanged
before this new refusal; the original bc_failure writes its private receipt.
The closed helper's zero-store statement does not cover these earlier scratch
writes or claim that a whole transaction has been executed.

## Linux and runtime limits

The pinned Linux check_brk_limits calls get_unmapped_area(MAP_FIXED) before
mlock_future_ok. A successful original fixed64-page heap plan is a geometry
condition for this candidate; it is not that Linux placement check. This
source does not fabricate completion of MAP_FIXED/VMA validation.

The caller must supply a genuinely live same-MM policy snapshot, current
resource limits and capability result, held stable under a real exclusive MM
guard. Policy bytes must be disjoint from the entire mutable system and the
live call stack. No authority producer, current-task credential lookup,
locked_vm update, VM_LOCKED installation, later VMA check, architectural return
or active route migration is implemented here. Successful numeric admission
does not prove those obligations or physical publication.

Source 7d84d40df49ba7067f5f4db8f2bf6dc773c30376 is 312118 bytes. Its static inventory
is 92 functions, 450 blocks,
3562 typed value instructions, 759
call sites,11 imports and7 exports. The19 external call sites and every original
terminal signature remain unchanged. Expected HIAVMW01 metadata is18 records
and5792 bytes; these are source expectations, not observed compiled bytes.

Authoring executes zero HIA, compiler, linker, native library, provider or
guest entries. The closed helper can be modeled separately with ordinary
bytearrays; the privileged inline path must not be interpreted or replaced
with a provider double for that model.
