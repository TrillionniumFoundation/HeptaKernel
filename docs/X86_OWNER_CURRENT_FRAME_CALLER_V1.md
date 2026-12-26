# Isolated caller with HIA current-frame validation

This is an unexecuted source candidate. It does not add a default path, a build target, a workflow, a command or a harness invocation. It preserves the previous isolated caller as its exact parent and remains subject to real owner, mapping, interrupt and lifetime premises.

## Actual source migration

Parent: d7b9bb5cf42e0fd16cb9f72a6251855d02f0c0d5. The child has29,065 bytes. Three complete spans change: the descriptive header, one comment, and the2,906-byte current-frame checking span. The latter is replaced with609 bytes that select actual label addresses and call f27. The old check_task1/checked_frame/capture_task0/capture_task1 blocks are gone; there is no residual assembly copy of the field/GPR comparisons in irq_dispatch.

Old generation parity chooses task0 or task1. RDI receives the original current pointer held in RBP; RSI is the corresponding stack-top label; RDX/RCX are that task's loop/end labels; R8 is fullu64 zero or one. The call is hia_owner_current_frame, uniquely aliased from f27. Only cmpq $1 success reaches capture_checked. A failure enters the existing permanent quarantine.

The complete capture_checked suffix, including the independent four-argument f26 call, guards, exact held-token checks, EOI, PENDING and callback RET, is unchanged. The deferred observer and all source preceding the migrated comment also retain their bytes. f27 and f26 are sequential calls, never a nested HIA wrapper. They retain respective2-frame and4-frame bounds.

## Input and memory conditions

f27 first checks all numeric geometry and the full160-byte range, then performs the original saved RIP/RSP/CS/SS/IF and15 exact GPR checks. This refusal ordering is deliberately stricter than the old assembly, which read saved RIP before checking current=top-160. Actual boot label addresses are within the original bounded image. The predicate's explicit1GiB bound does not narrow any actual label in this caller contract.

The new observations use the existing parent f7 CAS read, which requires writable mapped memory and can write zero back to an observed zero. The original boot mapping and task stacks are intended to provide RW storage; source text alone does not prove their runtime mapping, ownership or stability. The caller must keep the real frame stable throughout checking and subsequent use. A mathematical predicate success is not actual IRQ provenance, a cross-address snapshot or authorization to reclaim memory.

CS24/SS16 and savedIF belong to this kernel current-frame path. User CS67/SS59 are not substituted. The later raw kernel terminal still checks its own live state and allowed flags. RIP and legal arithmetic flags can evolve between genuine task interrupts; no old frame byte-for-byte equality is introduced.

## Diagnostics, failure and lifetime

f27 does not overwrite last_result, selected_cell or selected_frame. Its refusal occurs before captured_frames increments; failure_phase becomes2, while prior diagnostic contents remain. The unchanged prefix has already stored phase2, incremented interrupt_count and recorded prior, so no global zero-write assertion is made.

After a predicate success, f26 alone selects/reads the actual owner cell and mutates the owner protocol. Its zero remains permanently isolating even after partial mutation or successful publication. last_result is the real f26 frame-or-zero result, never fabricated f25 status. EOI has its separate existing word.

The BSS remains66,280 bytes with no field, label or offset change. Exact held3 persists across callback RET and downstream15 POP/IRET reads, and across the next genuine interrupt's deferred observer. No release, completion hook, allocator proof, NMI/SMP/DMA exclusion or reclamation protocol is added.

## Static evidence

The link contract isolates all28 owner symbols and preserves all27 previous aliases. Its HIA source contains the repaired f2 parent and f27; all blocks are within54 instructions and the parameter maximum is12, with existing65536/8192/4frames/16words/131072bytes limits unchanged. This does not establish ordinary-VM support for kernel-tlb operations or machine-code execution.

209 finite conditional inputs retain all65 previous suffix inputs, add exact word/IF/current-address failures, and preserve all32 corrected nested-frame addresses. They produce77 mathematical predicate successes,132 refusals,77 f26 data-model calls and23 hypothetical callback returns;28 EOI model calls occur. These are pure source/data calculations, not actual HIA or callback traces. Synthetic label addresses are explicitly conditional, not claimed linked/runtime observations.
