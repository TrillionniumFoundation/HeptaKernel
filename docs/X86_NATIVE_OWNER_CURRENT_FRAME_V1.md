# Current-frame conditions in HIA

Status: static source candidate. No HIA, VM, compiler, native, guest or process was executed.

## Exact source change

The candidate appends f27 to repaired parent f7b0e623f1bcf5caca6ec70c18674f7872d6ff70. All27 parent functions, including the f2 block split and unchanged f26, remain byte-for-byte identical. The child has28 functions and95522 bytes. The full inverse has only the export extension and appended function. Existing default paths, VMs, commands and execution hooks are unchanged.

## Five words, complete checks before access

The interface is f27(current, top, code_begin, code_end, task), all full u64 values, in RDI/RSI/RDX/RCX/R8 with RAX return. Task is exactly0 or1. Code is a nonempty half-open interval within the existing one-GiB owner domain. Unchanged f9 checks positive/aligned current, top and the whole160-byte extent; f27 then requires current=top-160. Every numeric check completes before the first memory observation. This intentionally improves refusal order: the old assembly read saved RIP before checking the exact current address.

On admitted inputs, every8-byte access at offsets0..152 is below top<=1073741824 with no arithmetic wrap. The actual isolated caller image and stack labels are below4194304. This bounded profile is explicit; the function does not admit arbitrary canonical pointers.

## Exact original data conditions

Read order is RIP120, RSP144, CS128, SS152, RFLAGS136, then GPR offsets112,104,...,0. RIP is in [code_begin,code_end), saved RSP equals top, and full-width CS/SS are24/16. This particular check requires only savedIF bit512. The existing terminal still applies its own flags and live-state checks; no user CS67/SS59 or stricter mask is substituted.

The15 exact GPR values are extracted from the original caller. Task0 starts1048577 and task1 starts2097153, with273 increments. Values retain all64 bits. Reads stop after the first failed field.

## CAS permission and lifetime

f27 uses the exact f7 helper, cmpxchg64(address,0,0). It needs mapped writable aligned memory. A zero observation can produce a same-value write; the effect declaration correctly includes atomic/read/write/privilege/trap. Numeric refusals make no access, while data refusals can have a prefix of CAS attempts. Hardware faults are not ordinary0 returns.

Sequential word observations are not a cross-address atomic snapshot. Real pointer provenance, current task identity, RW mapping, stable contents, owner serialization and frame lifetime remain caller obligations. A mathematical1 is not ownership, actual IRQ origin, a completed handoff, or permission to release/reclaim a frame.

## Bounds and finite data

The inherited type/SSA/CFG/effects checker now requires every block to satisfy64 instructions, with no old f2 exception. Full-source maximum is54 instructions; the only new closure is f7/f9/f27. Its conservative complete-block bound is252 IR instructions,49 blocks,2 frames and at most20 CAS observations. Existing limits remain65536/8192/4frames/16words/131072bytes. Ordinary SOURCE-VM support for kernel-tlb operations is not asserted.

438 complete tuples cover both tasks, every word's mutations, full-u64 numeric boundaries, code and frame endpoints, savedIF-only behavior and32 corrected nested-IRQ rows. A direct conjunction specification agrees with the separate ordered observation model:64 ones,374 zeros,208 numeric no-access refusals. All160 bytes appear in every tuple. These are static finite mathematics, not subject execution.

The nested table uses align_down16(F+8*k)-160, giving -160,-160,-144,-144,...,-48,-48 relative to F. Odd-pop corrections are retained. All32 intermediate nested frames differ from the required fresh top-160 and are rejected before access.

## Separate caller integration

A separate caller candidate will genuinely remove the old field/GPR assembly span and pass its actual current pointer, task top and code labels to f27. It will call f27 and f26 separately; it will not wrap the four-frame f26 entry. No release/completion, default hook, build target, harness invocation or physical resource protocol is introduced.
