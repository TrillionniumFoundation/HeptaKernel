# Complete TLS103 physical-root repair

This successor preserves both failed complete workflows. The immediately preceding source was `ccd1f59a7864e7f80e89b9e784a85ef135fcb3cf`; its original API, log and artifact identities are retained at `6a61759e4390dc77817db315312845165b0ea34b`. No workflow is started here.

## Missed transitive route

The first repair changed the direct syscall physical observer. The corrected run then failed through `disk_init_tls_dispatch_binding.physical_views`, which still called the old observer. Review also found the timer root helper delegating to that same callback helper. Both syscall and IRQ proofs used the timer helper. These are observer-versioning defects, not evidence of a stack overrun or hardware failure.

## Complete fixed bodies

The independent103 syscall module now owns `bind_owner_callback_roots` and `bind_owner_timer_roots`. Their full original bodies are preserved under exactly four and three unique substitutions. These rename the functions, qualify the same original dependencies and select the fixed versioned parent helper. The original4401/4161-byte bodies become4432/4186 bytes. Every original assertion, root range, permission, stack exclusion, initial-byte check and output field remains.

The pinned policy reconstructs both new bodies from the complete old modules and rejects any other difference. It also checks the original module relationships. The existing strict `bind_owner_physical` stays byte-identical to the earlier adapter: the complete80-byte request is checked and only word8 selects the distinct adapter. No caller can supply an alternative checker, and no original module, symbol table or image is rewritten.

The syscall's callback-root and timer-root calls and the IRQ's timer-root call all use the fixed route. The entire syscall proof is still derived from its15925-byte predecessor, now under13 substitutions. The timer's inherited callback roots must equal the independent callback-root result; IRQ roots are independently recomputed and must equal the complete syscall report.

## Other final-image paths

The review follows all30 preserved bindings and their local helper calls. Boot-policy and timer-start are the two table entries requiring versioned callback publication; their existing complete replacements remain mandatory. Context-start keeps its exact80-byte request-root and transport checks. Setup, NONBLOCK, exit, completion, fault and boot checks contain no other legacy80-byte callback comparison. Fault binding still checks all266 descriptor words and the preserved IRQ32 terminal.

Old102 proof entry points and old shared root helpers remain unchanged and are not called on the final103 image. The complete final image still has103 bound original objects; no partial executable inventory is relabeled. The JSON records16 complete source identities,26 relevant function identities,30 original binding rows and explicit replacement edges.

## Scope

All original analyzers, compiler and lock inputs, native objects, assembly, mixed-gate capacity and four fixed stack budgets remain unchanged. The IRQ terminal and IF-closure function bodies are byte-identical. Complete source/object/tool readbacks remain required.

Only hosted text reconstruction and hash comparisons were performed. No Python AST, decoder, compiler, gate, native subject or guest was run. The source requires independent review, syntax validation and a newly authorized complete static workflow. Neither failed result is reassigned success; normal TLS guest and default158 qualification remain pending.
