# Checkpoint 251: actual caller to HIA f26

## Source change

The seven-span candidate `tests/fixtures/x86_owner_selected_caller_v1.S` is 31,355 bytes, 186 fewer than its complete deferred-observer parent. The actual callback replaces the separate owner f4 call, selected-cell dereference and f25 call with `hia_owner_lease_select_mutate`, mapped to HIA f26. Its machine arguments are RDI=R80, RSI=full prior generation, RDX=exact held token, and RCX=current raw160 address retained in RBP.

The selected-cell diagnostic is derived from prior parity only. It does not dereference the cell or choose the actual frame. The raw f26 RAX is stored in last_result and selected_frame. Zero enters permanent quarantine before EOI; nonzero is retained in R13 through guard/token checks, PENDING, separate EOI status, final held check and RET. No internal f25 status is inferred from the collapsed return.

The complete observer/current-frame prefix and postguard/EOI/RET/quarantine suffix are preserved. BSS remains 66,280 bytes with no new storage. Renaming last_status to last_result preserves offset66,272; eoi_status remains at offset32,792. The link contract contains27 owner symbols and adds no executable wrapper, build command, harness or default hook.

## Complete reviews

Root invoked the27-role author review once and compared its entire1,747-check result. Root separately invoked the29-role independent review once and compared its entire4,769-check result. All complete inputs, checkers and expected bodies are pinned in row-map.json. The independent review invokes only the independent f26 BigInt model and its independently written caller suffix; author semantic checkers/models are inert.

The65 frozen compositions produce11 callback returns and54 quarantines. All43 f26 zero results quarantine, including6 calls that already published owner state. Additional independent suffix data covers324 cases with8 explicitly marked contract-external counterexamples. The author retains an eight-step numeric handoff chain and full-u64 exhaustion checks; the corrected32-row ISA alignment table remains unchanged. These are finite data compositions, not hardware observations.

## Remaining integration

A direct assembly suffix with zero protocol writes does not imply that its HIA callee performed no RMWs or had no effects. Equal-value CMPXCHG still requires writable memory. Real IRQ origin, physical mapping/ownership and lifetime, cross-address atomicity, uncooperative writers, final release/reclamation and successful IRET remain separate. This source delivery does not modify default routing or claim whole-Linux completion.
