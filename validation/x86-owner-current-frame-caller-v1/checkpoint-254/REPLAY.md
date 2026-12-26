# Checkpoint 254: current-frame HIA caller

The actual isolated callback removes a 2,906-byte assembly comparison span and substitutes 609 bytes calling HIA f27. Three complete source edits invert to the 31,355-byte parent; the complete new assembly is 29,065 bytes. The callback has 140 instructions and 11 labels, compared with 221 instructions and 13 labels in its parent.

RDI receives the full current raw160 pointer from RBP. RSI/RDX/RCX receive actual task stack-top/loop-begin/loop-end labels, and R8 receives exact task0 or1. Only an exact f27 return1 reaches capture_checked. The complete deferred prefix, task loops, 66,280-byte BSS and f26/guards/EOI/RET suffix remain unchanged. All prior 27 owner aliases are preserved and one alias is added. The two-frame f27 and four-frame f26 calls remain separate; they are not nested.

Root called the 28-input author review once and matched its entire 3,659-check result. Root separately called the 35-input independent review once and matched its entire 11,830-check result. The independent module uses its own frame predicate and suffix plus the separately pinned independent f26 model, without invoking author semantics. The full artifact map retains the auxiliary independent modules and reader diagnostics.

The independent review checks all 438 complete frame inputs and 209 conditional caller inputs. Of the caller inputs, 132 are refused by f27, 77 call the f26 model, 43 produce f26 zero, 28 reach EOI, and 23 reach hypothetical callback RET. All six own-publication-before-zero outcomes remain permanently isolated. The 65 original suffix inputs and all 32 corrected ISA addresses are retained.

These are finite data outcomes, not actual IRQ observations. Matched zero-to-zero CAS still has write effects; field refusal may have a frame-access prefix. A retained interference witness permits sequential observations to pass without a simultaneous valid whole frame. Mapped RW memory, stability, ownership, real IRQ/IRET, safe release and default adoption remain separate obligations. No executable wrapper, build workflow, default route or subject execution is added.
