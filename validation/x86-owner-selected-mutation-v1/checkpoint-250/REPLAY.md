# Checkpoint 250: HIA selected mutation

## Source and return contract

`src/x86_owner_selected_mutation_v1.hepta` preserves all 26 predecessor functions byte-for-byte and adds f26. The four inputs are the immutable R80 registration address, exact prior generation, exact held odd epoch, and current raw160 frame address. f26 validates the cell selected by f4, checks the held token again, reads the complete selected frame word once, and performs the cooperating park/take/publication sequence. Only its initially captured frame can be returned by `done(selected)`; subsequent cell samples are comparisons, not replacement return values.

Zero covers all failure classes. Twelve finite cases reach partial-zero and six reach zero after this call has published the owner. Zero authorizes permanent caller quarantine while preserving state. It does not authorize retry, release, reset or reclamation.

## Complete root reviews

The row map binds every complete body and its byte count, SHA-256, Git blob and mode. Root invoked the 20-input author review once and matched its entire 8,001-check result, including the 16,251-check static shape result. Root separately invoked the eight-input independent review once and matched the entire 21,427-check result. The latter includes 13,857 type/SSA checks, 327 CFG/cost/value-flow checks and 3,040 functional-field comparisons over all 380 inputs. The independent review invokes its own BigInt event model; it does not run the author models or old parent checker.

The 380 inputs include all 314 parent inputs plus 66 new ones. The results contain 165 frame returns and 215 zero returns. The new entry closure has a conservative bound of 1,132 IR, 183 blocks and four call frames under the unchanged 65,536/8,192/16 limits. Its largest basic block has 12 assignments plus one terminator.

## RMW effects and remaining limits

A CMPXCHG64 operation remains an RMW requiring writable memory even when the value is unchanged. In particular, the retained token-read-gap case has no changed-value CAS yet still performs a matched zero-to-zero access after an external epoch change. Changed-value counts do not establish readonly access or ownership.

Sequential postchecks do not form an atomic snapshot across separate cells or exclude later interference. Real IRQ provenance, mapping/lifetime authority, terminal completion and default adoption remain open. The unchanged f2.start has 66 assignments plus a terminator and lies outside the f26 closure; this delivery does not claim whole-unit ordinary-VM compatibility. No subject, compiler, native/guest, producer or raw-entry execution is included. The existing execution boundary and whole-Linux coverage are unchanged.
