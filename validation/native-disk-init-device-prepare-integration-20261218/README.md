# Runtime96 device-preparation integration candidate

This source snapshot integrates the HIA device-preparation owner into the production boot path. It preserves the original 95 objects and 12 compiler profiles, appends one import-free ordinary object, and requires 96 objects and 25 assembly CALL sites. The three bootcall metadata blocks remain 2,656 bytes, eight records and five external calls.

The owner validates exact 512-byte runtime and 256-byte device views before access, clears the device view, publishes readiness and phase 3, and increments the u64 snapshot count with wraparound. It preserves the other 488 runtime bytes. The original snapshot provider and arguments follow the full-u64 success guard. The device view uses the existing external ordinary-RAM reservation and is excluded from ELF loads, resident roots, all four stacks, DMA and snapshot storage.

## Completed evidence

- The four component files and original 429-call component campaign are published in `fe122bf879acd57be911ab58950244c770e6f5b7`.
- The frozen production transport executed 256 native calls with 256 successor admissions and 128 actual-root reuses. It checked complete runtime/reservation contents, guards, original native text and the 36-byte copied production fragment before and after every call. Its successor is a userspace marker before snapshot arguments, so this campaign grants no snapshot, privileged, device or guest execution credit.
- Independent saved-data readback authenticated 170 source inputs and 188 artifacts, regenerated planned cases, reparsed binary observations and replayed all 256 trace rows without native execution. Its initial checker-field error remains in the readback validation record beside the corrected PASS.
- The bounded static campaign checked nine authentic component objects and explicitly unexecuted stubs, both ELF encodings, preserved bootcall metadata and 18 ordinary receipt/physical-contract refusals. It grants no complete predecessor-inventory or guest qualification.
- A source-only correction replaces the invalid 12-entry top-level compiler count with the actual 11-role map plus the separately qualified IRQ profile. The modified runtime binding verifier is absent from all component/transport execution input closures; its four previously exercised static-control functions are unchanged.
- All 11 changed workflows, 127 shell steps, 14 embedded Python blocks and both isolated qualifier entry points pass syntax checks. The new workflow retains the original 21 descriptor campaigns and adds three device campaigns, for 24 campaigns with 42 expected guest boots.

## Qualification boundary

The source files and archived evidence are bound in `source-inventory.json`. The final candidate is published directly from these verified files. Its complete qualification must use a new clean checkout of the published commit; the earlier preparation worktree and its original source-staging attempts remain historical. There is no claim that the preparation tree already contains the final verifier and documentation amendments.

A fresh complete runtime96 build, exact physical and executable binding, four global stack proofs and all 24 campaigns remain pending. The unchanged stack rule is three times the measured native maximum plus 4,096 bytes. The complete current-image runtime matrix and the whole-Linux rewrite remain HOLD.

The runtime95 implementation source remains `d420f7ae9447ef69dd580af6b6b69ca96d3f6b32`. Its 21 individual campaigns passed, but original final aggregation failed on the compiler count. Correction `b21d94a3eaeec9e20b593fd56f4cd1ab9d78d585` is this candidate's parent; corrected aggregation is separately tracked and does not rewrite that failure or create new execution credit.
