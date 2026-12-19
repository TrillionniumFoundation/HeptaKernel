# f10 independent saved-data reader — second source revision

This is a separate, uncalled revision of the first reader. The first reader `142acfd6e2a1c250bf257001e36a058580bb7137` failed once at original terminal `a9445c`; its complete actual evidence remains under `actual-01/READY.json` (`654a01e2b447a5ec692aa24b19b87088b8dc1d5e`). It is never rerun.

The new source is `20be031d2ec76cb4998b1330348515f2c1c25a0b` (121,826 bytes). The new frozen recipe is `018575e34e5a652bb6337a49d62d40cdcfb4b0a2`. There is no successful independent reader result for this revision yet.

## Exact change

Three complete source spans change. The whole-module declaration regex now accepts the HIA entry identifier token `[A-Za-z_][A-Za-z_0-9]*`, admitting the existing `f33 entry(b0)`. The new method uses its own `read_f10_full_caller_saved_v2.py` identity and writes only to fresh `data-02`; stdout/stderr use `reader-02.*`.

The explicit 32-function and unique-name requirements, whole HIA source pin, full f10 function extent/hash, all 25 data inputs, finite semantic predicates, full-u64 call witnesses, 13 premises and resource bounds are unchanged. Source AST inspection confirms 51 complete declarations; only `source_join` and the fixed self-path in `main` change. The other 49 complete definitions are byte-identical.

The complete old/new source and complete old/new recipe transformations were checked in both directions. The declaration data comparison finds 31 old matches and 32 new matches, with only f33 added. All 31 previously matched whole functions retain their exact bytes and offsets. This is a lexical saved-source check, not a call to either reader.

## Static preparation

A new bounded standard-library preparation, original terminal `541a77` exit 0, parsed both reader sources as AST data. It read all 27 new-version source/recipe/input files before and after, 5,884,835 bytes, with matching whole identities and exact stat strings. It checked the four unchanged runtime identities and required all three new output paths absent. It also re-read the old source, old recipe and first failure unchanged.

The preparation did not import, evaluate or call either reader, any saved author/decoder/interface method, or any target. Its complete source, invocation, original tool result and 46,709-byte static report are retained.

A new explicit ROOT first-observation gate is required before invoking this source. Failure or unknown status stops that version. Success requires its original successful terminal, complete streams, complete report and all 26 afterreads, together with absence of every failure marker. No source review or successful preparation substitutes for that actual evidence.

## Scope

This remains an independent saved-certificate review of the fixed f10 relation. It does not establish unconditional callee behavior, mapping/ownership, hardware atomicity, IRQ/SMP behavior, target execution or full-Linux qualification. Every original strong premise and live-parent/outer physical separation obligation remains in force. Neither this packet nor the first failure changes any kernel qualification.
