# Executed native bitmap_onto source publication

The separate native campaign completed successfully on 2026-12-28.

- Exact original HIA and all 78 source inputs retained.
- 240 files in the private source pool unchanged throughout the final campaign.
- 15 data/format-control tests passed; 235 refusals rejected; 1280 synthetic observations (not native calls).
- 3,984 original source cases plus all 128 original literal cases, eight alignment classes.
- Two actual subject compilations and the retained prelink/stack admission checks.
- HOST: 32,896 completed native calls, 16,448 per export, one sealed native library load.
- SAVED: 32,896 saved observations rechecked, zero new subject/compiler/decoder/library-load calls.
- Zero guest executions; default_runtime_integrated=false; full Linux acceptance HOLD.

The first attempt is retained separately as FAIL before any subject calls. Its decoder rendered the exact bytes f3 aa as `rep stos BYTE PTR [rdi],al`, while the existing stack model expected the explicit implicit-ES spelling. The private runner now accepts only that exact byte/text equivalence. The stack analyzer and capacity policy are unchanged. Five registration/source edits plus this one format edit have a complete inverse to the original parent runner.

The original SOURCE20 performance gate remains BLOCKED. Compiled native correctness does not alter that resource budget.

This commit publishes the frozen source and actual execution receipts. The complete raw before/after observations, journals, both attempted build trees, both frozen source pools and toolchain inputs are retained on the execution host and are being packaged as a subsequent complete archive publication. The original failed attempt is not replaced by a successful receipt.
