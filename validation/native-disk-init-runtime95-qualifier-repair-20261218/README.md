# Runtime95 compiler-inventory qualifier correction

The frozen runtime source `d420f7ae9447ef69dd580af6b6b69ca96d3f6b32` completed all 21 individual campaigns, including 42 actual guest boots. Its original final aggregation failed because the checker expected 12 entries in `native.compiler_identities`.

The preserved representation has 11 exact top-level roles. The twelfth IRQ compiler and its qualification are stored under `native.timer`. The corrected checker verifies the complete role sets, preserves both predecessor maps, binds the timer kernel identity to the main kernel identity, and independently rereads all 12 compiler files before and after aggregation. It binds the IRQ qualification to the released lock and qualification report and records the combined inventory in the result.

This commit changes the qualifier only. Native HIA, assembly, compiler releases, runtime objects, guest data and stack policy are unchanged. The original failed aggregation remains failed. A separate corrected aggregation must retain its checker, runner, source and input identities and receives no additional native or guest execution credit. Its result is pending at this source-correction checkpoint.

`source-change.json` binds the original and corrected checker. `qualifier.patch` contains the complete source difference. Full current-image runtime-matrix qualification and full Linux acceptance remain separate obligations.
