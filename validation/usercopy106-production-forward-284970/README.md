# Strict 106 usercopy production metadata forwarding

Base source: `5a65bec5e3940a3b60f0f99fc36cae65c8146cb2`.

The original full build failed and remains failed. This change adds a separate, strict FIONBIO branch to the preserved 77-object usercopy production binder. It authenticates all eight inventory keys, all 106 source object paths and hashes, the unchanged 77-object prefix, and three userview metadata members at object indices 75, 103, and 105. It delegates complete raw object, text, relocation, and metadata binding to the existing complete-inventory observer. The old `verify_build` entry and the original 104/105 paths are retained.

`source-replay-report.json` records actual local Python AST parse/compile and comparison, with no project imports, native execution, compilation, or guests. All ten other original functions are AST-identical. Specializing the new branch to a non-FIONBIO inventory produces the exact original `linked_binding` AST. `review_usercopy_source.py` is the standalone source-only replay program; the two manifests identify all 39 exact source files it checked. `usercopy-source-review.json` retains the preceding original review receipt.

`production-chain-audit.json` records the source audit of 27 base-binding calls and the 16 unchanged userviews-inventory forwarders from the 93-object layer through the 78-object layer. Four boot selectors are separately owned by the integration thread. No further deterministic kind, count, or inventory-key dispatch gap was found in this bounded source audit. Historical prefix counts are intentionally retained.

The new helper permits an explicitly scoped read-only replay on actual saved objects and ELF images without bypassing or mocking the full verifier. Actual ELF64/ELF32 replay is performed and retained separately by the integration thread. These source checks do not certify a complete runtime, do not change any old build status, and do not claim full Linux acceptance.
