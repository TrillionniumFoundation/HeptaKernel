# f10 independent saved-data reader — third source revision

This packet freezes an uncalled third reader source, `a17d9ae0d67532b576e817a85cb5db10d8fe6d66` (123,253 bytes), and recipe `40b212a18806fa31c0d121f84ef2b4c6f5378b83`. The two earlier versions remain stopped after their original failures `a9445c` and `c62a9b`. Their complete evidence is retained under `actual-01` and `actual-02`.

## Strict metadata correction

The second version incorrectly required every memory-shaped operand to have a 64-bit dereference width. All 400 saved instructions and all 309 such operands have now been inspected as data. The original decoder deliberately uses `width: null`, `access: "address"` for LEA. There are exactly six such rows; the 161 actual reads and 142 actual writes all have width 64. The original decoder source and complete enumeration are retained in `actual-02/memory-metadata-diagnostic.json`.

The new predicate admits address formation only at the six fixed offsets 27033, 27040, 27390, 27397, 27516 and 27523. It requires each exact raw encoding, the explicit memory operand in slot 1 of the two-operand LEA, its expected RDI or RSI destination as a 64-bit write, RBP base, exact -1808 or -1296 displacement, null access width and address-only access. Every real read/write still requires a 64-bit qword access. The common address-width, segment, base, absent index, scale, exact integer displacement and absent RIP fields remain mandatory.

Exactly three source spans change: that predicate, the new self file `read_f10_full_caller_saved_v3.py`, and the exclusive `data-03` directory. The new stdout/stderr use `reader-03.*`. All 400-row/409-edge checks, whole source/object identities, 32-function declaration checks, f10 semantics, full trace checks, entry routes, 13 premises, 25 input identities and resource bounds remain unchanged. Of 51 complete declarations, only `raw_graph` and the fixed self-path in `main` differ; 49 complete definitions remain byte-identical.

## Static preparation and execution boundary

The new standard-library preparation started at `b3c2fe`, session 45155, and completed at `e25bc3`, exit 0. It checked the full source and recipe changes in both directions, parsed both sources as AST data, and enumerated the fixed memory-operand metadata without calling a reader or decoder. It read all 27 source/recipe/input files before and after, 5,887,527 bytes, with exact identity and stat equality. Four runtime identities and three new output-path absences were checked; both earlier failure files were re-read unchanged.

The complete 54,821-byte preparation output, original transports, source, invocation and whole readbacks are retained. None of these results is an actual reader pass. A distinct ROOT first-observation gate must precede any invocation of this source. A failure or unknown status stops that version permanently.

The reader remains a fixed saved-certificate inspection, without calling the original author, decoder, interface, proof engine, compiler or target. It supplies no unconditional callee, physical mapping, ownership, hardware atomicity, interrupt, SMP or whole-kernel qualification. All normal-return and physical isolation premises remain explicit.
