# R3 map-frame source review

Candidate: `2100c3e1de6f0b8215dea9e0c27cafa8c03d9f68`.

The original c5/R2 complete static build failed its unchanged stack policy. Root reported prepare C=20,952 / required 66,976 and validate C=20,984 / required 67,072; all thirteen retained exports passed. Those results are retained as predecessor failures.

This source candidate moves the original 862-byte map preparation and 1,254-byte result suffix into returned private helpers. The original 189-byte context borrow, whole original map-wrapper call, and loan end remain between them. The actual u32 return is passed to the unchanged suffix through a lexical parameter rename. All seventy other R2 functions remain byte-identical.

The report records complete current-to-R2-to-c14 source reconstruction, retained historical contracts, all six file identities, and the exact bounded builder/workflow/document edits. The twenty-seven other builder functions and every producer, gate, fixed-stack analysis, aggregation, and failure-artifact path remain unchanged. Seven original provider objects and all fifteen exports remain mandatory.

All checks in this checkpoint are hosted JavaScript text/data/hash inspection and exact Git readback. No Python parser, HIA compiler, native gate, subject library, provider, guest, physical operation, or ref update ran. The new complete bounds and all eight behavior object pins remain PENDING. Ordinary proposal success remains separate from physical zeroing, allocation authority, publication, commit, and syscall completion.
