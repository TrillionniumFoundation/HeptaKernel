# AND / ANDNOT source package

This is the frozen source-only package for two x86-64 little-endian LP64 HIA in-place bitmap operations. It contains the complete HIA, final C fixture, original Linux C references and macros, ABI, source proof, finite fixture plan, full source relations and exact two-call compiler request.

## Authoritative candidates

- HIA: e462609f2e8eadbbfe43dd5d2a59b08f13d60e8e (7942 bytes).
- Final C fixture: 7d36af9ddded8c01734eaa93e588a2fd46a12f9f (11005 bytes).
- Linux C reference header: 1c4661062ebe2665adb441892088705335b69be5.
- ABI: aae6cda11f4ebbc6209f4f5fe15960f8865c7a60.
- Double-compile method: c1a28fda151434ca31bacb68d233109bdbec7140; exact request 3ba556790cf737a648f3934e8044c9bcae6e8426.

The source returns 0/1 for empty/nonempty legal results and 2 for short nonempty views. It checks both word-rounded extents before data access, returns 0 for nbits 0 before any view-length instruction, clears the complete unused tail of the rounded final word, and accumulates only masked values. Every destination readloan ends before store. The declared source and mutable destination must be disjoint and correctly backed.

The original Linux baseline is 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Both complete generic and public C bodies and BITMAP_LAST_WORD_MASK/small_const_nbits are preserved in the source relation. Word-level equivalence requires the stated little-endian target. Short-view status 2 is an explicit component extension, not a raw Linux bool ABI.

## Planned correctness verification

The final fixture plans 162,034 HIA calls: 146,770 legal successes, 15,228 legal short-view refusals, and 36 separately labelled FFI no-access probes. A per-bit boolean oracle is checked against both original generic and public Linux bodies. Complete buffers are compared. The 254 dirty-padding-only cases separately verify false return and zero padding. The large-count probes through UINT32_MAX deliberately do not have backing for success; they are not valid successful borrowed views.

Pure functions-JavaScript arithmetic checks passed 1,179,648 byte truth/mask equations and 320 word quotient/residue cases. This is authored integer data verification, not HIA evaluation or native evidence. The recorded arithmetic result refers to the tail-asserted intermediate harness; the final harness adds typed unsigned-long initialization in the C reference setup without changing any case or expected count. Both intermediate C files and the exact source changes are retained.

## Execution boundary

No new HIA compiler, GCC, native image or guest process has run. The environment became offline; no shell/subject was retried. The compiler method is a full byte inverse of the existing OR/XOR method after three kinds of literal substitution (four occurrences): source path, source pin, and the component schema/target basename. Its original execution and limits are unchanged.

The local task is /tmp/heptakernel-bitmap-and-andnot-words-8180-01. The compile request requires a fresh compile-01 and the exact original 58c compiler. It permits at most two original compiler calls, 120 seconds each, with a 600-second outer boundary. Full resource admission must be checked in the actual execution environment; no post-offline physical-budget PASS is claimed. Native execution still needs a separate request bound to the actual object. The final C file exists as the Git candidate; the earlier local authoring copy must be refreshed before any native build.

All previous PMM evidence remains untouched. No branch reference is moved by this package, and no blocked workflow, kernel, guest or periodic task is invoked.
