# Scaled decimal Linux C reference adapter

This reference adapter observes the two complete, unchanged Linux scaled decimal functions at commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It is a source-only fixture at this stage. Actual C compilation, resolved compiler dependencies, ELF validation and native comparisons are pending.

## Interface and admission

The two algorithm wrappers take five physical words: captured-input pointer, input length, raw unsigned 64-bit scale, output pointer and output length. They return an unsigned 64-bit status. The selected original receives the low 32 bits of scale.

Output length must be exactly eight, input length must be between one and 4096, and the bounded input scan must find a NUL. Length checks precede data access. The scan stops at the first NUL; later captured bytes are outside the parsed string. Admission refusals return the unsigned encoding of `-EINVAL` without reading or writing the output.

Buffers are complete, stable, resident, disjoint owned byte ranges. The output is exclusively writable. This fixture does not model user-copy faults, inaccessible pointers, concurrent writes or input/output aliases.

## Observing the original output parameter

Revision 2 reads the complete initial output as eight little-endian bytes after admission and places those bits into an aligned local `u64` or `s64`. The signed conversion uses the explicitly asserted host two's-complement representation. The original C function receives this aligned local address.

After the original returns, the adapter unconditionally writes the local's eight result bytes back in little-endian order and returns the original status converted to `u64`. Successful and failed admitted calls therefore expose the original function's final output-parameter value. The independent model requires the caller's initial bytes to survive every error.

This observes final byte values. It does not establish that the original performed no write, distinguish a write of the same value, reproduce intermediate stores, or provide atomicity. The adapter itself performs eight byte stores after every admitted original call. The aligned local also permits an unaligned owned output range without passing an unaligned typed pointer to the original.

Revision 1 returned immediately on an original error and thus preserved caller output independently of the original local value. Its wrapper, lock and pure check report are retained under the work directory's `reference-fixtures-r1` history and are superseded. No compiler or native target executed revision 1.

## Entry observation

Every wrapper resets a private volatile `u32` counter. After admission and initial-output loading, it increments the counter immediately before calling the selected original function. The observation getter returns that count in the low 32 bits and a fixed zero in the high 32 bits. There is no WARN counter.

The harness must call the getter immediately after each wrapper. Syntax errors and range errors still produce one original entry; only shape or missing-NUL refusal produces zero. This counter describes one logical selected-function entry, including a signed wrapper's possible unsigned helper call within that entry. Wrapper/getter pairs must be serialized.

## Complete source and dependency boundary

The single translation unit directly includes complete original `lib/ctype.c`, `lib/math/int_pow.c` and `lib/kstrtox.c`. Nine original headers remain separate unchanged include files, including the public and private parser headers, argument-count dispatch, ctype and overflow definitions. Eighteen explicit shim files provide host types, compiler annotations and otherwise required declarations. Together with the wrapper, the planned compiler dependency set contains exactly 31 files.

The host lock requires GNU11, unsigned plain char, LP64 widths, no system include search, no libc link, hidden original symbols and no undefined imports. Future compilation must retain the actual `-MD -MF` dependency bytes and resolve exactly the locked 31-member set. The expected dynamic exports are the two reference wrappers and their observation getter.

The compile-only `copy_from_user` support reports all bytes uncopied and does not dereference its pointers. Those original user-copy entry points are neither called nor exported. Unexpanded math macros and unrelated type declarations carry no broader kernel equivalence claim.

The 108 decimal rows extracted from `lib/test-kstrtox.c` are source data from its module-style tables. That kernel test file is not compiled or executed here; its failure rows specify a negative result, while the independent model supplies the precise ordered errno expectation.
