# SWAB finite native ABI inputs

This inactive package provides the complete C harness, four small reference translation units, six unchanged original Linux headers, three declaration/spelling shims, and a pure saved-output reader. It does not compile or run any candidate.

The HIA symbols are called using exact x86-64 LP64 unsigned-int and unsigned-long-long signatures. Five original reference routes are compared on every input: the complete original constant macro, generic public dispatch, compiler builtin, 64-through-32 branch, and fixed original x86 assembly. The original headers and function bodies are not edited. Only documented branch macros and new external reference wrapper names are introduced. The generic asm shim remains empty; the architecture TU includes the exact original x86 header before the UAPI header. The typedef and bits-per-long declarations are exact original bytes.

The C oracle reconstructs bytes in a loop. The saved-data reader uses independent exact-width byte serialization and rejects incomplete, duplicated, reordered or extra rows, incorrect width/fields, a failed Linux branch, failed mutations, unknown SMT answers and wrong counterexample values. Its six original data parsing helpers are unchanged; four complete inverse patches recover the reviewed original math reader.

The finite recipe contains 1,232 ordinary u32 cases, 2,320 ordinary u64 cases and two explicit wrong-result controls per width. These are source-derived counts, not execution counts. Every case includes all five reference outputs, the HIA output and independent oracle. The source-derived whole stdout bound is 879472 bytes, within the unchanged 1 MiB reader limit. The original 60-second per-query and 600-second SMT process limit, 120-second compiler/build/native limits, 128 MiB artifact limit and 24 MiB export cap remain unchanged.

This package is ready for an independent source review and subsequent binding into the established measured-environment integrated CI. Actual ELF, compiler, solver, executable and native receipts are absent. The source-level mathematical proof is separate from any future finite execution evidence.
