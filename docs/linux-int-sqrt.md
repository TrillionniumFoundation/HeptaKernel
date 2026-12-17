# Linux LP64 integer square root in HIA

This source exports the original name `int_sqrt` with one unsigned64 argument and one unsigned64 result. For every input N it computes floor(sqrt(N)); the returned value lies in 0..2^32-1, while the external result type remains the original LP64 unsigned long.

The reference is `gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, `lib/math/int_sqrt.c`. The exact original HIA blob is `83a2b8935219c06c846d42b9895727f15c524522`; its bytes are unchanged. The source relation retains the complete 241-byte original C function and all eight block mappings, along with complete Linux headers for the declaration, zero-based __fls and the x86 word-width selection.

## Algorithm and proof

Inputs 0 and 1 return immediately. For all other inputs, six fixed OR/right-shift stages smear the highest set bit downwards. The source extracts that bit and selects its even-indexed position, yielding the same initial mask as `1UL << (__fls(N) & ~1UL)`.

Each subsequent round decides one root bit using the original trial, shift, unsigned comparison and conditional subtraction. The proof tracks an accepted root prefix P and residual X=N-P². It establishes the full interval P²<=N<(P+2^(k+1))², preserves it at the next stage, and reaches the exact floor-root interval after at most 32 rounds. Every reachable addition is in range and every subtraction is guarded.

The final upper square can equal 2^64. The proof uses unbounded integers, and the relevant bit-vector mask interval uses 66 bits. No signed-C-overflow exception or artificial HIA loop bound is added.

## Files and expected ABI

- `compatibility/linux-int-sqrt-abi.json` describes the exact scalar ABI and all predicted metadata.
- `compatibility/linux-int-sqrt-source-relation.json` binds complete source fragments, configurations and the recurrence.
- `docs/linux-int-sqrt-proof.md` gives the full-domain induction and range proof.
- `validation/linux-int-sqrt-source-8180/smt/counterexamples.smt2` contains 42 proposed counterexample queries: five word-level checks, 32 fixed-stage linear induction checks and five known-wrong controls.
- `expected-metadata.hex` in the same validation directory contains the complete predicted 352-byte HIALVW01 section.

The original encoding is u64 type 1, trap effect 8 and view-profile contract 1. There is one global function, no source calls/imports and no external relocations. The original compiler's one internal SysV wrapper call is still expected. Existing compiler profiles, locks and graph effect allowlists remain unchanged.

## Qualification

This is a SOURCE_ONLY package. All solver, compiler, native and CI results are absent. The expected SMT sequence of 37 UNSAT and five SAT answers is not a recorded solver outcome.

The next observer template will permit only two invocations of the unchanged original58c ordinary compiler after a real independent source-review receipt is bound. It will compare full output bytes, the complete ELF and all metadata. A separately reviewed native harness may later validate the unsigned-long calling convention against an independent overflow-safe oracle.

The ILP32 external `int_sqrt64` implementation and the LP64 header's u32 inline wrapper are retained as references only. No second export, ILP32 ABI, live kernel replacement or boot qualification is claimed.
