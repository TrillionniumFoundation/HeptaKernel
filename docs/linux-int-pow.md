# Linux unsigned integer exponentiation in HIA

The new source `src/linux_int_pow.hepta.in` preserves the original public name `int_pow` and signature `u64 int_pow(u64 base, unsigned int exp)` under the selected x86-64 LP64 ABI. The base covers all unsigned64 words and the exponent covers all unsigned32 words.

The exact original C is `gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d:lib/math/int_pow.c`, blob `0cf426e69bdaae6d26058fb19e5ddf1c3ad3421c`. The complete 160-byte function declaration/body and all six HIA block relations are bound in `compatibility/linux-int-pow-source-relation.json`. Full original C and type/declaration references are retained as immutable inputs.

## Behavior

The function returns base raised to exp modulo 2^64. It initializes the result to one and processes the exponent's bits from low to high. An odd bit multiplies the result by the current base, then the exponent shifts right by one and the base is squared. Both multiplications use the existing unsigned64 wrapping operation.

The statement order is unchanged, including the last base square after the exponent becomes zero. The zero exponent returns one, including 0^0. No nonoverflow or small-exponent precondition is introduced.

The full proof tracks the modular invariant r*b^e = B^E in Z/(2^64). It proves both branch updates, exact logical exponent progress and termination in at most 32 iterations. This mathematical bound is not a new runtime loop guard.

## ABI and source shape

There is one function, six blocks, eleven typed instructions, two branches, three jumps and one return. It uses two existing int.mul.wrap statements and one int.shr.checked statement with a u32 count of one. There are no imports, source calls, memory roots or allocation operations.

The two parameter type codes are [1,3] for u64/u32; the result code is 1. The original trap effect is 8 and the view-profile contract is 1. The complete expected HIALVW01 metadata is 352 bytes. Those bytes are predictions, and no existing graph effect allowlist or toolchain profile is changed.

## Validation files

- `docs/linux-int-pow-proof.md` contains the full-domain modular proof and boundary cases.
- `compatibility/linux-int-pow-abi.json` records exact widths, parameter order, effect, metadata and qualification limits.
- `validation/linux-int-pow-source-8180/smt/counterexamples.smt2` has 15 proposed local counterexample queries: ten expected UNSAT obligations and five expected SAT negative controls.
- `expected-metadata.hex`, `fixed-inputs.json` and `validation-plan.json` in that directory retain the exact predicted bytes, source inputs and future validation stages.

The SMT checks include full-u32 progress, full-width multiplication against widened products, exact local C/HIA state and selected exponent/special-base identities. They complement the complete mathematical induction; they do not claim a solver has evaluated the entire loop.

## Current qualification

This package is SOURCE_ONLY. No AST parse, HIA validator/model, solver, compiler, linker, native harness or CI run was performed. Actual objects, solver answers and native results remain absent.

After independent review, the intended compile step is two calls to the unchanged original58c compiler with the same original 43-file toolchain and 120-second per-call bound. A separately reviewed native harness can compare the exact C ABI against the original reference and an independent repeated-multiplication oracle for bounded exponents. No ILP32 calling convention or live kernel replacement is claimed.
