# Three scalar math components: original SMT and finite native ABI validation

This source package connects int_sqrt, gcd and int_pow to an executable validation plan. It does not contain executed results. A single fixed workflow matrix will keep each module's original streams, process status and failures independently.

The three complete original Linux C files remain byte-identical. Separate short translation units rename the public reference symbols, then include those files. The standalone headers supply only LP64 types, declarations, exports, swap and an explicit true static key. The original generic __fls and __ffs headers are copied unchanged. The gcd campaign compares both the original fallback and FFS branches; it does not claim to exercise a live Linux static key.

The C harness calls each unchanged original58c object through the public C ABI. The independent C oracles are exact128-bit-square binary search, remainder Euclid, and a high-to-low exponent scan with exact128 products reduced modulo2^64. A separate Python saved-data reader recomputes each answer using math.isqrt, math.gcd or modular pow. Neither data reader executes HIA or native candidate code.

There are 1772 regular sqrt cases, 2496 gcd cases and 2528 int_pow cases, plus three deliberate wrong-semantics controls per module. These are counts derived from loop bounds, not observations. Every input and result is printed as a complete JSON row. Extreme values, power/square neighbors, zero cases, sign-bit words, full-width exponents and deterministic additional words are retained. Full stdout is bounded by1MiB and preserved even on failure; the final receipt alone never replaces the original rows.

The original SMT suites are retained exactly: sqrt42 queries (37 expected UNSAT,5 expected SAT), gcd19 (14+5), pow15 (10+5). Original sqrt/pow have ordered status streams without echoes; attribution uses the immutable source ordinal and the five original exact witness tables. GCD has19 exact original echo markers. The generic output parser and bitvector conversion reuse five complete definitions from the reviewed hweight data reader.

Native finite conformance is distinct from the all-input source proofs and solver obligations. It does not prove the compiler generally correct, qualify ILP32, or activate a kernel provider. The original43-file58c toolchain, original observer gates and120-second per-compiler limits remain unchanged. No fixture enumeration, AST parsing, model, solver, compiler, native harness or workflow was run during this preparation.
