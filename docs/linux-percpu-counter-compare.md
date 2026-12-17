# HIA per-CPU counter comparison

The new [HIA source](../src/linux_percpu_counter_compare.hepta) supplies the numeric plan and exact comparison for Linux per-CPU counters. Its two public entries use the existing link-views profile and the complete original 2,403-byte word helpers. It adds four functions, 27 blocks, 121 statement lines and nine local calls, with no imports. The source is staged for independent review; original model and compiler evidence remain future work.

## Original behavior and numeric interface

The fixed Linux reference is [gregkh/linux at 7595a62d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d). Complete original files, including their license identifiers, are retained in [the input directory](../validation/linux-percpu-counter-compare-source-8180/inputs/linux). The [source relation](../compatibility/linux-percpu-counter-compare-source-relation.json) binds all 14 reference files, the complete original comparison functions and the exact helper suffix.

| Entry | Input | Output | Role |
| --- | --- | --- | --- |
| native_linux_percpu_counter_compare_plan_snapshot | 32 bytes | 16 bytes | Decide whether the rough count is sufficient; return its signed comparison or request a precise sum. |
| native_linux_percpu_counter_compare_exact_snapshot | 16 bytes | 8 bytes | Compare a captured precise total, or the UP count, with the captured right-hand side. |

Both entries return status 0 after filling the output, or status 1 when either view has the wrong exact length. Wrong shapes cause no content loads or stores. Successful calls capture every input word before the first output store. Caller-provided views must be disjoint; a borrow refusal before entry is distinct from the HIA shape-refusal return.

All packed words are little-endian. Signed results use their sign-extended 64-bit bit patterns: positive one, zero, or all ones for negative one. The HIA return value is a shape/computation status, separate from that comparison result.

The plan input contains the complete rough count and rhs in its first two words, then the low 32 bits of the signed batch and the low 32 bits of the unsigned online-CPU count. Its first output word is a route. Route 0 means the second word is the rough result, either +1 or -1. Route 1 means a precise sum is required; the second word is then a zero placeholder and must never be consumed as an equality result.

The exact input contains the precise count and the same rhs. Its sole output word is the three-way signed result. The configuration mapping explicitly selects this entry for both UP comparison functions, where the original explicit-batch wrapper ignores its batch parameter.

## Preserve the original 32-bit product

The original SMP guard compares the signed absolute difference against batch times num_online_cpus(). The complete pinned [cpumask header](../validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/cpumask.h) declares the latter as unsigned int for multiple CPUs and as the unsigned literal 1U in the one-CPU case.

Under the selected 32-bit-int, 64-bit-signed-count profile, C converts the signed batch to unsigned 32-bit before multiplication. The product therefore wraps at 32 bits, and only then is promoted for the signed64 comparison. The HIA implementation follows those stages: two u32 casts, an int.mul.wrap on u32 operands, and a zero-extension to u64. Widening both operands before the multiply would change the original expression.

The source preserves the strict threshold. Only an absolute difference strictly greater than that product allows the rough branch; equality requires the precise path. This matters at zero as well as at ordinary batch boundaries. A rough count equal to rhs cannot take the fast branch because its magnitude is zero and the product is nonnegative.

## Signed comparison and overflow boundary

For any 64-bit pattern X, XOR with the sign bit maps signed64 ordering to unsigned64 ordering. The plan uses that transformation for its threshold and final rough comparison. The exact entry uses it directly for greater-than and less-than and returns equality only when both tests are false. That exact entry performs no subtraction or negation on its count, so its signed ordering is defined for the complete 64-bit domain.

The plan computes count minus rhs modulo 2^64 and conditionally negates the resulting bit pattern modulo 2^64. When the mathematical signed difference is representable and differs from S64_MIN, this is the original C absolute expression. For the minimum bit pattern, the wrapped magnitude remains negative in signed order and the plan requests the exact path. This is the explicitly defined numeric extension, with original-target equivalence still open for overflowing differences and minimum negation.

The fixed Linux Makefile contains -fno-strict-overflow. The [GCC code-generation manual](https://gcc.gnu.org/onlinedocs/gcc/Code-Gen-Options.html) documents its wrapping implications and option interactions. A Makefile and a manual do not identify a particular complete compiler invocation or emitted object. Existing target-C overflow and abs-minimum qualifications therefore remain false until the actual compiler/configuration/output is bound. No original flag, profile or input is altered here.

## SMP and UP projections

For SMP, the trusted caller first supplies the original rough count, rhs, actual batch and the momentary online-CPU observation. If the plan returns route 1, the caller must obtain the original raw percpu_counter_sum total and pass it with the same rhs to the exact entry. The existing HIA sum_smp snapshot defines the compatible numeric summation. The positive-clamped sum entry would change a negative total and cannot be substituted.

For UP, the original header directly compares fbc->count with rhs. Both the normal comparison and its explicit-batch wrapper use the exact entry; no batch or CPU-count observation participates.

The [configuration map](../compatibility/linux-percpu-counter-compare-config-map.json) records these four cases. It does not itself read CONFIG_SMP, select a live export, acquire CPU-hotplug protection, capture an atomic counter, obtain spinlocks or implement the precise sum's online-or-dying CPU iteration. Those remain explicit caller and integration obligations.

## Access bounds and unchanged compiler contract

Plan reads start at offsets 0, 8, 16 and 24; each original helper accesses exactly eight bytes, so the highest input position is 31. Its writes start at 0 and 8, with highest output position 15. Exact reads start at 0 and 8 and its write starts at 0. Every offset is within the exact checked shape.

The original helpers shift by 0, 8, through 56 bits, all below the 64-bit shift limit. The newly authored public control flow has no cycles; only those unchanged eight-byte helper loops remain. These are source-level arguments, not new model executions.

The public two-view ABI uses four machine words per export. The original read/write helpers use three and four words respectively; the largest block parameter list uses six words. The original six-word compiler limit, effects14, contract1, source profile, toolchain lock and operator set are preserved.

The expected object metadata has two 320-byte export records after a 32-byte header, for 672 bytes total. Each record has readbuf/mutbuf parameters, u32 status result, read/write/trap effects and no external call sites. This is a future object expectation, not observed emitted metadata.

## Delivery state

The package binds the complete original C references, existing read/sum/add-batch sources, sum ABI and unchanged compiler contracts. All written text has complete Git byte/hash readback. The repository path observation increases src HIA files from 438 to 439; that count is not a Linux coverage percentage.

Independent source review, a bounded campaign using the unchanged original model, saved-data qualification, original compilation and live integration remain distinct steps. This source delivery performs no AST parsing, HIA parsing, model run, compiler or linker call, native entry, provider/library load, guest run, CI dispatch or runtime activation. Full Linux acceptance remains HOLD.
