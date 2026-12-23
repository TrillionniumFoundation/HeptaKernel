# Supplied-value Linux clocksource limits

## Contract and source

This module supplies three numerical results from Linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The source candidate, full Linux files, and original mathematical reference and 4,910-row corpus are retained unchanged. The standalone source stage does not read a clock, access a device, change a clocksource object, enter a guest, or integrate a syscall.

The original candidate preparation is recorded separately. Its draft documents and ABI qualification.stage field remain historical source-candidate descriptions; actual control outcomes belong to the external execution report. Source interpretation is not compilation or native qualification.

| Export | Input | Result |
|---|---|---|
| native_linux_clocksource_max_adjustment_v1 | One raw u64 multiplier | floor(low32(mult) * 11 / 100), returned as a raw u64 |
| native_linux_clocksource_max_raw_delta_v1 | One complete u64 mask | (mask >> 1) + (mask >> 2) + (mask >> 3) |
| native_linux_clocks_max_nsecs_v1 | Four raw u64 values: multiplier, shift, max adjustment, mask; one exact 16-byte mutable output | Status zero and two little-endian u64 outputs: max_nsecs at 0, max_cycles at 8 |

The first two signatures each use one scalar ABI word. The final signature uses six flattened ABI words: four scalars and a pointer/length view. The existing Disjoint profile, compiler lock, metadata contract, capacities, and result type are preserved. Scalar exports have effects(trap); the mutable export has effects(write,trap). There are no imports, allocations, returned views, booleans or hidden input buffers.

## Exact arithmetic and errors

The adjustment numerator is formed after low32 normalization and widened multiplication. Its largest quotient is 472,446,402, already representable in u32.

The raw threshold preserves three separate logical right shifts. For mask 7 the result is 4; floor(7 * mask / 8) would instead be 6. The output may exceed signed INT64_MAX and remains unsigned data.

The mutable export checks output length 16 first. It then normalizes multiplier, shift and max adjustment independently to low32, rejects a normalized shift of 64 or greater, and rejects a zero denominator after the u32-wrapped sum. A zero mask does not bypass either admission check. Refusal returns raw word 18446744073709551594, representing EINVAL, without any stores or divider calls.

For admitted arguments, with M = 2^64 - 1 and U = 2^32:

- denominator = (mult + maxadj) modulo U;
- effective multiplier = (mult - maxadj) modulo U;
- max_cycles = min(floor(M / denominator), complete mask);
- product = (max_cycles * effective multiplier) modulo 2^64;
- max_nsecs = (product >> normalized_shift) >> 1.

The two additions/subtractions use the original u32 wrap before division and conversion. The multiplication wraps as a u64 before either shift. The optional Linux max_cyc pointer is represented by always returning both words; a caller may ignore the second word. The original clocksource_cyc2ns expression operates on unsigned words before its s64 return; the surrounding u64 max_nsecs preserves the selected x86_64 kernel word representation. No arbitrary host signed-shift semantics is substituted.

The original C has no defined division-by-zero or oversized-shift result. The explicit shape, shift and denominator refusals are the supplied-value adapter boundary. No mask-contiguity assumption or maxadj <= mult restriction is added.

Every normal negative return preserves the entire output root. Successful publication consists of sixteen checked byte stores after admission and calculation. It is not a hardware-atomic transaction. The caller must provide one resident, exclusively borrowed mutable byte view. Source tests compare full synthetic allocations, prefix/suffix guards and every output byte; they do not prove physical mapping or alias ownership.

## Exact derivations and typed interpretation

The 9,449-byte HIA remains four functions, 14 blocks and 150 instructions. The private divider is derived by the same 15 complete text edits from the pinned ktime unit divider, with its new private name. Reversing those edits reconstructs the entire 5,278-byte parent, including all three unchanged functions.

The divisor remains a carried u64 whose admitted value is in 1..2^32-1. Each of 64 rounds reads bit 63 down to bit 0. The remainder stays smaller than the divisor, and the next candidate is below 2^33. The quotient prefix is representable at every step. The complete prior mult/shift typed interpreter is preserved as a data fixture; ten explicit changes adapt signatures, public export list, local call graph, block bound, fuel and observation fields. Its full inverse is checked without importing or executing the fixture.

The parser checks complete signatures/effects, block-local SSA, every edge's types, reachable blocks, complete call arity, store effects, checked shifts, constants, and the exact acyclic four-function call graph. It does not delegate HIA division to the Python reference.

| Entry | Transitive instruction bound | Block bound |
|---|---:|---:|
| Adjustment | 1,103 | 196 |
| Raw threshold | 9 | 1 |
| Max nanoseconds | 1,205 | 200 |
| Private divider | 1,096 | 195 |

The divider cost is 904 + 3 * subtraction_steps. Its maximum is 1,096. The mutable entry adds 109 outer instructions and five outer blocks. At most two local interpreter frames are active. These are bounded interpreter costs, not machine stack results.

## Planned controls and retained evidence

The source package declares 28 explicit files. The new author preserves its original candidate author as a complete data fixture, keeps the old checks through a renamed function, and adds full canonical ABI/lock equality, 16 exact byte/mode pins, whole divider/interpreter inverses and explicit source paths. The two original reference/corpus modules and original HIA/ABI/lock bytes stay unchanged.

Ten author/source controls check complete identities, full derivations, the three signatures, Linux arithmetic/type/division definitions, unchanged toolchain limits, store dominance, exact closure, and six retained source/pin/mode refusal copies.

Sixteen model/text controls cover the original 4,910 cases, all 20 literal goldens (11 scalar observations plus nine mutable examples at eight offsets), complete roots and guards, error order, u32 aliases, the untruncated mask, quotient inequalities, threshold floor remainders, 81 private-divider traces with all 65 loop states, wrapped arithmetic, every shift 0..63, all output sizes, untyped argument refusal, 22 actual parsed-text semantic mutants, 22 typed-parser refusals, seven wrong-algorithm witnesses, exact fuel limits and deterministic duplicate-stimulus retention.

The exact outer driver uses Python -I -S -B with an execution barrier and a fresh explicit temporary directory. It retains declared and actual reads separately, full before/after byte/mode inventories, original stdout/stderr, all observations and failed controls. No C/HIA compiler, decoder, gate, native load/call, network, child process or guest is allowed. The original candidate and previous mult/shift cohort are not modified or re-executed. Full Linux acceptance remains HOLD.
