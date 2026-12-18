# Native qualification fixture for Linux LP64 integer square root

## Fixed public contract

The existing HIA source, `src/linux_int_sqrt.hepta.in`, is unchanged at
Git blob 83a2b8935219c06c846d42b9895727f15c524522. Its single export is
`int_sqrt(u64) -> u64`, under the x86-64 LP64 unsigned-long calling convention.
Every unsigned64 input is admitted. The mathematical result is the unique
r satisfying r*r <= n < (r+1)*(r+1), with the upper square interpreted over
unbounded integers. The result range is 0..0xffffffff; the complete return
carrier is checked as an unsigned64 word.

The full-domain source proof remains in [linux-int-sqrt-proof.md](linux-int-sqrt-proof.md).
This new fixture does not change its HIA, add an iteration limit to the target,
or claim execution of the historical 42-query SMT plan.

## Independent checks and complete input cohorts

The native fixture calls the export once for every declared input. Its primary
oracle uses a 32-round binary search and division, so it does not use the HIA's
bit-spreading or shift/subtract recurrence and never forms an overflowing upper
square. Every actual result is also compared to the complete original Linux
public C body in `tests/linux_int_sqrt_reference.h`.

The reference changes only the public function's storage and symbol name.
Its explicit LP64 highest-bit helper returns 63 minus the leading-zero count.
The original zero/one return precedes that helper, so it is never called with
zero. This is a reference for the numeric Linux recurrence; architecture
dispatch and the separate int_sqrt64 interfaces retain their own scope.

| Cohort | Inputs / calls |
| --- | ---: |
| Every input 0..65535 | 65,536 |
| Squares and immediate neighbors for roots 0..65535 | 196,607 |
| Squares and immediate neighbors for roots 0xffff0000..0xffffffff | 196,608 |
| Complete retained scalar boundary vector | 190 |
| Fixed sequential xorshift64 inputs | 65,536 |
| **Total planned native calls** | **524,477** |

The low-root cohort omits only the negative neighbor of zero. All constructed
squares fit unsigned64, including 0xffffffff squared. Its successor still
fits; the mathematical next-root square 0x100000000 squared is never reduced
modulo 2^64. The upper-root loop counter is unsigned64 and can advance beyond
0xffffffff without wrapping.

Every observed result must satisfy the complete lower and upper root interval.
The largest-root case uses the fact that the next mathematical square exceeds
every possible input word. The small-input cohort independently enumerates
positive square candidates, including the first candidate above the input.
That produces 11,217,536 candidate checks. The constructed square cohorts add
393,215 exact boundary-answer checks. Diagnostics retain the input, actual
return and expected answer on the first mismatch.

The original 190-word edge vector and exact fingerprint/xorshift functions
are retained from the qualified LCM fixture. Their full source fragments and
the original Linux body are recorded in
`validation/linux-int-sqrt-native-source-8180/source-relation.json`.

## Source arithmetic observation

The saved JavaScript arithmetic review has actually evaluated all 524,477
declared inputs using unbounded Newton iteration and full square inequalities.
It also enumerates the complete small square domain and independently checks
division search for all 65,726 boundary and random inputs. It does not parse or
interpret the HIA or execute a compiled image.

The predicted ordered fingerprint is `ea821ca3ec7a3ef8`, and the fixed random
endpoint is `d63028b03dfd593c`. The complete expected JSON stdout is frozen in
`validation/linux-int-sqrt-native-source-8180/expected-stdout.txt`. These are
future native expectations, not observations of target execution.

## Remaining executable validation

The next step is a bounded double compilation with the already qualified
standalone compiler. Its complete original object, all code and the independently
predicted 352-byte metadata must be retained and checked. The expected export
has parameter code [1], result1, effect8, contract1, no imports and no external
relocations. A separately frozen C11 native method can then perform one host
build and one invocation using that exact object.

At this source checkpoint, HIA compiler, GCC, native and guest invocation
counts are zero. Existing all-input source reasoning and the finite fixture
serve different purposes. No ILP32, int_sqrt64, live kernel, boot, SMP or whole
Linux acceptance is established by this package.
