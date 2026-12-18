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
| **Total completed native calls** | **524,477** |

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
`validation/linux-int-sqrt-native-source-8180/expected-stdout.txt`. These values were
frozen before target execution. The actual native stdout now matches all 307
frozen bytes, including the final newline.

## Actual compiler and native results

The fixed HIA source has now been compiled exactly twice with the qualified
standalone compiler. Both original compiler calls exited 0, produced empty
stderr and emitted the same complete 2,848-byte ELF object. The original
saved-byte reader checked the complete canonical object and all 352 independently
predicted ABI metadata bytes.

| Original artifact | Bytes | Git blob |
| --- | ---: | --- |
| Relocatable object | 2,848 | `8ec8aff57f384a1ec1a1a0d59538f5195eb228e7` |
| Complete HIA text | 1,766 | `3d4029a0eb8fee8832d966662faf7b9ef0431c03` |
| Complete ABI metadata | 352 | `0c4b522a389782d8ff2b78abb71202947c571ec7` |
| Linked native executable | 16,648 | `a4146e139213b300bd39479f23bc98437747598f` |

The separately frozen method then performed exactly one GCC build and one
native invocation, both exiting 0. The original outer receipt is `a40438`.
The entire native stdout equals the previously frozen 307-byte result. All
524,477 returns passed both the fixed Linux reference and the independent
oracle, together with 1,048,954 root-interval checks, 65,536 small-domain checks,
11,217,536 enumerated square candidates and 393,215 exact square-boundary
checks. The maximum binary-search depth was 32, and the five cohort totals
and ordered fingerprint `ea821ca3ec7a3ef8` matched exactly.

All three owned-child cleanup records closed with no signals or reaped
descendants. The saved-byte linked review independently located the single
`int_sqrt` export and compared all 1,766 HIA text bytes and all 352 metadata
bytes against the original object. There are no external object relocations,
and the linked executable's stack is nonexecutable. The export has parameter
code [1], result code 1, effect mask 8 and contract 1.

The original compilation evidence is retained under
`validation/linux-int-sqrt-native-source-8180/actual-compile/`.
The original native report, outer receipt, saved-byte review and complete
delta transport are retained under
`validation/linux-int-sqrt-native-source-8180/actual-native/`.
Original source, fixture, reference, proof and pre-execution expectations remain
unchanged. The old directory's unobserved read-only preflight remains a separate
historical unknown; the recovered directory's results do not supply its missing
terminal or claim that its lost files survived.

This component now has two original compiler calls, one GCC build, one native
invocation and zero guest entries. The source proof covers the mathematical
input domain, while this actual C ABI fixture covers the declared finite
cohorts. The historical SMT plan has not been executed. No ILP32, separate
int_sqrt64 ABI, live kernel, boot, SMP or whole-Linux acceptance is established.
The pinned host tools and helpers do not constitute a hermetic host SDK.
