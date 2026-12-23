# Linux time64 V1: arithmetic and buffer correctness

This note proves the supplied-value algorithms in
[src/linux_time64_values_v1.hepta](../src/linux_time64_values_v1.hepta)
under their declared HIA word and buffer semantics. The reviewed source is Git blob
`e47232fcc904c97aa5c8feffaf68f7e855a2cfc0`, SHA256
`5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1`.
The author reproduces those complete source bytes and records the two inherited
byte-loop helpers separately. The proof concerns these algorithms and admission
order; compiler correctness and emitted-object execution need their own evidence.

The Linux target is commit
[7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/torvalds/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
Primary definitions are in
[include/linux/time64.h](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/time64.h),
[include/vdso/time64.h](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/vdso/time64.h),
[include/uapi/linux/time_types.h](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/time_types.h),
and [kernel/time/time.c](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/time.c).
Their complete bytes and identities are preserved by the Linux source lock.
Shape and canonical-content admission are explicit adapter contracts; they are
not attributed to extra checks inside the upstream inline functions.

## 1. Word model and statement

Write

- `U = 2^64 = 18446744073709551616`;
- `S = 2^63 = 9223372036854775808`;
- `M = S - 1 = 9223372036854775807`;
- `B = 1000000000`;
- `K = floor(M / B) = 9223372036`;
- `T = 8277292036`.

A u64 word w represents signed value w when w < S, and w - U otherwise.
HIA wrap arithmetic is arithmetic modulo U; its u64 comparisons are unsigned.
Every checked shift below has an amount in 0..63. A timespec occupies exactly
16 little-endian bytes: an eight-byte seconds word, then an eight-byte nanoseconds
word.

Assume each admitted view names its complete resident byte range, input bytes
remain stable, and mutable output is exclusively owned and disjoint from every
other live argument. Read-only arguments may alias. Then every public operation
terminates, preserves every read-only argument, and either:

1. returns its specified result and writes exactly its complete output, or
2. returns the u64 encoding of EINVAL and changes no byte in any argument.

Validation returns boolean false for an invalid time value; EINVAL there is
reserved for an invalid shape or unknown full-u64 mode. It has no output buffer.
The statement does not supply an atomic multi-byte store or physical fault recovery.

## 2. Fixed 63-step division

The private helper receives v in 0..M. At the loop head let k be the remaining
bit count, q the quotient accumulator, and r the remainder accumulator. The invariant is

```text
0 <= k <= 63
floor(v / 2^k) = q * B + r
0 <= r < B
```

Initially k = 63 and q = r = 0. Since v < 2^63, the invariant holds.
For k > 0 the helper reads bit k - 1, whose value b is zero or one.
If P = floor(v / 2^k), the next processed prefix is 2 * P + b.
The candidate remainder r0 = 2 * r + b lies in 0..2*B-1.
Let c be one exactly when r0 >= B. The step sets

```text
q_next = 2 * q + c
r_next = r0 - c * B
k_next = k - 1
```

Thus q_next * B + r_next = 2 * P + b and 0 <= r_next < B, proving induction.
Every processed prefix is at most v, so the quotient after every step is at most K.
The candidate remainder is below two billion, and neither accumulator wraps u64.
Checked shifts visit exactly 62, 61, ..., 0.

After exactly 63 steps, k = 0, so v = q * B + r with 0 <= r < B.
The returned q is the mathematical floor quotient. The public entry recovers r
as v - q * B; that multiplication and subtraction both stay in 0..M.

## 3. Signed nanoseconds to normalized timespec

For nonnegative signed input n, Section 2 gives seconds = floor(n/B) and
nanoseconds = n - seconds*B.

For negative n the raw word is w = U + n. The source forms
a = (U - 1) - w = -n - 1. Because -S <= n <= -1, a lies in 0..M.
In particular, it never needs the unrepresentable signed negation of -S.
Write a = q*B + r, with 0 <= r < B. Then

```text
n = -a - 1
  = (-q - 1) * B + (B - r - 1)
```

The published seconds are -q - 1, and nanoseconds are B - r - 1.
The latter are in 0..B-1, giving exactly floor division of n by B.
Seconds are at least -9223372037 and fit signed64. Wrapped subtraction constructs
their intended two's-complement word. At the minimum signed input,

```text
-9223372036854775808 = (-9223372037) * 1000000000 + 145224192
```

Negative normalized seconds are valid conversion results even though the separate
Linux nonnegative-time validation predicate returns false for them.

## 4. Timespec to nanoseconds and Linux saturation

Admission first requires exact value/output shapes and a nanoseconds word
in 0..B-1. A raw negative nanoseconds word is at least S, so the unsigned
comparison against B rejects it. Seconds admit the entire signed64 range.

For nonnegative seconds, unsigned comparison against K matches signed comparison.
For negative seconds s, the encoded word is U+s. Comparing it against U-K gives

```text
U + s <= U - K  if and only if  s <= -K
```

The two saturation branches therefore implement the pinned Linux rule exactly:
s >= K publishes M, and s <= -K publishes -S. Saturation is successful output.

In the remaining interval, -K+1 <= s <= K-1. For admitted nanoseconds r,

```text
(-K + 1) * B <= s * B + r <= K * B - 1

-9223372035000000000 <= s * B + r <= 9223372035999999999
```

Both endpoints fit signed64. Multiplying the encoded seconds modulo U and adding
r modulo U consequently gives exactly the signed64 encoding of the mathematical
sum. There is no unintended loss of a representable result in this interior.

The boundary saturation is intentionally coarser than exact overflow of s*B+r.
For example, (K, 0) maps to M even though K*B itself fits signed64.
Thus a global split-then-join identity would contradict the target Linux helper.
The normalization proof in Section 3 makes no such identity claim.

## 5. The three validation predicates

The shape gate precedes all field reads. The full-u64 comparison mode <= 2
admits exactly 0, 1 and 2. In particular, a word with high bits set does not
become an accepted mode through truncation.

For any raw seconds and nanoseconds words, the shared predicate checks
seconds < S and nanoseconds < B. These tests are equivalent to nonnegative
signed seconds and canonical signed nanoseconds. After this admission, all
seconds comparisons are ordinary nonnegative comparisons:

| Mode | Additional requirement | Pinned Linux predicate |
| --- | --- | --- |
| 0 | none | timespec64_valid |
| 1 | seconds < K | timespec64_valid_strict |
| 2 | seconds < T | timespec64_valid_settod |

Equality at K or T is false in the corresponding mode.
The selected result is exactly the scalar word 0 or 1.
Malformed time values are boolean false, while shape and unknown-mode refusals
are EINVAL. Every path is read-only.

## 6. Signed comparison without signed subtraction

For a seconds word w representing signed value s, define
f(w) = (w + S) modulo U. If s >= 0, f(w) = s+S without wrapping.
If s < 0, w = U+s, so reducing w+S modulo U again gives s+S.
Therefore f is the strictly increasing map from signed range [-S,M]
to unsigned range [0,U-1].

The private comparison uses unsigned comparisons of f(lhs) and f(rhs).
It returns the u64 representation of -1, 0 or 1, so different seconds have
the correct signed ordering even across the sign boundary and at both extremes.

If seconds are equal, the public entry computes the full difference of canonical
nanoseconds. This lies in [-(B-1),B-1], which also fits the upstream signed-int
result range. Wrapped subtraction supplies its correct signed64 encoding.
It preserves the Linux helper's actual difference, rather than replacing every
nonzero nanoseconds difference by its sign.

A comparison value of -22 is ordinary data: it is written to output8, while
the function returns status 0. The EINVAL return word is used only for admission
failure. The API therefore distinguishes a valid difference from an error.

## 7. Safe addition across the largest second

Both inputs must have seconds in 0..M and nanoseconds in 0..B-1.
Let their fields be (s,a) and (t,b). The source forms

```text
seconds_sum = s + t
nanoseconds_sum = a + b
carry = 1 if nanoseconds_sum >= B, else 0
candidate_seconds = seconds_sum + carry
candidate_nanoseconds = nanoseconds_sum - carry * B
```

Here seconds_sum <= 2*M = U-2, and carry <= 1.
Thus candidate_seconds <= U-1; the u64 addition never wraps.
Also nanoseconds_sum <= 2*B-2, so one carry suffices and
0 <= candidate_nanoseconds < B.

If candidate_seconds <= M, both published fields are the exact normalized sum.
If candidate_seconds > M, the source publishes (M,0), matching the admitted
nonnegative-input saturation behavior of Linux timespec64_add_safe.

The strict overflow condition matters. (M,0)+(0,1) produces (M,1).
In contrast, (M,B-1)+(0,1) carries into seconds and saturates to (M,0).
The first case reaches the largest representable second without overflowing it.

## 8. Buffer safety, unchanged refusals, and termination

Every public entry compares all supplied view lengths with its required exact
extent before calling a field reader. Validation checks its mode before field
reads as well. The other operations read all required fields and finish all
content admission before reaching a publication helper.

The only byte-reading helper runs a width-eight loop. Its callers use offsets
zero or eight into an admitted 16-byte input. With index j in 0..7, each address
is offset+j and lies in the admitted range. Each shift is 8*j, between zero
and 56. The little-endian accumulator places each byte into a distinct eight-bit
position, reconstructing the complete input word.

The byte-writing helper likewise uses width eight and offsets zero or eight.
It stores the low eight bits of the word shifted right by 8*j, so it writes
exactly the specified little-endian word. Output8 receives eight stores;
output16 receives two complete sets of eight stores. No suffix outside those
exact views exists in this contract.

Every explicit EINVAL branch occurs before the first store. Every content
refusal therefore preserves all argument bytes even if it has already read
input fields. Once admitted, calculation performs no new conditional refusal.
Under the resident/stable-view assumptions, the subsequent in-bounds publication
completes and returns zero. This establishes logical admission-before-write;
it does not assert recovery from a memory fault during publication.

The call graph is acyclic. Its longest source-level activation chain is public
entry -> publication helper -> byte-writing helper, with three functions.
The division block loop decreases k from 63 to zero. Byte loops increase j
from zero to eight. All remaining block paths are acyclic. These facts establish
termination and rule out recursive source-call growth. They do not supply an
emitted-machine-code stack-byte bound; that is a separate graph analysis.

## 9. Useful boundary consequences

These rows follow from the arithmetic above. They are mathematical examples,
not additional execution counts.

| Operation and input | Result |
| --- | --- |
| Split -1 ns | seconds -1, nanoseconds 999999999 |
| Split INT64_MIN ns | seconds -9223372037, nanoseconds 145224192 |
| Split INT64_MAX ns | seconds 9223372036, nanoseconds 854775807 |
| Join seconds K, nanoseconds 0 | INT64_MAX |
| Join seconds -K, nanoseconds 999999999 | INT64_MIN |
| Compare (7,0) with (7,22) | status 0, output -22 |
| Add (M,0) and (0,1) | (M,1) |
| Add (M,B-1) and (0,1) | (M,0), saturation |

## 10. Relationship to the retained checks

The [independent model packet](../validation/native-linux-time64-values-v1-20261222/independent-models-r1/summary.json)
records ten passing Python model tests and 2,218 complete-buffer vectors,
including 193 required EINVAL returns and 356 ordinary false validation results.
Its arithmetic oracle uses Python integer division and whole-duration arithmetic.
It does not import the HIA source or its author.

The separate HIA source-control suite interprets the actual source text,
compares complete arguments with that frozen oracle, and includes semantic
counterexamples. Its results must be taken from its own retained execution report.
Finite checks and this general arithmetic proof serve different purposes:
the proof covers the stated integer ranges, while executable checks bind specific
source and test bytes and catch concrete implementation changes.

Neither layer alone establishes compiler correctness, hardware timing, a working
clock source, syscall dispatch, a guest boot, or whole-kernel integration.
The five routines operate on supplied values. Clock syscall ledger entries and
full Linux acceptance require their separate integration evidence.
