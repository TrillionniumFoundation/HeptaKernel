# Linux calendar64 values, ordinary V1 source

The closed HIA component implements the pinned Linux `mktime64` expression for
six supplied calendar fields. Its public function is:

```text
native_linux_mktime64_v1(year:u64, month:u64, day:u64,
                        hour:u64, minute:u64, second:u64) -> u64
```

Each incoming word is reduced to its low 32 bits, matching the upstream
`unsigned int` parameter boundary. The return word contains the two's-complement
encoding of signed64 seconds directly. It is time data, with no separate status
or errno channel. All six-word u64 inputs have a defined result under the pinned
integer contract.

The generated source has four functions, 21 blocks and 131 instructions under
the unchanged `hepta.hia.program.disjoint.v1` ordinary compiler profile. It has
one export, no imports and no buffer operations. Component-owned validation
interprets the actual HIA source; native compilation, stack admission, host
execution and saved replay belong to the parent harness. Default-runtime
integration remains false and full Linux acceptance remains **HOLD**.

## Complete source pins

The author checks complete files from Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` before generating any output:

| Reference file | Bytes | SHA-256 |
| --- | ---: | --- |
| `tests/linux_reference/time64_locked/kernel/time/time.c` | 27,895 | `ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e` |
| `tests/linux_reference/time64_locked/include/linux/time64.h` | 4,793 | `4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1` |

The implementation and export are at lines 461–480 of the complete pinned
[`time.c`](../tests/linux_reference/time64_locked/kernel/time/time.c).
[`time64.h`](../tests/linux_reference/time64_locked/include/linux/time64.h)
defines `time64_t` as a signed64 type. The
[Linux source lock](../compatibility/native-linux-calendar64-values-v1-linux-source-lock.json)
records the complete-file byte, SHA-256 and Git blob identities, upstream paths
and immutable source URLs. The ordinary compiler lock is independently pinned
to SHA-256 `c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04`.

This is an implementation of the supplied-value helper, with its 32-bit
two's-complement interpretation of the cast to `int` in the month branch. It
does not evaluate the rest of the kernel translation unit or claim that every
included kernel dependency has been ported.

## Exact integer semantics

Let `U32 = 4294967295`, and write `u32(x) = x & U32`. First normalize all six
arguments using `u32`. With those normalized fields, the month and year
transformation is:

```text
mon = u32(month - 2)
if mon == 0 or mon >= 2147483648:
    mon = u32(mon + 12)
    year = u32(year - 1)
```

The condition reproduces `0 >= (int)(mon -= 2)`. Its behavior for large
nonnormal month values depends on bit 31 of the transformed month. A check
limited to January and February would change the pinned C behavior.

The expression before the cast to `time64_t` is unsigned32:

```text
month_days = u32(367 * mon) // 12
group = u32(year // 4 - year // 100 + year // 400 + month_days + day)
year_days = u32(year * 365)
days = signed64(group) + signed64(year_days) - 719499
seconds = ((days * 24 + hour) * 60 + minute) * 60 + second
```

The HIA source masks after every unsigned32 arithmetic operation in that group.
Both values widened to signed64 are nonnegative unsigned32 values; they are
zero-extended. The separate `year*365` product is evaluated at unsigned32 width
before it joins the widened sum. Likewise, `367*mon` wraps before division by
12. Moving either product to an unbounded integer domain changes results.

For example, the independent pinned-expression model gives these deliberately
nonnormal results, which the source corpus checks:

| Six supplied fields | Signed result in seconds | Arithmetic obligation |
| --- | ---: | --- |
| `(0, 1, 1, 0, 0, 0)` | 461011162003200 | Year decrement wraps from zero to `U32` |
| `(2000, 2147483650, 1, 0, 0, 0)` | 15462831571200 | Transformed month equals the signed32 minimum bit pattern |
| `(4294967295, 3, 1, 0, 0, 0)` | 461011135564800 | `year*365` wraps independently |
| `(1970, 3, 4294967295, 0, 0, 0)` | 4924800 | Parenthesized unsigned32 group wraps before widening |
| Six copies of `18446744073709551615` | 476735000290995 | All arguments normalize to `U32` |

These are exact integer-expression results. They do not define an ideal
Gregorian calendar over every possible unsigned32 year, month or day.

## Calendar and return-value scope

Ordinary Gregorian civil dates in years 1–9999 are independently cross-checked
against Python's proleptic Gregorian date arithmetic. The corpus also checks
century exceptions, divisible-by-400 leap years, all calendar months, dates
before the epoch, the 2038 boundary, and representative wider years. Wider
years and nonnormal fields always follow the pinned C wrap structure rather
than an unbounded calendar formula.

Linux's documented clock-field extensions are preserved:

| Input | Result |
| --- | --- |
| `1970-01-01 00:00:00` | `0` seconds |
| `1969-12-31 23:59:59` | `-1` second |
| `1969-12-31 23:59:38` | `-22` seconds, returned as time data |
| `1969-12-31 23:58:45` | `-75` seconds, returned as time data |
| `2016-12-31 23:59:60` | Same Unix second as `2017-01-01 00:00:00` |
| `1999-12-31 24:00:00` | Same Unix second as `2000-01-01 00:00:00` |

No leap-second table, timezone, daylight-saving rule or date-validity policy is
consulted. There is no rejection for month zero, a non-leap February 29,
oversized clock fields or high raw argument words. Their outputs follow the
integer expression. A result equal to an errno encoding remains a valid time
value; callers must not classify it using a status-return convention.

## ABI

The [ABI record](../compatibility/native-linux-calendar64-values-v1-abi.json)
binds the complete generated source identity and declares:

| Item | Value |
| --- | --- |
| Parameter codes | `[1, 1, 1, 1, 1, 1]` |
| Scalar register words | 6 |
| Result code | 1, a u64 data word |
| Effects | `trap`, mask 8 |
| Metadata contract | 1 |
| Imports / exports | 0 / 1 |
| Buffer parameters / operations | 0 / 0 |

Checked shifts require the `trap` effect. Every shift used by the admitted
public function has a bounded count, so no shift trap is expected for any of
the six-word input tuples. No read or write effect is declared. There are no
views whose alignments or aliases can distinguish extra execution cases.

## Bounded division and signed64 chain

`year/4` is an unsigned right shift by two. Three private constant-divisor
functions implement `/100`, `/400` and `/12`. Each scans all 32 input bits from
bit 31 down to bit zero.

For a scanned prefix `p`, divisor `d`, quotient `q` and remainder `r`, the loop
maintains `p = q*d + r` with `0 <= r < d`. Bringing down the next bit `b` forms
`2*r + b`, which is below `2*d`. One comparison and at most one subtraction
recover the next remainder, and `2*q` or `2*q+1` is the next quotient. All
dividends passed by the public entry have already been reduced to unsigned32.
Thus the quotient, remainder and shift indices stay within their u64 ranges,
and each divider terminates after exactly 32 iterations. The three scans plus
the `/4` shift give exactly 97 checked shifts per public call.

The signed time chain has a simple conservative bound. Both `group` and
`year_days` lie in `0..U32`, so:

```text
-719499 <= days <= 2*U32 - 719499
-62164713600 <= seconds <= 757832059129395
```

The upper endpoint is obtained by substituting the upper bound for `days` and
`U32` for each clock field; simultaneous attainability is not claimed. All
intermediate signed additions and multiplications are within signed64 range.
The HIA wrap operations therefore produce the exact two's-complement encoding
of the C signed64 result, including pre-epoch values. Saturation and an
overflow-status adapter are unnecessary.

## Source validation and evidence

Run the deterministic checks from the repository root:

```sh
python3 -I -S -B tools/author_linux_calendar64_values_v1.py --check
python3 -I -S -B tests/test_author_linux_calendar64_values_v1.py --output /tmp/fresh-calendar-source
```

`--write` creates the three generated outputs after checking every complete
input pin and all existing output conflicts. Identical outputs are accepted;
conflicting outputs are refused before the first write. `--check` regenerates
the HIA source, ABI and source lock in memory and requires byte identity.
Python emits HIA text and JSON only, with no machine-code generation.

The source suite imports the existing unchanged `HiaText` interpreter, pinned
to SHA-256 `622dc52b3257d618d768bee3bbe0e34a4dca71989c624da9eaddfb67289011ab`.
It separately pins both complete independently authored reference/corpus files:

| Input | SHA-256 |
| --- | --- |
| `tests/linux_calendar64_values_v1_reference.py` | `0b7d372bf20ea0baa0f114a72ca5ddefbb93f8e3c1655e8c2ec8c7269e6d5a07` |
| `tests/linux_calendar64_values_v1_cases.py` | `2eae304da41b860f4ac1464d5a2ebef125c6d6049eba97dd480563e332389027` |

The common corpus has 429 distinct six-word argument tuples: 59 negative
results, three zero results and 367 positive results. Ninety-one tuples carry
nonzero high argument words. Cases cover ordinary dates, leap-second and
end-of-day encodings, unsigned products and sum boundaries, the signed month
condition, year zero, low-word equivalence, and seeded random u32/u64 fields.
The API is `selected_cases()`, `expected(case)` returning `(raw_result, args)`,
`clone_args`, `corpus_summary`, and `evaluate(entry, *args)`.

Ten source controls compare every result against that independent oracle,
require all six arguments to remain unchanged, and require zero loads/stores
and exactly 97 shifts on every public call. Separate checks exercise all three
dividers over boundary bits and random unsigned32 values, 19 Gregorian and
extended-clock examples, and 150 high-word invariance examples. Twenty-eight
finite semantic mutants have explicit differing-result witnesses, including
widened unsigned products and sums, the month sign boundary, year underflow,
division equality and missing high bits, calendar constants, and accidental
status returns. Mutant results are source interpretation only.

The fresh evidence directory retains `report.json`, complete compressed
observations and every witnessed mutant HIA source. Before/after byte identities
and file modes bind the 12 enumerated project inputs used by the source suite.
An audit hook refuses native execution and writes to protected inputs; author
conflict tests use separate temporary fixtures. The report explicitly records
zero HIA compiler invocations, zero native subject calls and zero guest runs.
Those counts do not substitute for the parent's native qualification, and no
whole-kernel or syscall completion is claimed here.
