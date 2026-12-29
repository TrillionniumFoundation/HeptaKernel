# Linux fixed-point logarithms: scalar HIA v1

## Status and scope

This qualified ordinary scalar component starts from HeptaKernel commit
`36cf255956864e94c83a86ab95d6e43805e4794a`. Its fixed reference is
gregkh/linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` (v7.3.4).

The complete HIA implementation has passed actual ordinary x86-64 qualification:
5,518 correct HIA calls, three distinguishing incorrect-implementation calls,
and 5,521 calls to the unmodified original Linux C. Producer and independent
root public Make saved replays both pass. The original table is bound to all
64 generated HIA constants and to the actual loaded 512-byte readonly C table.
Default runtime adoption is false; full Linux acceptance is HOLD.

The ABI preserves the original integer result and an explicit count of reaching
`WARN_ON(1)`. It does not emit kernel warnings, reproduce the kernel diagnostic
machinery, or integrate a kernel caller. Real warning output and caller
integration remain separate work. This is not a claim of complete Linux
kernel-effect equivalence.

## Public ABI

| Export | Input | Return carrier |
| --- | --- | --- |
| `native_linux_intlog2_v1` | one raw u64 word | warning count in high 32 bits; original intlog2 result in low 32 bits |
| `native_linux_intlog10_v1` | one raw u64 word | warning count in high 32 bits; original intlog10 result in low 32 bits |

Both entries first select `value = raw_value & 0xffffffff`. The low 32
return bits hold the original unsigned numerical result. The high 32 bits
hold the number of reaches of `WARN_ON(1)`, exactly one for selected zero and
zero otherwise. Every raw input with zero low 32 bits therefore returns
`4294967296` from either entry. A selected value of one returns zero with
a zero warning count.

Each public entry explicitly tests zero. Its zero block calls the shared
constant-return warning helper exactly once. The nonzero block calls the
common binary logarithm core. The decimal entry then performs the original
integer scaling. The decimal zero path returns before calling the core,
matching the original early return and avoiding a second warning request.

All five functions declare the trap effect used by checked shifts. The input
bounds below prove every executed shift is legal. There are two exports,
no external imports, no buffer arguments, and no target memory accesses.
Internal helper names are not public ABI exports.

The original-C wrapper converts raw u64 to u32 and executes the unchanged fixed
C. A volatile ordinary host counter records actual reaches of its warning macro.
The wrapper resets that counter immediately before each serial call and combines
the observed count with the original numerical result. Both original entries
have hidden visibility; exactly the two observation wrappers are exported.

## Files and immutable originals

- `tools/author_linux_int_log_v1.py`: strict typed builder and static checks.
- `src/linux_int_log_v1.hepta`: complete self-contained target source.
- `compatibility/native-linux-int-log-v1-abi.json`: versioned contract.
- `compatibility/native-linux-int-log-v1-linux-source-lock.json`: original identities.
- `tests/linux_reference/int_log_v1_locked/lib/math/int_log.c`
- `tests/linux_reference/int_log_v1_locked/include/linux/int_log.h`
- `tests/linux_reference/int_log_v1_locked/lib/math/tests/int_log_kunit.c`

| Upstream file | Bytes | Git blob |
| --- | ---: | --- |
| `lib/math/int_log.c` | 4741 | `8f9da3a2ad3901572a3d48e3393065be4d4be612` |
| `include/linux/int_log.h` | 1295 | `0a6f58c38b61ded3487c02c47dbcc5e08edcf780` |
| `lib/math/tests/int_log_kunit.c` | 2040 | `14e854146cb44e880bba4b93d2f4a78c80a66833` |

The originals are unmodified. Before accepting the table, the author checks
each complete file against its pinned byte length and Git blob identity.
The lock also records SHA-256 and fixed upstream URLs. The source-authoring record retains its original
`compiled_originals: []` stage. Actual C compilation is recorded separately in
`compatibility/native-linux-int-log-v1-host-reference-lock.json` and the immutable
native report, which bind the wrapper, six shims, exact host widths, compiler,
command line and compiled original. Static author/ABI records retain their
source-only counters; they do not summarize the later execution campaign.
Original SPDX and copyright notices remain.
Generated constants derive from the retained LGPL-2.1-or-later logarithm
source.

## Complete table identity

The exact original declaration and complete closing delimiter must be present.
Parsing requires exactly 256 nonempty, four-digit hexadecimal u16 tokens and
a trailing comma. An absent or partial table fails; there is no empty-pattern
success path.

For T and word index g in 0..63, each constant is

`P[g] = T[4g] + (T[4g+1] << 16) + (T[4g+2] << 32) + (T[4g+3] << 48)`.

Every entry is below 2^16, so fields do not overlap and P[g] fits u64.
The check reads all 64 packed constants back from generated HIA text,
requires exactly indices 0..63 without duplicates, and compares all 512
little-endian bytes against the original 256 u16 entries. It separately
checks every index 0..255:

`((P[index // 4] >> (16 * (index % 4))) & 65535) == T[index]`.

Little-endian serialization is an integer audit representation. The target
uses register shifts and masks with no byte-order dependent memory load.
The complete 512-byte table SHA-256 is

`ac3e53d74b7fa800e6906df38eef6afe3e8b76b5b727e565d3226291a7ab251d`.

Lookup masks its input to 0..255, forms word index 0..63 and lane 0..3,
and passes the lane shift unchanged through a balanced tree. A node with
interval [lo, hi) compares against its midpoint and selects the appropriate
half. The invariant lo <= index < hi is preserved. From [0, 64), exactly
six comparisons reach the unique one-word leaf. Extraction shifts are only
0, 16, 32, or 48, all legal for u64. Each lookup visits nine blocks and
executes 33 source instructions including terminators.

## Exact integer equivalence for every public input

Let n be the selected low 32 input bits. At n = 0, the original reaches one
warning statement and returns zero, so both public zero paths return exactly
1 << 32. The following assumes 1 <= n <= 2^32 - 1.

### Highest set bit and normalization

The scan begins with remaining = n and k = 0. At every scan entry,

`remaining = floor(n / 2^k) >= 1`.

While remaining > 1, shifting by one and incrementing k preserve this
invariant. The positive remaining value strictly decreases. At termination,
remaining = 1 and k = floor(log2(n)), after at most 31 advances.

The original `fls(n) - 1` equals k. Thus 31 - k is in 0..31 and

`s = n * 2^(31-k)`, with `2^31 <= s < 2^32`.

The u64 HIA intermediate fits the original unsigned 32-bit type, so no
truncation difference is introduced.

### Indices and the wrapped final interval

The original index is `(s >> 23) % 256`. Since s >> 23 is in 256..511,
a low-eight-bit mask gives exactly the same j in 0..255. Masking j + 1
also matches the original next index modulo 256. Both lookups are exact
by the complete-table proof.

The original difference is

`delta = (T[(j+1) % 256] - T[j]) & 65535`.

The promoted signed subtraction is in -65351..369, within signed 32-bit
range. HIA subtracts modulo 2^64 and then masks 16 bits. Reduction modulo
2^16 yields the same result. At j = 255, the signed difference -65351
becomes delta = 185. Every interval has 185 <= delta <= 369.

### Interpolation and binary result

Let r = s & 0x7fffff, hence 0 <= r <= 8388607. The product is bounded by

`r * delta <= 8388607 * 369 = 3095395983 < 2^32`.

The HIA u64 multiplication and original u32 multiplication therefore give
the same exact integer. Both divide by 2^15 with an unsigned right shift.
The binary result is exactly

`(k << 24) + (T[j] << 8) + ((r * delta) >> 15)`.

For j < 255, interpolation is strictly below
`256 * (T[j+1] - T[j])`. For j = 255, it is strictly below
`256 * (65536 - T[255])`. The full fractional part is therefore in
[0, 2^24). With k <= 31, the entire result is at most 2^29 - 1 =
536870911. It fits the original unsigned int and leaves the warning field
zero. At n = 0xffffffff, the final interpolation is 47359 and the bound
is attained.

The source keeps the original approximation table and integer truncations;
it is not a floating-point or ideal-real logarithm replacement.

### Decimal result

For positive input, the original stores the binary result in u64 before
multiplication by 646456993. The maximum product is

`536870911 * 646456993 = 347063954754230623 < 2^59`.

HIA computes that same product without u64 overflow and shifts right by 31.
The result is at most 161614247, so conversion to the original unsigned
return type would not change it. The warning field remains zero.

These cases cover every raw u64 input because only the selected low 32 bits
affect n. Nonzero high input bits do not suppress the warning for n = 0.

## Structural and execution bounds

The builder registers every function-local value exactly once, including
block parameters. Function signature names describe entry parameters and
are not counted again as SSA definitions. Every block operand must be a
parameter or an earlier definition in that block. Each control-flow edge
is checked against the full target signature, every block has a terminator,
and every internal call names a defined function with the right arity.
Function and block names must be nonempty valid identifiers and unique in
their scopes.

The correct program has 5 functions, 140 blocks and 390 instructions.
These are source counts, not executed counts.

For positive input with highest set-bit index k, the core executes 98 + 7k
instructions including both table calls and terminators. The complete binary
entry executes at most 322 and the decimal entry at most 326. A positive
public call visits at most 85 blocks including callees. Maximum call depth
is three: public entry, shared core, lookup. A zero public call visits three
blocks and executes nine instructions including the warning helper.

These are mathematical bounds on the generated control flow, not compiler
or native-runner measurements. Scan shifts are 1, normalization shifts are
0..31, lookup index shifts are 2, and extraction shifts are 0/16/32/48.
Other fixed shifts are 8, 15, 23, 24, and 31. Every amount is below 64;
no public input can trigger a shift-range trap.

## Single-instruction incorrect controls

`VARIANTS` contains correct plus three controls. A mutation requires exactly
one occurrence of its selected instruction and must alter exactly one
source line. All complete-source hashes must differ.

| Control | Export and raw input | Correct | Incorrect |
| --- | --- | ---: | ---: |
| zero-warning-dropped | binary entry, 0 | 4294967296 | 0 |
| interpolation-dropped | binary entry, 513 | 151042176 | 150994944 |
| decimal-scale-wrong | decimal entry, 5 | 11726780 | 11726779 |

The first changes the shared warning constant from 1 << 32 to zero, affecting
both public zero branches at one definition.

At n = 513, k = 9, s = 0x80400000, j = 0, r = 0x400000,
T[j] = 0, delta = 369. Exact interpolation is 128 * 369 = 47232.
The coarse result 9 << 24 is 150994944; adding interpolation produces
151042176. Replacing only the interpolation instruction with zero gives
the stated difference.

At n = 5, k = 2, s = 0xa0000000, j = 64, T[64] = 0x526a =
21098, and r = 0. The binary value is exactly 38955520. Multiplication
by 646456993 gives 25183068319951360. Dividing by 2^31 gives quotient
11726780 and remainder 26257920. The incorrect constant 646456992
decreases that product by 38955520, more than its remainder and less
than 2^31. The quotient therefore becomes exactly 11726779.

The displayed values follow from the integer calculations above. Each was also
confirmed by a separately compiled and admitted incorrect HIA implementation
and an actual call to the original C during qualification.

## Author API and reproducibility

The public Python interface follows the integer-power package:

- `EXPORTS` contains the two export names.
- `VARIANTS` contains correct followed by three controls.
- `generate(variant="correct") -> bytes`.
- `contract(raw) -> dict`.

On fresh destinations, `--write --report <fresh-path>` generates the source,
canonical ABI and source lock. On existing files,
`--check --report <fresh-path>` requires byte-for-byte agreement with all
three. Both modes verify the originals, complete packed table, strict typed
construction, 17 original KUnit numerical expectations using a static
integer model, and three mathematical control witnesses. Neither mode
invokes a compiler, native library, or guest.

Initial worktree:
`/home/qq/heptakernel-b6dee9659703/int-log-v1/repo`.

Initial static report:
`/home/qq/heptakernel-b6dee9659703/int-log-v1/author-static-write.json`.

Initial generated HIA identity:

- bytes: 36095
- Git blob: `96ea16446a9f82cb1f0e8e61bc48323423085a75`
- SHA-256: `f959dd792a81cba33d3459bcb20f4ab0634f5584a415ab2dea606d5d024b099c`

The initial static author records remain unchanged. The subsequent executable
qualification and public evidence are described below.

## Actual native results and stack bounds

| Observation | Actual result |
| --- | ---: |
| Correct HIA calls | 5,518 |
| Binary entry | 2,758 |
| Decimal entry | 2,760 |
| Incorrect HIA implementation calls | 3 |
| Original Linux C calls | 5,521 |
| Original call attempt/return events | 22,084 |
| Correct binary-entry warning requests | 34 |
| Correct decimal-entry warning requests | 34 |
| Original-C table bytes captured before and after | 512 |
| HIA text bytes | 19,071 |
| HIA ABI metadata bytes | 672 |

The correct build performed two subject compilations and one admission-gate
compilation. The public native Make entry reused that exact build. Each of the
three incorrect variants received its own actual double compilation, admission,
load and distinguishing call; all three results matched the table above.

| Export | Decoded body stack | Entry-inclusive peak | Required unchanged policy budget |
| --- | ---: | ---: | ---: |
| native_linux_intlog2_v1 | 10,024 | 10,032 | 34,192 / 65,536 |
| native_linux_intlog10_v1 | 10,088 | 10,096 | 34,384 / 65,536 |

All four compiled variants have these measured static bounds. The figures are
standalone decoded bounds, including the documented admission reserve, rather
than a claim about integrated kernel caller stacks.

The deterministic case schedule covers all 17 numerical expectations from the
fixed original KUnit source, every table index at two normalization scales,
five interpolation positions per high-scale index, the final wrapped table
difference, all 64 single raw input bits, powers-of-two neighbors, and random
full-width values. It includes 1,544 raw inputs with nonzero high halves, 324
groups sharing selected low halves while retaining different complete inputs,
and 68 inputs whose selected low half is zero. The KUnit numerical vectors were
covered by this campaign; the kernel KUnit runner itself was not executed.

Before and after each actual call, complete loaded HIA/C text is compared with
its ELF bytes. The original C table is also read from the actual loaded library
and compared with every fixed table entry. Journals preserve the complete raw
input, selected function, HIA and C symbol names, actual packed returns,
numerical low words, warning counts, independent expected results and call
order. These journals are retained unchanged.

## Independent replay and publication

Both public saved replay processes passed four static build reconstructions,
eight export-stack paths, 44 deliberately malformed-record refusals and four
execution-blocking probes. Tests cover raw high and low input bits, mode and
symbol bindings, numerical and warning fields, coherent paired incorrect
results, original event order, missing and extra observations, incorrect
implementations, complete loaded text, the loaded readonly C table and the
original compiler command.

Replay permits only the four exactly bound static decodes and paired process
spawns. Each replay made zero new HIA calls, original-C calls, compiler
invocations and library loads. These replay counts describe verification of
the saved acquisition and are separate from the actual native totals.

Run from the repository root, with fresh output paths:

```sh
make -f tools/linux_int_log_v1.mk \
  PYTHON=/usr/bin/python3.14 \
  INT_LOG_AUTHOR_REPORT=/absolute/fresh/author.json \
  check-native-linux-int-log-v1

make -f tools/linux_int_log_v1.mk \
  PYTHON=/usr/bin/python3.14 \
  HIA_CORE_COMPILER=/absolute/qualified/core/native-compiler-rebuilt-2 \
  HIA_DISJOINT_COMPILER_DIR=/absolute/qualified/disjoint \
  INT_LOG_OUTPUT=/absolute/fresh/native \
  native-linux-int-log-v1

make -f tools/linux_int_log_v1.mk \
  PYTHON=/usr/bin/python3.14 \
  INT_LOG_SAVED_REPORT=/absolute/native/report.json \
  INT_LOG_REPLAY_OUTPUT=/absolute/fresh/replay \
  verify-native-linux-int-log-v1
```

An existing qualified correct build can be supplied through
`INT_LOG_BUILD_REPORT=/absolute/build/report.json`. Its source, exports,
libraries and static evidence are still verified in full.

The complete source and evidence publication is retained at
[`validation/native-linux-int-log-v1-20261228`](../validation/native-linux-int-log-v1-20261228/README.md).
The manifest binds all owned original bytes and paths. System tools remain
explicit pinned prerequisites. The public retainer's read-only
`--verify-archive` option checks every archive member without extraction or
target execution.

Kernel caller integration, actual kernel warning diagnostics, guest qualification
and default runtime adoption remain open. Full Linux acceptance remains **HOLD**.
