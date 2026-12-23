# Linux old-timeval64 values, ordinary V1 source

This component converts a supplied signed64 nanosecond value using the semantics
of Linux `ns_to_kernel_old_timeval`, restricted to the 16-byte x86-64 LP64 layout.
It exports one ordinary HIA function:

```text
native_linux_ns_to_kernel_old_timeval_v1(raw:u64, output:mutbuf) -> u64
```

The source is closed `hepta.hia.program.disjoint.v1`, with no imports. Its four
functions, 22 blocks and 98 instructions fit the unchanged ordinary compiler
limits. The component-owned evidence is source interpretation and independent
mathematical testing. Native compilation, object admission, host execution and
saved replay are separate parent-harness work. Full Linux acceptance remains
**HOLD**, and this component does not enable a default-runtime syscall route.

## Pinned Linux semantics

The Linux source lock records complete reference files at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, already present under
`tests/linux_reference/time64_locked`. Their byte lengths, SHA-256 identities and
Git blob identities are checked before authoring. The relevant implementation is
[`kernel/time/time.c`](../tests/linux_reference/time64_locked/kernel/time/time.c):
`ns_to_kernel_old_timeval` occupies lines 482–492, including its export, and calls
`ns_to_timespec64` at lines 535–555. The pinned
[`time_types.h`](../tests/linux_reference/time64_locked/include/uapi/linux/time_types.h)
declares the old timeval's two kernel-long fields. The lock also binds the full
[`time64.h`](../tests/linux_reference/time64_locked/include/linux/time64.h) and
[`vdso/time64.h`](../tests/linux_reference/time64_locked/include/vdso/time64.h).

For the signed integer `n` represented by `raw`, successful conversion computes:

```text
tv_sec  = floor(n / 1000000000)
tv_usec = (n - tv_sec * 1000000000) // 1000
```

The remainder is nonnegative before division by 1,000. Consequently, negative
submicrosecond values use the earlier second and nonnegative microseconds.
The represented duration is rounded downward to a microsecond; it differs from
the original by 0–999 discarded nanoseconds.

| Input nanoseconds | `tv_sec` | `tv_usec` |
| ---: | ---: | ---: |
| -9223372036854775808 | -9223372037 | 145224 |
| -1000000001 | -2 | 999999 |
| -1000000000 | -1 | 0 |
| -1001 | -1 | 999998 |
| -1000 | -1 | 999999 |
| -1 | -1 | 999999 |
| 0 | 0 | 0 |
| 999 | 0 | 0 |
| 1000 | 0 | 1 |
| 1000000000 | 1 | 0 |
| 9223372036854775807 | 9223372036 | 854775 |

Every raw u64 word denotes a valid signed64 input. All of them succeed when the
output has the required shape. The resulting seconds are within
`-9223372037..9223372036`, and microseconds within `0..999999`. No saturation or
arithmetic-overflow refusal is needed.

## ABI and refusal behavior

| Item | Contract |
| --- | --- |
| Scalar input | Complete signed64 bit pattern carried by `raw:u64` |
| Output view | Exactly 16 bytes |
| `tv_sec` | Bytes 0–7, signed64 little-endian |
| `tv_usec` | Bytes 8–15, signed64 little-endian |
| Success result | u64 zero |
| Shape refusal | EINVAL, u64 `18446744073709551594` |
| Parameters | HIA codes `[1, 7]`, three scalar register words |
| Result | HIA code 1 |
| Effects | `write,trap`, mask 12 |
| Metadata contract | 1 |

The public entry checks exact output length before conversion, helper calls or
memory access. Both shorter and longer buffers are refused with every byte
unchanged. EINVAL is a borrowed-view adapter status: upstream Linux returns a
structure and has no output-view length parameter. Time data remains separate
from status, including valid seconds equal to -22 or -75.

Output must remain a valid resident, exclusively owned mutable view throughout
the call, under the existing Disjoint contract. There are no other buffer
arguments and no added public pointer-alias checks. Publication uses byte stores
and has no native alignment requirement. Admission before writing gives logical
refusal preservation; publication is not an atomic memory transaction and does
not promise rollback on a physical memory fault.

Only the x86-64 LP64 layout is supported. The component excludes 32-bit and x32
layouts, clock reads or setting, timekeeping, timers, usercopy, scheduling,
syscall routing and default-runtime integration.

## Bounded construction

The deterministic author emits the conversion and two private fixed-divisor
helpers. It adapts the complete existing byte-store helper from pinned
`src/linux_dirent64_batch.hepta` by function-name substitution alone. It records
both complete helper identities and verifies that inverse renaming recovers the
original bytes. It does not generate machine code or change a compiler,
admission gate, existing ABI or capacity limit.

For nonnegative input, the seconds divider processes all 63 magnitude bits,
from shift 62 to shift 0. For negative input, unsigned subtraction computes
`a = UINT64_MAX - raw`, which equals `-n - 1` and lies in `0..INT64_MAX` even at
`INT64_MIN`. If `a = q * 1000000000 + r`, the result before microsecond
quantization is `(-q - 1, 999999999 - r)`. No signed negation of `INT64_MIN` is
performed.

Both dividers maintain a remainder below their fixed divisor. Doubling it and
adding the next input bit produces a value below twice the divisor. The seconds
divider's intermediate quotient product cannot exceed its admitted magnitude.
The normalized nanosecond remainder is below one billion and therefore fits
30 bits; the microseconds divider processes shifts 29 through 0 with divisor
1,000. Each successful public call executes exactly 63 + 30 division iterations
and two eight-byte publication loops. The 16 publication shifts bring the total
number of checked right shifts to 109. These are bounded source-level counts,
not cycle estimates or timing guarantees.

The author checks all pinned inputs and preflights all existing generated files
before writing any missing output. `--write` accepts byte-identical existing
outputs and refuses conflicting bytes. `--check` regenerates the source, ABI
and Linux lock in memory and requires exact equality.

## Independent model and common corpus

The reference model uses unbounded Python integers. It first floors the whole
signed duration to microseconds, then applies `divmod(total_microseconds,
1000000)`. It neither imports the author nor implements the HIA bit scan or its
unsigned negative-input transformation. Separate model laws check equivalence
with Linux's normalize-then-truncate order, the 0–999 ns quantization residual,
monotonicity, microsecond translation, and positive/negative relationships.

The common `selected_cases()` interface yields dictionaries containing `id`,
`entry`, `args` and `output_index`. The only export has output index 1.
`expected(case)` clones every buffer and returns `(status, complete_args_after)`.
This interface is shared with the parent's native harness.

The corpus contains 2,058 vectors: 1,799 successes and 259 exact-shape refusals.
It includes signed endpoints, second and microsecond boundaries, every single
set and cleared raw bit, equal low words with different high words, 1,024 seeded
full-word random inputs, and 128 random microsecond boundaries with three
neighbors each. Shape cases cover lengths 0–32 except 16, plus 63, 64, 255, 256
and 4096, across seven representative scalar inputs. Initial output bytes vary,
and every complete output is compared, including all refused bytes.

## Source controls and evidence

Run the component-owned checks from the repository root:

```sh
python3 -I -S -B tools/author_linux_timeval64_values_v1.py --check
python3 -I -S -B tests/test_linux_timeval64_values_v1_models.py
python3 -I -S -B tests/test_author_linux_timeval64_values_v1.py --output /absolute/fresh/timeval-source
```

The model suite has 10 tests. The source suite has 10 tests and imports the
existing pinned `HiaText` interpreter without editing it. It executes the actual
new source against the full corpus, visits every function, checks all status
words and output bytes, and requires zero loads throughout. Shape refusals must
call no helper and perform no store or conversion shift. Every success must
write exactly 16 bytes and execute exactly 109 checked right shifts.

Additional source checks cover 197 seconds-divider magnitudes, 164
microseconds-divider inputs, 65 complete-buffer storage cases at varied offsets,
and 28 public calls with different initial output patterns. Fifteen semantic
mutants have explicit observable witnesses for negative flooring, remainder
normalization, signed minimum, missing high bits, exact division equality,
microsecond units, output shape, field width and offsets, errno encoding and
status/data separation. Unknown source operations and functions fail closed.

The fresh output directory contains `report.json`, complete observations in
`source-observations.jsonl.gz`, and all witnessed mutant HIA sources. The report
records complete byte identities and modes before and after execution for the
enumerated component and pinned inputs. An audit hook denies native execution
and writes to those inputs. Temporary author-output tests operate only on their
own private fixtures. This receipt does not claim a snapshot of unrelated files
being edited concurrently.

All component-owned checks report zero HIA compiler invocations, zero native
subject calls and zero guest runs. Source interpretation establishes behavior
under the interpreter's semantics; actual compile/native/replay qualification
belongs to the separate shared harness receipts.
