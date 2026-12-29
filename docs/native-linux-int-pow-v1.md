# Linux unsigned integer powers in HIA

This HIA component implements the unsigned numeric contract of Linux `int_pow` at fixed Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Its ordinary x86-64 qualification has passed with 3,145 correct HIA calls, three observed incorrect implementations, and 3,148 calls to the unmodified original Linux C. The producer and an independent root process have both completed the public saved-record replay.

## Numeric contract

| Item | Contract |
| --- | --- |
| Export | `native_linux_int_pow_v1(base:u64, raw_exponent:u64) -> u64` |
| Base | All 64 input bits |
| Exponent | Low 32 input bits, corresponding to the fixed upstream unsigned-int parameter |
| Result | `pow(base, raw_exponent & 0xffffffff, 1 << 64)` |
| Zero exponent | Returns 1 for every base, including `0 ** 0` |
| Overflow | Unsigned multiplication modulo `2 ** 64` |
| Memory / imports | No buffer arguments, memory accesses, imports, state or callbacks |
| Maximum loop iterations | 32 for the correct implementation |

The original raw exponent remains a full u64 in all observations. Normalization is part of the HIA function rather than a caller-side transformation that could hide an exponent-width defect. This two-word interface represents the upstream numeric conversion explicitly. It does not establish a native 32-bit architecture ABI.

The ABI uses parameter codes `[1,1]` and a single u64 return. The checked right shift retains effect mask 8; its actual shift amount is the constant 1. The template contains one function, seven blocks, twelve SSA definitions and eighteen unique block parameters. It uses no recursively invoked helper.

## Whole-domain correctness and termination

Let `B` be the original base, `E = raw_exponent & 0xffffffff`, and `M = 2 ** 64`. At loop entry, the state `(b,e,r)` satisfies

```text
r * b ** e == B ** E  (mod M).
```

Initially `b=B`, `e=E`, `r=1`, so the invariant holds. Write a positive current exponent as `e=2*q+t`, where `t` is either zero or one. The odd branch multiplies the accumulator by `b` exactly when `t=1`; the even branch leaves it unchanged. Both then square `b` and replace `e` by `q`. Consequently the new state has

```text
(r * b ** t) * (b * b) ** q == r * b ** (2*q+t)  (mod M).
```

Every multiplication is an explicit u64 wrapping multiplication. This argument holds for zero, even, odd and overflowing values; it does not assume inverses or a prime modulus. At termination `e=0`, so the returned accumulator equals the required result. The exponent is unsigned and strictly decreases whenever positive, giving exactly its bit length in iterations and at most 32 iterations. Exponent zero takes the direct return path.

## Author and qualification controls

`tools/author_linux_int_pow_v1.py` renders one complete fixed ASCII template. Its `--check` compares the entire HIA and canonical ABI byte sequences. Type, definition and control-flow checks belong to the unchanged native HIA compiler and admission pipeline.

Three incorrect variants were each separately compiled, admitted, loaded and called against the original Linux C:

| Variant | Exact change | Defect being detected |
| --- | --- | --- |
| `initial-zero` | Accumulator starts at zero | Zero-exponent and multiplicative-identity semantics |
| `no-exp-mask` | Entry exponent mask becomes all 64 bits | Incorrect use of high exponent bits |
| `multiply-add` | Odd accumulator multiply becomes wrapping addition | Incorrect recurrence |

Each variant changes exactly one identified source site and has a distinct complete source identity. The negative implementations have the same callable ABI and are test fixtures, not production candidates.

## Actual executable qualification

The correct production source is 1,327 bytes, with SHA-256
`b1ffc1b49d32c938456e2cc7a1fe3eeb4e2cee0c582b04122ffc75883aae9158`.
The unchanged compiler pipeline performed two subject compilations and one
admission-gate compilation for the production build. The public native Make
entry explicitly reused that build; each of the three incorrect variants then
received its own complete compilation and admission.

| Measurement | Observed result |
| --- | ---: |
| Correct HIA calls | 3,145 |
| Incorrect HIA calls | 3 |
| Unmodified original Linux C calls | 3,148 |
| Call attempt and return events | 12,592 |
| Correct standalone text | 1,095 bytes |
| Correct ABI metadata | 352 bytes |
| Decoded body stack | 1,192 bytes |
| Entry-inclusive standalone stack peak | 1,200 bytes |
| Required stack policy budget | 7,696 / 65,536 bytes |

All raw u64 arguments and returns are retained in compressed original journals.
Before and after each call, the loaded complete HIA and C text is checked
against the relevant ELF bytes. Saved evidence includes the four compiled HIA
variants, prelink admission records, source closure, compiler profiles,
original C build command, loaded text snapshots, and complete terminal records.

The C adapter includes the original `lib/math/int_pow.c` exactly once. It
converts only the raw exponent to the original unsigned-int parameter.
Compilation checks 8-bit bytes, 64-bit u64, and 32-bit unsigned int.
Separate source-lock records pin the complete original source and headers,
the ordinary host adapter, and every required host shim. The original C body
and original header files remain byte-identical to their fixed upstream blobs.

The independently generated schedule contains 3,145 unique full-width input
pairs. It covers small inputs, every exponent bit, powers of two around each
overflow threshold, values with the same low 32 exponent bits and different
high bits, and deterministic full-width random values. Of these cases, 2,298
have nonzero high exponent bits; 405 groups share their selected base and
low exponent while retaining distinct complete exponent inputs. Pure Python
case checks additionally establish 1,235 closed-form expectations for zero,
one, minus one modulo 2^64, and powers of two. These pure checks are recorded
separately from the actual native calls.

| Incorrect variant | Base | Raw exponent | Correct C/model | Actual incorrect HIA |
| --- | ---: | ---: | ---: | ---: |
| initial-zero | 0 | 0 | 1 | 0 |
| no-exp-mask | 2 | 4,294,967,297 | 2 | 0 |
| multiply-add | 2 | 1 | 2 | 3 |

## Independent saved-record replay

Both the producer and an independent root process ran the public
`verify-native-linux-int-pow-v1` Make target. Each replay recomputed the four
saved static build checks, verified every retained observation and event, and
rejected all 33 deliberately malformed records. Changes tested include
full-width inputs, HIA and C returns, coherent paired returns inconsistent with
the independent model, case order, missing or extra records, incorrect variants,
loaded text, and build identities.

Four execution-blocking probes also passed. Replay permits only the four
precisely bound static decodes and their paired process spawns. It performed
zero new subject calls, original-C calls, compiler invocations, or library
loads. Thus replay results refer to the retained acquisition; they do not add
to the native-call totals above.

## Public commands and retained evidence

Run from the repository root, using fresh output paths and the qualified
compiler profiles:

```sh
make -f tools/linux_int_pow_v1.mk \
  PYTHON=/usr/bin/python3.14 \
  INT_POW_AUTHOR_REPORT=/absolute/fresh/author.json \
  check-native-linux-int-pow-v1

make -f tools/linux_int_pow_v1.mk \
  PYTHON=/usr/bin/python3.14 \
  HIA_CORE_COMPILER=/absolute/qualified/core/native-compiler-rebuilt-2 \
  HIA_DISJOINT_COMPILER_DIR=/absolute/qualified/disjoint \
  INT_POW_OUTPUT=/absolute/fresh/native \
  native-linux-int-pow-v1

make -f tools/linux_int_pow_v1.mk \
  PYTHON=/usr/bin/python3.14 \
  INT_POW_SAVED_REPORT=/absolute/native/report.json \
  INT_POW_REPLAY_OUTPUT=/absolute/fresh/replay \
  verify-native-linux-int-pow-v1
```

An existing production build can be supplied with
`INT_POW_BUILD_REPORT=/absolute/build/report.json`; its complete source,
exports and compiled evidence must still pass verification.

The publication is retained at
[`validation/native-linux-int-pow-v1-20261228`](../validation/native-linux-int-pow-v1-20261228/README.md).
Its manifest preserves complete owned bytes, original paths and identities;
system tools remain explicit pinned prerequisites. The public
`tools/retain_linux_int_pow_v1.py --verify-archive` reader checks every member
without extraction or target execution. The standalone native and replay
reports are also included unchanged.

This qualification establishes the stated ordinary numeric ABI on the recorded
x86-64 host. Kernel caller integration, default runtime adoption, guest
qualification and other architecture ABIs remain open.
Full Linux acceptance remains **HOLD**.
