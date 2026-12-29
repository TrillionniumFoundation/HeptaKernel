# Native Linux reciprocal division: scalar HIA qualification

This increment implements and qualifies three ordinary numeric APIs from the fixed Linux reciprocal division source. The HIA has three exports and two private helpers. The retained qualification compares actual HIA and unchanged original C results, exercises actual builder-to-divide handoffs, rejects three separately compiled incorrect implementations, and provides a public saved-only reader. The original source-stage records remain separate from the subsequent compiler and native observations. This is a scalar userspace qualification; it does not adopt a default kernel runtime.

The source is 10,341 bytes, SHA256 `a593644125ca18dbd9edcb352191ea36fc6b0ad2646f6ad9fabc667fdf5eabeb`. The independent base checkout is `e9b680f0c96466f6cf9bde09fb5b20ea61105da3`. Complete directory trees and an actual text scan of `src`, `tools`, `tests`, `compatibility` and `docs` at that exact checkout found none of these three APIs. The existing `linux_reciprocal_scale_v1.hepta` implements a different function.

## Fixed originals

Both complete unchanged originals are retained under `tests/linux_reference/reciprocal_div_v1_locked/`, from `gregkh/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

| Upstream path | Bytes | Git blob | SHA256 |
| --- | ---: | --- | --- |
| `lib/math/reciprocal_div.c` | 1,513 | `6cb4adbb81d27b497d91e538c46cf1359fdbb051` | `a0e97e0360905b87dc3d7e7d50fe3c4194404724f34ad45abaa29f62ebfb7e4a` |
| `include/linux/reciprocal_div.h` | 3,356 | `585ce89c0f336d0d5ab6895be6ccf9fe1b0a1c02` | `617d09a170e68e5d427da8ae30860cd9f2f2504ab5265ac5050bea7f61aa6961` |

The original [C file](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/math/reciprocal_div.c) defines both builders; the original [header](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/reciprocal_div.h) defines the structures and inline divide expression. `compatibility/native-linux-reciprocal-div-v1-linux-source-lock.json` binds these bytes and provenance. That source lock remains the original source-stage record with zero compiler and target calls. The subsequent actual C wrapper, eight shims and their compilation inputs are independently bound by `compatibility/native-linux-reciprocal-div-v1-host-reference-lock.json`; historical source-stage counts were not rewritten.

## Export and packed result format

Every parameter and result uses a `u64` machine carrier. Each export has HIA effects `trap`, numeric code 8, with no external imports or externally supplied memory views. Private compiler stack accesses passed the original native stack gate; the measured bounds are listed below.

`INVALID = 18446744073709551615` is returned for a rejected input and lies outside every valid packed result and every zero-extended `u32` quotient.

| Export | Parameters | Admission and result |
| --- | --- | --- |
| `native_linux_reciprocal_value_v1` | `raw_d:u64` | Set `d=raw_d & 0xffffffff`; admit `d>0`. Return `m \| sh1<<32 \| sh2<<40`. |
| `native_linux_reciprocal_divide_v1` | `raw_a:u64, packed:u64` | Require `packed>>48 == 0` and both eight-bit shift fields below 32. Use `a=raw_a & 0xffffffff` and return the original expression as zero-extended `u32`. |
| `native_linux_reciprocal_value_adv_v1` | `raw_d:u64, raw_prec:u64` | Set `d=low32(raw_d)`, `p=low8(raw_prec)`, `l=fls(d-1)`. Admit `1<=d<=2^31` and `p<=32+l`. Return `m \| sh<<32 \| exp<<40 \| wide<<48`. |

The basic record assigns bits 0–31 to `m`, 32–39 to `sh1`, 40–47 to `sh2`, and zeroes its upper 16 bits. The advanced record assigns bits 0–31 to `m`, 32–39 to `sh`, 40–47 to `exp`, bit 48 to `is_wide_m`, and zeroes bits 49–63. Packing reads assigned fields explicitly; structure padding and native structure layout are outside this numeric ABI.

The full raw carriers remain part of every invocation. Only the specified original `u32` and `u8` parameters are projected. The `packed` argument is checked across all 64 bits.

## Basic builder and manual divide records

For positive `d` the basic builder preserves the original sequence:

1. Set `l=fls(d-1)`, within `[0,32]`.
2. Divide `2^32*(2^l-d)` by `d`, increment the quotient and take its low 32 bits.
3. Set `sh1=min(l,1)` and `sh2=max(l-1,0)`, then pack.

Zero divisors are rejected before the private divider. Divisor 1 follows the zero-exponent branch and produces `m=1,sh1=0,sh2=0`.

The divide export computes:

    t = high32(a*m)
    result = low32(t + (low32(a-t) >> sh1)) >> sh2

Both variable shifts are admitted before evaluation. All defined manually supplied records are accepted, including `sh1` values 2 through 31. An arbitrary record need not represent any divisor. The quotient property `result=a/d` applies when the record came from the basic builder for that positive divisor.

An advanced record has different field meanings. It is not a basic record merely because bit positions overlap. This increment does not implement a JIT or the advanced consumer pseudocode from the upstream header.

## Advanced builder and unsigned wrapping

After admission, `l` is in `[0,31]` and both exponents `32+l` and `32+l-p` are within `[0,63]`. The HIA preserves:

    mlow  = floor(2^(32+l) / d)
    mhigh = floor(wrap64(2^(32+l) + 2^(32+l-p)) / d)

Starting with `post_shift=l`, it stops when the shift reaches zero or when `mlow>>1 >= mhigh>>1`. Otherwise it halves both values and decrements `post_shift`. The final fields are `low32(mhigh)`, `post_shift`, `l` and `mhigh>0xffffffff`.

Precision zero is admitted. In particular, `l=31,p=0` performs the defined unsigned sum `2^63+2^63`, which wraps to zero. The HIA uses `int.add.wrap` and preserves `mhigh=0`; an unbounded or 128-bit sum would change this C behavior. Cases such as `d=1,p=0` also remain admitted.

For `d>2^31` the original warning condition is true, but the function continues to a shift by 64. A warning is not an early return. This adapter rejects such inputs, zero divisors and `p>32+l` before those operations. Within the admitted advanced domain, the original warning condition is always false. No behavior of undefined C expressions, kernel warning delivery, taint or logging is claimed.

## Private arithmetic and termination

`reciprocal32_fls_v1` masks its input to 32 bits and counts right shifts until zero, taking at most 32 rounds. It returns zero for zero and the one-based highest set bit otherwise.

`reciprocal64_div_u64_v1` copies the complete previously retained `lcm_div_u64_v1` helper with only its declaration name changed. The author rereads the full `src/linux_lcm_v1.hepta` and verifies Git blob `c7bc47060b5ddad3755ed037ff5b5e29271c920d` and SHA256 `46b1e6791a81e85a30b2735881e161ee9f37ff04c036c20a81b011949c940995`. It verifies the complete 1,950-byte original function against SHA256 `e13907012f03b3ed55ab1f82ed14df1f8c5f5c338f270dfefa90f84cdd8dac67`. Every other byte survives the name-only copy.

Every divider call has a positive divisor established by the export's admission path. The 64-round prefix invariant is `prefix=quotient*divisor+remainder`, with `0<=remainder<divisor` and `remainder<2^k` after `k` bits. Before each next shift `k<64`, so doubling the remainder and adding the next bit fits the unsigned 64-bit carrier.

The basic builder makes one divider call and the advanced builder makes two. The advanced halving loop has at most 31 updates. Private calls do not recurse; source call depth is at most two functions. These source termination facts do not replace machine-stack qualification.

## Exact-template author and regressions

`tools/author_linux_reciprocal_div_v1.py` binds the entire correct source and exactly three specified single-line variants. Its public `validate(raw)` first requires membership in that four-element byte set. Every instruction, block parameter, branch, call and edge is bound. A well-typed alternate edge that bypasses admission is rejected, as is any combination of two individually permitted mutations.

The author also parses each declared template and checks function-wide definition uniqueness, block-local operands, scalar operation types, terminators, edge arity/types and internal call signatures. This is a focused author for four complete templates, not a general verifier for arbitrary HIA programs.

The actual pure author run passed with five functions, 31 blocks and 120 value-producing assignment instructions. Its instruction count excludes the 31 block terminators; counting assignments and terminators gives 151 executable statements. It rejected 16 malformed changes: bypassed zero/divisor/reserved-bit/shift/precision admission, changed wrapping arithmetic and projections, a changed divider round count, duplicate names, a malformed edge, an unknown callee, an extra wire-format blank line and a combined mutation. Each rejection records its exact transformation and resulting SHA256, allowing reconstruction of its complete input from the frozen correct source.

| Incorrect variant | Single changed instruction | Declared distinguishing invocation |
| --- | --- | --- |
| `basic-drop-increment` | Add zero instead of one to the basic quotient | Build for divisor 3 |
| `divide-drop-correction` | Add zero instead of the correction term | Divide 3 with the correct basic record for divisor 3 |
| `advanced-strict-stop` | Use `lo>hi` instead of `lo>=hi` | Advanced build for divisor 3, precision 32 |

The pure author run executed no HIA variant or original C. The later native qualification separately compiled every incorrect source twice, applied the unchanged prelink, ELF, ABI and stack gates, loaded each actual library, and called its stated witness. Their actual discrepant results are retained below.

A source-only check requires a fresh report:

    python3 -I -S -B tools/author_linux_reciprocal_div_v1.py \
      --check --report build/reciprocal-div-author-check.json

`--write` requires all three generated source, ABI and source-lock destinations to be absent. Both modes compare complete generated bytes.

## Host reference dependency contract

The unchanged primary C includes eight Linux headers. The actual ordinary reference wrapper uses eight explicitly retained host shims and compiles the complete unchanged primary C and reciprocal header. The dependency audit read complete fixed originals, including [asm-generic/div64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/div64.h), [generic fls](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bitops/fls.h), [minmax.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/minmax.h) and [generic warning definitions](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bug.h).

| Dependency | Exact behavior used here |
| --- | --- |
| `types.h` | Unsigned 8-, 32- and 64-bit types, boolean type, 8-bit bytes and 32-bit `unsigned int` |
| `bitops.h` | `fls(0)=0`; otherwise the one-based highest set bit of an unsigned 32-bit input |
| `math.h` / `do_div` | The 64-bit branch updates the numerator to its unsigned quotient and returns a `u32` remainder. It evaluates the divisor once; it uses the numerator lvalue more than once. |
| `minmax.h` | Single evaluation and signed `int` comparisons for `min(l,1)` and `max(l-1,0)` |
| `limits.h` | `U32_MAX=(u32)~0U` |
| `bug.h` | One evaluation of the warning condition and its boolean return. Any ordinary observation counter is distinct from kernel logging. |
| `export.h` | Host linkage may suppress kernel export records without changing original function bodies. |
| `reciprocal_div.h` | Compile the complete unchanged declarations, assigned fields and inline divide body. |

The retained shim implements `fls` with a zero guard and `32-__builtin_clz(x)`. Its `do_div` evaluates the address of the numerator once, updates the pointed-to `u64` quotient, and returns a `u32` remainder. The pinned generic macro uses the numerator lvalue more than once; these are equivalent at the fixed source's plain local-variable sites. No general macro side-effect equivalence is claimed. Both sides of the used `min`/`max` expressions are signed `int`; GNU single-evaluation temporaries preserve those comparisons.

The visibility shim includes the complete unchanged reciprocal header under hidden visibility. Exactly three algorithm wrappers and the read-only observation getter are default-visible exports. Only the wrapper translation unit is compiled; it includes the original C once, and the original header is not compiled as a separate translation unit. The build uses the retained ordinary host `cc`, GNU C11, `-O2`, no standard runtime linkage and no unresolved references. The exact compiler identity, command, inputs, raw stdout/stderr and complete library are saved.

Each wrapper resets two ordinary `static volatile unsigned int` counters before deciding admission. One original-entry increment immediately precedes the defined original algorithm invocation. A WARN shim evaluates its condition once and increments the warning-request counter only when true. The getter returns `entries | warning_requests<<32`; the harness calls it immediately after each C wrapper, serially. Volatile storage is not a concurrent counter guarantee. All rejected domains return before original entry, and every observed warning count is zero. This does not execute kernel warning delivery.

## Actual qualification and evidence boundaries

The production build was created once and reused by the public native Make invocation. Its two subject compilations produced matching bytes; the existing capacity-24 prelink gate and complete ordinary ELF, ABI, loaded-text and stack checks passed. The three incorrect variants used their own dual compilations and identical gate policy. The frozen correct source, author, ABI, locks and generic native helper remained unchanged.

| Actual recorded activity | Count |
| --- | ---: |
| Ordinary HIA scalar calls | 8,604 |
| Basic value / manual divide / advanced value ordinary calls | 1,140 / 2,815 / 4,649 |
| Ordinary accepted / rejected inputs | 6,225 / 2,379 |
| Actual builder-to-divide pipeline cases | 66 |
| HIA calls within those pipelines | 132 |
| Correct HIA calls in total | 8,736 |
| Separately compiled incorrect HIA witness calls | 3 |
| All actual HIA calls | 8,739 |
| Actual original-C wrapper calls | 8,739 |
| Actual observation getter calls | 8,739 |
| Wrapper-observed entries into the original algorithms | 6,360 |
| Observed WARN requests | 0 |
| Attempt/return event records | 52,434 |
| Protected-memory, guest and physical-memory calls | 0 |

Wrapper invocations, getter invocations and original algorithm entries have different meanings. An admitted wrapper records one logical original invocation, including when a C inline routine is inlined. This counter does not count helper invocations or machine `call` instructions. Rejected wrappers still run and are followed by the getter, but their original-entry observation is zero.

The catalog retains every full-width raw input and contains unique ordinary tuples. It covers each raw bit, low-32 or low-8 projections, unsigned boundaries, zero and out-of-domain inputs, manual records with all admitted shifts, rejected shift bytes and reserved descriptor bits, all precision byte values at selected divisors, and the defined advanced unsigned-addition wrap. The independent advanced oracle derives the maximal halving count from the highest differing bit of the two endpoint quotients, without duplicating the original halving loop. Closed-form and quotient properties are catalog checks, separately counted from actual native invocations.

For each pipeline, the harness first obtains the actual HIA basic-builder return and independently obtains the actual C basic-builder return plus its immediate getter observation. The later HIA divide consumes the former actual value; the C divide consumes the latter actual value. Neither side substitutes a descriptor from the Python oracle. Both complete argument lists and actual stage returns are retained. The reader binds each handoff to its own builder result, compares the builder record against the independent model, and compares the final quotient against direct integer division. Advanced descriptors are never fed to this basic-descriptor pipeline.

The ordinary and pipeline journals preserve raw arguments, exact case identity/order, the independent value, actual HIA/C returns, and actual getter words with decoded entry/WARN fields. A separate event stream flushes each attempt before invocation and its actual return afterward. The complete actual loaded text is compared with its ELF before and after qualification for the correct subject, original C and all three incorrect variants. The 62-file source closure includes the entire borrowed LCM source and the public reader, harness and Make file.

| Incorrect implementation | Actual HIA return | Actual unchanged C / independent return |
| --- | ---: | ---: |
| Basic builder loses the increment, divisor 3 | 1,105,238,250,837 | 1,105,238,250,838 |
| Divide loses the correction, dividend 3 and the correct divisor-3 record | 0 | 1 |
| Advanced stop becomes strict, divisor 3 and precision 32 | 2,200,454,911,317 | 2,206,181,534,379 |

Each incorrect witness is recorded as a detected discrepancy, never as an implementation that passed semantic qualification.

## Unchanged machine-stack gate

All four actual builds have these same per-export bounds:

| Export | Body bound (bytes) | Entry-inclusive peak (bytes) | Required policy budget (bytes) |
| --- | ---: | ---: | ---: |
| `native_linux_reciprocal_value_v1` | 2,440 | 2,448 | 11,440 |
| `native_linux_reciprocal_divide_v1` | 1,352 | 1,360 | 8,176 |
| `native_linux_reciprocal_value_adv_v1` | 3,048 | 3,056 | 13,264 |

The retained rule is `required = 3 * (body + 8) + 4096 <= 65536`. The extra eight bytes are the entry return address. The policy budget is not an assertion that every invocation uses that many bytes. These bounds cover the qualified scalar export paths and their private helpers. A future composed caller must pass its complete linked-path gate separately.

## Public Make entry points

Run from the repository root. Use new output directories and retain every original result. An existing qualified production report is explicitly passed to avoid another correct-source compilation:

```sh
make -f tools/linux_reciprocal_div_v1.mk native-linux-reciprocal-div-v1 \
  PYTHON=/usr/bin/python3.14 \
  HIA_CORE_COMPILER=/absolute/toolchains/core/native-compiler-rebuilt-2 \
  HIA_DISJOINT_COMPILER_DIR=/absolute/toolchains/disjoint \
  RECIPROCAL_DIV_BUILD_REPORT=/absolute/reciprocal-div-v1/build-r1/report.json \
  RECIPROCAL_DIV_OUTPUT=/absolute/reciprocal-div-v1/native-r1

make -f tools/linux_reciprocal_div_v1.mk verify-native-linux-reciprocal-div-v1 \
  PYTHON=/usr/bin/python3.14 \
  RECIPROCAL_DIV_SAVED_REPORT=/absolute/reciprocal-div-v1/native-r1/report.json \
  RECIPROCAL_DIV_REPLAY_OUTPUT=/absolute/reciprocal-div-v1/replay-r1
```

The independent author-only target is `check-native-linux-reciprocal-div-v1`, with a fresh `RECIPROCAL_DIV_AUTHOR_REPORT`. It does not perform compilation or native calls.

## Saved-only replay

The public reader rechecks the complete source closure, original source/host locks, C command and library, full loaded text, all ordinary and pipeline records, call sequence and counters, every incorrect source and actual discrepancy, and every recorded artifact. It recomputes four saved static build proofs covering twelve export paths.

After imports needed for ordinary Python bootstrap, its execution guard admits only four exact invocations of the pinned static decoder on bytes/address pairs from the four saved libraries. Each Python 3.14 `subprocess.Popen` event must have the identical paired `os.posix_spawn`. There is no target library load, target call, compiler invocation, arbitrary subprocess, fork or direct spawn during replay.

The actual producer replay rejected 75 altered-record controls: HIA/C returns separately and together, full-width arguments, labels/order/arity, original-entry and WARN words, getter placement, missing or extra records, each side's pipeline handoff, coherent wrong descriptors with unchanged quotients, phase order, incorrect-variant claims, loaded text, build identity, C compile command and source closure. Four execution probes were blocked before target loading, ordinary subprocess execution, direct spawn and unapproved decoder options. All four static build decodes completed in the required order. No new HIA, original-C, getter, compiler or library-loading activity occurred.

The root agent independently ran the same public Make reader against the frozen native report into `root-replay-r1`. Its distinct job `1a2c218677c-49c7-16b02` exited zero with complete 1,188-byte stdout and empty stderr. It confirmed the same 75 malformed-record refusals, four execution-blocking probes, four static builds and twelve export paths, with no new target, getter, compiler or library execution. This independent replay is an additional read of the same retained native observations, not a second native campaign.

The retained workspace is `/home/qq/heptakernel-b6dee9659703/reciprocal-div-v1`. Key producer identities are:

| Artifact | Bytes | SHA256 |
| --- | ---: | --- |
| Correct `build-r1/report.json` | 8,344 | `600e29372cf6f057b640bd484369c306eac341e40e73dac8247441228831b20a` |
| `native-r1/report.json` | 82,368 | `a7c18da3e3bd6e4752d34f4263f48d8a64ba2d8b787e175219463fdbb8aaf821` |
| Producer `replay-r1/report.json` | 96,847 | `93d68b5b889a237a69062dd3181e6149b61bd8c4ba447ac90aa75c11d21cda42` |
| Independent `root-replay-r1/report.json` | 96,852 | `6c6a2042ba0b677f0e9746cc4fd3f0f35326439aadf4ee652678cc2930f5513f` |
| `replay-r1/malformed-record-controls.json` | 129,990 | `a75216818eca76b47094c0572819cd952ebd39034c4e774449ac4f7b45762821` |

Original launches, authoritative exit states and complete separate stdout/stderr are retained. The native Make job was `1a2c20d1383-49c7-1692b` and the producer replay job was `1a2c210ab80-49c7-169d0`; both exited zero with complete output and empty stderr. A saved replay validates retained facts and cannot manufacture missing native observations. Full Linux kernel acceptance and default-runtime adoption remain `HOLD`.

This publication document is staged separately from the frozen qualification checkout. Its original source-contract document remains byte-identical at the historical path and is retained with the original seven-file source handoff. Neither the 62 qualification inputs nor any native observation was changed to update this documentation.
