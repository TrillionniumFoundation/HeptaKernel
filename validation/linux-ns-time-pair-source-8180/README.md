# HIA signed nanosecond time pairs

This packet binds the unchanged 3,657-byte HIA source `e43b9d61a39a7d3c27772270493eeedefb920d49` to a complete source interpreter, independent integer oracle, ABI description and reproducible data report. The final run passed 37,176 whole-source interpretations and compared 3,005,824 backing-allocation bytes. It made no compiler, linker, kernel-native, gate or guest call. Separate ROOT compilation evidence is recorded independently.

## Contract

Both logical exports take `(uint8_t *output, size_t output_len, uint64_t nanoseconds_bits)` and return u32. Under the explicit x86-64 LP64 System V model, the mutable view occupies pointer then length, followed by the nanosecond word: RDI, RSI, RDX. These adapters reproduce Linux's time values; the original C functions return structures.

The word represents a signed 64-bit nanosecond value. A view shorter than 16 bytes returns 2 before any store. This is an adapter status, not a Linux errno. A sufficient view returns 0 and writes exactly two little-endian 64-bit fields: signed-second bits at offset 0, nonnegative subseconds at offset 8. The timespec export uses nanoseconds; old timeval uses microseconds. Remaining view bytes and both canaries are unchanged in the data model. Physical pointers, native ABI behavior and full machine RAX are not qualified here.

The export metadata has parameters [7,1], result 3, effects 12 (write,trap), contract 1 and three register words. There are two exports, one private helper, two private calls and no imports. Only scale 1 and scale 1000 reach the helper. `abi.json` records the contract; `expected-metadata.hex` contains 672 source-derived bytes.

## All-input mathematical argument

Let N = 1,000,000,000. For nonnegative n, unsigned division produces q = floor(n/N), r = n-qN, with 0 <= r < N.

For negative n, m = ~bits = -n-1 lies in [0,2^63-1], including INT64_MIN, without taking a signed absolute value. Write m = qN+r with 0 <= r < N. The source emits second bits UINT64_MAX-q, representing -q-1, and nanoseconds N-1-r. Therefore:

```text
n = -m-1 = (-q-1)*N + (N-1-r)
```

The seconds are the floor quotient and the remainder is normalized. Writing that remainder as 1000u+v, 0 <= v < 1000, gives `floor(n/1000) = seconds*1000000+u`. This proves the negative microsecond behavior; it does not truncate the whole signed input toward zero.

| Nanoseconds | Seconds | Timespec ns | Timeval us |
| ---: | ---: | ---: | ---: |
| -9223372036854775808 | -9223372037 | 145224192 | 145224 |
| -1001 | -1 | 999998999 | 999998 |
| -1000 | -1 | 999999000 | 999999 |
| -1 | -1 | 999999999 | 999999 |
| 0 | 0 | 0 | 0 |
| 1 | 0 | 1 | 0 |
| 9223372036854775807 | 9223372036 | 854775807 | 854775 |

The short branch precedes arithmetic and stores. On success, eight loop iterations write indices i and i+8 for i=0..7, shifting each word right by eight each time. The length guard makes all writes in bounds; the loop gives the specified little-endian encoding. This argument assumes the modeled HIA primitive semantics, not correctness of compiler lowering.

## Complete source model and measured coverage

`tools/verify_linux_ns_time_pair_source.js` is the 39,816-byte factory blob `49116ae80d09b3099676af508f8fa8e1c4194b03`, SHA256 `e07eeea96ad92f4b75456bb20eb55e029567b5d608fe002142e699f259fd240f`.

Its parser consumes every HIA line and validates function/entry signatures, local SSA types, every CFG edge and terminal, block reachability, nonrecursive private calls, effects and modeled operations. The program has three functions, ten blocks, 39 operations and 15 opcodes. All blocks and opcodes are exercised.

Constant attributes are parsed as complete decimal text directly to BigInt. The literals 9223372036854775808 and 18446744073709551615 never pass through Number. The evaluator follows the parsed calls, branches, jumps, arithmetic, casts, lengths and individual byte stores. It does not replace the body with a handwritten result formula.

The independent oracle uses signed BigInt Euclidean floor division. For timeval it first floors the entire signed input to microseconds, then divides that total into seconds and microseconds. Expected bytes use DataView signed/unsigned LE writes independently of the HIA shift loop. The evaluator is a bounded model of these 15 operations, not a general HIA implementation.

The 12,700 unique words include extremes, unit and second edges, powers of two and neighbors, the complete interval -2048..2048, and 8,192 deterministic full-width SplitMix64 words. Every word reaches both exports at view length 16. Another 256 distinct selected words, including 128 random words, reach all lengths 0..15 and extra lengths 17,24,31,32,63,64,79. Every case compares the complete backing array, its extra view bytes and separate 32-byte prefix/suffix canaries.

| Measurement | Final run |
| --- | ---: |
| Complete HIA interpretations | 37176 |
| Successful writes | 28984 |
| Short no-write returns | 8192 |
| Whole backing bytes compared | 3005824 |
| Interpreter steps | 4505854 |
| Maximum steps in one case | 154 |
| Expected negative controls | 14 |

The 3,898,048-byte result transcript has SHA256 `b0e58e6cbbd75971ed0487cba6ba1fe2d74cbdfea257acb7010d80ecc18fe69e`. Its identity is retained without a duplicate large artifact. Each frame contains a 24-byte LE header (u32 sequence, u8 operation, u8 view length, u16 allocation length, u64 input, u32 status, u32 frame length), then the complete checked allocation.

The 14 synthetic controls reject unknown opcode/SSA, wrong edge arity, constant overflow, duplicate/nondecimal attributes, trailing source, missing end, wrong normalization/literal/scale/short guard/byte shift and a nonprogressing loop. They are rejection probes, not runtime observations of the candidate.

An initial local driver ran the corpus once. The published path-aware driver ran it once again to validate the real repository layout and bind its own bytes. The checker and core result stayed unchanged. The final report is `source-data-result.json`, blob `b75fb9be4ddc378bd2459d23a62c7c2451954fdb`; its core matches initial report `11d2327ef2980e623a5a8b36ff5ad043c92c7c67`. This is not exhaustive enumeration of 2^64 inputs.

## Reproduce and interpret the result

The public driver pins the checker before evaluating that trusted JavaScript. It supplies five complete pinned source files, cross-checks identities using Node crypto, rereads inputs/checker/driver and writes only a fresh output directory. HIA and Linux text are never eval arguments.

From the repository root, use a new output directory:

```sh
env -u NODE_OPTIONS -u NODE_PATH timeout 45s node --no-addons --max-old-space-size=256 \
  tools/check_linux_ns_time_pair_source_data.cjs . /tmp/hepta-ns-time-data-new
```

The recorded run used Node v24.24.0 / V8 13.6.233.17-node.66 and exited 0 without stderr. Output report and expected metadata are reread before printing the summary. Check successful exit and complete stderr; a saved report alone is insufficient. The factory API is `eval(trustedCheckerText)()`, returning `verify`, `parseProgram`, `evaluate`, `expectedMetadata`, and `limits`. The public `verify` input roles are `hia`, `linux_time_c`, `linux_time64_h`, `linux_vdso_time64_h`, and `linux_time_types_h`.

## Separate new compilation evidence

ROOT observer `1a96745c5da37eaa92f90de7dc5e80197e124e48` made four compiler calls across two new scalar components. Two compiled this unchanged source to byte-identical 3,968-byte objects. Their 672-byte metadata SHA256 is `579bef0c7ba4cb7b20b2b9fc07ec8d7e24ab7597e41cfa2c304de95464f90d22`, exactly matching the source-derived expectation.

A read-only inspection of the new object confirmed both logical GLOBAL FUNC symbols at indices 2 and 3 and the same whole metadata identity. The object was not loaded or executed. The complete original ROOT report is retained in `reference/root-scalar-compile-report.json`; `compile-evidence-alignment.json` keeps this relation separate from the five-input JS result. ROOT's report status is PASS_COMPILATION_ONLY with zero linker, kernel-native and guest calls. The math checker itself made zero compiler calls.

This packet does not change native/gate catalogs, default dispatch or kernel images. Native C ABI behavior, full machine return values, linked integration, guest behavior and whole-kernel admission remain separate work.

## Primary references and licenses

The four complete, unchanged snapshots retain their original SPDX notices from [gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d):

- [kernel/time/time.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/time.c) contains both original conversions.
- [include/linux/time64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/time64.h) defines timespec64 fields and time64_t.
- [include/vdso/time64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/vdso/time64.h) supplies the unit constants.
- [include/uapi/linux/time_types.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/time_types.h) supplies old-timeval fields. LP64 remains an explicit target assumption.

All reference bytes are checked. The original C function text is selected for provenance; it is not compiled or interpreted by this checker. The algebra above supplies the independent mathematical contract.
