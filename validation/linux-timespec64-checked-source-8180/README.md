# Checked LP64 timespec64 inputs in HIA

This package adds `src/linux_timespec64_checked.hepta.in`, four complete HIA exports for time input validation and normalized timespec-to-nanosecond conversion. The source is `c0abc1380724d87cc6c6b4b98a44be915d39d1a6`, 4,494 bytes. It has sixteen blocks, no imports and no calls.

The component complements the existing output-side `linux_ns_time_pair`. It is not yet connected to a production syscall or clock caller. Existing catalogs, the system-gate ledger, scheduler source d4de and object ee803 are unchanged. The inspected inventory scope is recorded in `scope-evidence.json`.

## Fixed reference and ABI

The complete reference files are Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:

- [include/linux/time64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/time64.h), blob `9934331c7b86b7fb981c7aec0494ac2f5e72977e`, 4,793 bytes.
- [include/vdso/time64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/vdso/time64.h), blob `b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb`, 426 bytes.

Their original connector responses and requested repository/path/commit are retained in `reference/upstream-read-records.json`; the two complete files are alongside it. These upstream files carry GPL-2.0 and the repository uses GPL version 2. The new HIA implementation and static checker are supplied under GPL-2.0-only; the required HIA header remains the first source line.

The three scalar bool exports implement `timespec64_valid`, `timespec64_valid_strict` and `timespec64_valid_settod`. They accept full u64 field bit patterns under LP64. All reject negative seconds and negative nanoseconds. Strict and settod second bounds are respectively 9,223,372,036 and 8,277,292,036, both exclusive; nanoseconds are below 1,000,000,000.

The fourth export, `native_linux_timespec64_to_ns_checked`, accepts a mutable borrowed byte view plus the two scalar fields. Conversion independently permits negative seconds. Output length below eight takes priority and returns adapter status 2 without a data-buffer write. Otherwise nanoseconds outside [0,999999999] returns status 1 without a write. Admitted values return status 0 and write exactly eight little-endian bytes. The statuses are not Linux errno. `abi.json` gives full parameter/result/effect codes and the proposed C signatures.

## Exact boundary argument

Linux divides the signed limits by one billion with truncation toward zero, giving KTIME_SEC_MAX=9,223,372,036 and KTIME_SEC_MIN=-9,223,372,036. Conversion at or beyond these second endpoints returns INT64_MAX or INT64_MIN. This is Linux's early seconds-only saturation; it is not a general clamp of sec*1e9+nsec and is not an inverse of ns-to-timespec over the complete signed64 range.

Between the endpoints, seconds are in [-9223372035,9223372035]. Adding normalized nanoseconds to the scaled value gives [-9223372035000000000,9223372035999999999], within signed64. HIA unsigned wrap multiply/add therefore yields exactly the signed result bit pattern without relying on C signed-overflow behavior. The negative half uses the unsigned threshold 18446744064486179580 only after its sign-bit branch.

The sole write loop starts at zero and has one self edge. At iteration k in [0,7], the remaining bits are floor(result/256^k). It emits the low byte at k, shifts by the constant eight and advances the index; exactly eight iterations write [0,8). Rejection blocks return before this loop. Valid backing, coherent view metadata and exclusive access remain caller preconditions; this source check does not establish physical mappings.

## Unique new static observation

`tools/check_linux_timespec64_checked_source.mjs` (3f2c6fcd...) parses every line through a closed grammar, checks typed local/global SSA and every edge argument, computes reachability and dominance, matches every complete block to the written relation, and checks exact BigInt interval arithmetic. Constants never pass through an unsafe JavaScript Number. This is a static text/type/integer checker, without HIA evaluation or target entry.

Preparation `2336bf` observed all four complete files, 38,049 bytes, in mode 0600 with fresh outputs. Syntax-only `08a751` exited 0 with empty streams. The sole static invocation `36b7e1` exited 0 synchronously under the frozen empty-environment, 30-second SIGKILL and 128 MiB Node old-heap recipe. No session or poll is invented.

The saved result records 4 functions, 16 blocks, 45 operations, 16 edges, one byte-store site and one constant checked shift. Four complete before/after reads match. Six finite text mutations are rejected: an oversized constant, nonlocal value, wrong index type, inclusive nanosecond limit, reversed negative saturation and nine-byte loop. Complete stdout is 628 bytes; stderr is empty; no failure marker exists. The report, both syntax streams, both static streams and original tool records are retained.

The expected ordinary metadata size of 1,312 bytes remains an expectation. There were zero HIA evaluations, compiler calls, object/native/guest calls or old-method calls. No machine result, syscall integration, hardware clock authority, full time subsystem or whole-system gate is qualified.
