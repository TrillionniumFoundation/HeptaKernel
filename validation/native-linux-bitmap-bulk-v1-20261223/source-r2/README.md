# Linux bitmap bulk operations: SOURCE20 qualification

Six HIA exports implement bitmap_zero, bitmap_fill and bitmap_copy in explicit 32-bit and 64-bit unsigned-long profiles. The actual R2 preparation and SOURCE20 processes succeeded. All 20 original methods passed with no failures or errors. The publication retains all 39 exact tested inputs, including 38 new paths and one unchanged toolchain lock.

## Implemented behavior

| Operation | Captured ABI | Behavior |
| --- | --- | --- |
| zero32 / zero64 | [7,1], three register words | Zero the complete rounded word extent |
| fill32 / fill64 | [7,1], three register words | Fill the complete rounded word extent with one bits |
| copy32 / copy64 | [6,7,1], five register words | Copy the complete rounded word extent from an independent captured read buffer |

Both profiles use the low 32 bits of the raw count, matching Linux unsigned-int arguments. The admitted nonzero range extends through 32,768 bits and each buffer is capped at 4,096 bytes. A zero count accesses no data. Trailing bytes outside the complete word extent remain unchanged; rejected calls preserve the entire output buffer.

The six functions contain 52 blocks and 232 source instructions. The fixed Linux source lock includes 22 complete files and 28 author pins. Root independently checked all 144 literal facts and the source/parent transformations.

## Actual source campaign

| Evidence stream | Observations |
| --- | ---: |
| Corpus | 3,006 |
| Literal goldens at eight offsets | 1,152 |
| Properties | 12,724 |
| Semantic mutants | 70 |
| Parser refusals | 32 |
| Python, observer, pin and fuel controls | 192 |

The interpreter recorded 16,976 calls, 16,970 returns, 103 parses, 370,832 blocks and 1,660,178 instructions. The six nonreturning calls are the six explicit short-fuel controls. All original instruction and block budgets remain unchanged.

[Root final review](root-final-review.json), [check attribution](check-attribution.json), [source bindings](source-bindings.json) and [row map](root-row-map.json) bind these results. Root performed 192 core checks, 94 actual PREP checks and 100 source-result/publication checks. The independent collector completed 27 process checks and 17 functional checks, preserving all 12 actual durable files and three complete inner files. The request omitted stdin; no thirteenth durable input file is invented. Root's separate reread of that process capsule remains deferred after remote read latency; the collector's completed capture is retained with exact identities.

Five labelled public projections preserve all 1,255 original numeric lexemes. The six raw streams total 37,980,833 bytes and 17,176 rows. Their complete lossless archive is a separate pending item; this increment binds their identities without claiming full-body transfer.

## Preserved preparation failure and next stage

The original R1 preparation exited 1 with KeyError for an incorrect lock-schema lookup. Its bootstrap field remains null, distinct from the authoritative exit code. R2 corrects the schema lookup and preserves all source files, input pins, controls and resource limits. The original R1 records remain in [the failure review](r1-failure-review.json).

The test-frozen source document records the candidate before execution; this qualification record provides its current execution result. Ordinary native compilation/execution and default runtime integration remain open. All recorded source-family, syscall and whole-system gate states are unchanged, and the complete-rewrite flags remain false.
