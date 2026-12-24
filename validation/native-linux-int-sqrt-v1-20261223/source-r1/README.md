# HIA integer square root: completed source campaign

The two functions in `src/linux_int_sqrt_v1.hepta` implement the floor of the integer square root. The 32-bit numeric profile observes the low 32 bits of its raw u64 carrier; the 64-bit numeric profile observes the complete unsigned 64-bit value. They return zero-extended unsigned data. These are numeric profiles; this campaign does not establish a native 32-bit calling convention.

## Actual result

PREP completed with exit 0 and 34 exact input files. SOURCE20 completed with exit 0, 20 distinct passing tests and five loaded project modules. Its independently checked corpus contains 15,362 cases, 96 literal facts, 24 numerical mutants and 38 parser refusals. The additional property stream has 3,496 rows.

The original VM census is 18,803 attempts, 18,797 returns and six raises: four deliberate fuel refusals and two checked-shift refusals. The event stream contains 37,606 records. No counter was normalized. The observed maximum canonical call cost is 425 instructions, within the proven bound.

This is source-VM qualification. Actual subject compiler, decoder, gate, library-load, native-call and guest counts are all zero. Native adapter integration, compilation and machine execution remain follow-up work.

## Algorithm and proof

Each function runs a fixed number of shift-and-subtract iterations: 16 or 32. At an iteration let `m=c*c`, `x=n-R*R`, and `y=2*R*c`. The invariant has `R` divisible by `2*c` and `0 <= x < 4*R*c+4*c*c`. Comparing `x` against `y+m = (R+c)^2-R^2` selects the next root bit. Subtraction occurs only after that comparison. At termination the returned integer `r` satisfies `r*r <= n < (r+1)*(r+1)`.

The trial value fits its unsigned word because the partial root plus the current bit is at most `2^(w/2)-1`. The fixed instruction count is `9+11*N+2*popcount(r)`, giving maxima of 217 and 425. The reference oracle independently uses binary search and unbounded integer square comparisons.

The Linux source lock pins commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, the original `lib/math/int_sqrt.c` and both `int_sqrt64` forms in the implementation/header. The HIA file has two functions, 12 blocks and 44 instructions. Scalar effect 8, two records and expected 672 metadata bytes remain a source contract until native compilation.

## Source and original evidence

This increment adds 20 repository files and reuses 14 byte-identical files. All 34 inputs were checked before and after execution. The complete source bundle, original Git reads, parent inverses, independent reviews and PREP/SOURCE reports are retained here. Candidate-time text in the executed source documentation is preserved; this file records the subsequent actual qualification.

The SOURCE request omitted stdin and the CPU quota field. The actual job directory contains 12 durable files and no `stdin.bin`. The original directory listing, FileNotFoundError response, request and runner bytes establish the runner's DEVNULL default branch. No substitute empty file was created. The earlier release's empty-file expectation is recorded as a reader correction; the issued request and original producer were unchanged.

All six original JSONL streams have complete producer identities and independently matched original file metadata: 16,319,611 bytes / 56,622 rows. Their full content transfer is pending; computed Git identities are not upload receipts. The raw files were neither parsed and rewritten nor regenerated.

## Remaining whole-kernel obligations

This leaf does not close a Linux source family, architecture, ABI, driver, boot, syscall or full-system gate. The 659 source-family obligations, 422 syscall rows and 17 gates retain their existing states. Full Linux rewrite completion remains false.
