# Independent review of the nanoseconds time-pair source

The frozen HIA source, complete pure-data checker, public reproduction driver, and retained data results pass this independent source and data review. No blocking finding remains in this scope. The reviewer did not compile HIA or C, invoke a native kernel subject, link or enter an object, boot a guest, or resume an interrupted native task.

## Fixed source and upstream meaning

The HIA source is e43b9d61a39a7d3c27772270493eeedefb920d49 (3,657 bytes). Its two exports convert an s64 nanosecond bit pattern, supplied as u64, into a checked 16-byte output. The timespec export writes signed seconds plus normalized nanoseconds. The legacy timeval export writes signed seconds plus normalized microseconds under the explicit LP64 assumption. Both fields are eight-byte little-endian values. A view shorter than sixteen bytes returns u32 status 2 without a write. A sufficient view returns 0 and leaves extra capacity unchanged.

Four original files were independently fetched and wholly hashed from [gregkh/linux at the fixed commit](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d): kernel/time/time.c, include/linux/time64.h, include/vdso/time64.h, and include/uapi/linux/time_types.h. Both selected conversion functions and all three headers were read. Unrelated functions in time.c are outside the semantic review.

For negative n, the HIA complement produces x=-n-1, including INT64_MIN, without computing a signed absolute value. If x=q*10^9+r, with 0<=r<10^9, the source writes seconds -(q+1) and nanoseconds 10^9-1-r. These recombine to n and give the required nonnegative remainder. Positive inputs use quotient and remainder. This algebra covers the complete s64 domain; finite checks are reported separately.

The two public wrappers supply only scale 1 or 1000 to the private helper. Normalizing before dividing the subsecond field agrees with flooring the entire signed input to microseconds, including -1 ns and -1001 ns. The byte loop executes eight iterations and writes indices 0..7 and 8..15 exactly once.

| Input nanoseconds | Seconds | Nanoseconds field | Microseconds field |
| --- | ---: | ---: | ---: |
| -9223372036854775808 | -9223372037 | 145224192 | 145224 |
| -1001 | -1 | 999998999 | 999998 |
| -1 | -1 | 999999999 | 999999 |
| 0 | 0 | 0 | 0 |
| 9223372036854775807 | 9223372036 | 854775807 | 854775 |

## The checker interprets the complete parsed HIA subset

The 39,816-byte checker 49116ae80d09b3099676af508f8fa8e1c4194b03 was read in full through its eight exact source segments and embedded hash helper. Their complete concatenation was independently checked against the frozen whole file. Its parser consumes every source line and checks typed SSA, branch arguments, return types, and the private call graph. It interprets the resulting instructions, branches, calls, casts, checked arithmetic, and byte stores. Numeric attributes enter BigInt directly from complete decimal text; the two 64-bit constants never pass through Number.

The source has three functions, ten blocks, 39 operations, and fifteen opcode types. Interpreter bounds include 512 steps per case, eight call levels, 60,000 cases, and a 16 MiB result-transcript allocation. The independent oracle uses signed Euclidean division. DataView serializes expected bytes separately from the HIA byte loop. Comparison includes both 32-byte canaries, the entire visible output, and all unused view capacity.

The author recorded 37,176 complete source interpretations, 3,005,824 compared allocation bytes, 463,744 stores, and fourteen expected rejections. All ten blocks were reached. The initial report 11d2327ef2980e623a5a8b36ff5ad043c92c7c67 and public-driver report b75fb9be4ddc378bd2459d23a62c7c2451954fdb have exactly equal core results. The latter binds the 4,440-byte public driver 27dc3708a09c255b1452b749efb179bff67a06ea, which was also read in full. It pins the checker, rereads all inputs and its own source, checks independent Node hashes, uses a fresh output directory, and rereads both complete outputs before its terminal success message.

## Independent measured checks

The reviewer retained two distinct executed methods and their complete results.

- independent-data-check.mjs compares a source-derived arithmetic/write projection against separate floor division and DataView serialization. It passed 2,766 signed inputs, 5,532 pairs, and 232,344 complete buffers. This method is mathematical projection, not HIA interpretation.
- checker-sample-review.mjs invokes the frozen parser and AST interpreter for 150 independent cases: fifteen boundary inputs, both exports, lengths 0/15/16/17/79, and a nonaligned synthetic view base of five. It checks the entire backing array and exact write-index set. All ten blocks and fifteen opcode types were reached. The reviewer did not rerun the author's full 37,176-case suite.

The predicted ABI metadata was independently serialized and hashed as all 672 bytes: two exported (mutbuf,u64)->u32 records with write/trap effects, contract 1, and no external imports. Its SHA-256 is 579bef0c7ba4cb7b20b2b9fc07ec8d7e24ab7597e41cfa2c304de95464f90d22. Actual newly compiled objects are covered by the separate compilation-evidence peer, rather than inferred from predicted metadata.

The reviewer methods are preserved exactly as executed against the recorded local staging layout. The interpreter sample also checks the author's assembly segments against its whole checker. These are evidence methods; the reviewed public reproduction entry is tools/check_linux_ns_time_pair_source_data.cjs in the author package.

## Qualification boundary

All-input algebra, finite mathematical projection, and finite restricted-source interpretation are distinct evidence. None is exhaustive execution of 2^64 bit patterns. The model assumes LP64 and declared checked-view semantics. It does not establish old 32-bit timeval layout, compiler lowering correctness, native calling behavior, actual kernel caller adoption, or full Linux acceptance. Runtime qualification remains false. No caller, boot image, gate catalog, or paused native path is changed by this peer packet.

The author's final package documentation is outside this technical peer unless explicitly bound in review.json. The independently reviewed public driver and both exact data reports are bound directly, so documentation timing does not change the source/data conclusion.
