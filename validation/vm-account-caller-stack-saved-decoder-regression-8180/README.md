# Saved decoder and source loader data regression

The unchanged core `2fcf7e62e9e602e24684c2c0c8a3de3f9ce79878` passed a complete saved-data regression. The input is the previously captured **new99 ET_DYN** image and its original 34,976,213-byte objdump stdout, not a future boot101 executable or suffix-observer result.

The regression read all 31 frozen source files (517,582 bytes), called `fixed_inputs` and `load_original_modules`, and called the three unchanged original `load_policy` and `source_paths` functions. The source-path sets contain 4, 13 and 29 files. It did not call any original `prove`, `Analyzer.function`, qualification driver, guest, native program or objdump. Process/network audit guards and a proof-function profile guard recorded no forbidden attempt. The ROOT core was not monkeypatched.

All 393,952 actual instruction rows were independently indexed using the saved TAB-separated address, byte and rendering columns. Every address, byte sequence, mnemonic and operand string matched the core; concatenating all instruction bytes reconstructed the full 2,529,793-byte original .text. Whole, middle-tail, last-128 and final-instruction requests passed. A separate 24-instruction window made from saved rows is an authored data positive, not a complete-artifact qualification.

Ten positive and 21 negative cases passed. Negatives cover removal of the first/last original instruction, duplication, shifted addresses, mutated rendered or immutable bytes, wrong base, truncated binary/text, an unparsed hex-address line, empty/comment-only rendering, a 16-byte instruction, wrong tool bytes, the same bytes at another requested path, a tool changed after construction, a request beginning inside an instruction and requests that are not a complete original tail. The complete core, all 31 sources and all five original saved inputs were reread unchanged.

Attempt 01 stopped before source loading because the regression author omitted one `d` in the expected original report SHA256. Its method, planned launch, journal, report and raw streams are preserved. Attempt 02 corrects that literal, uses a fresh output directory, and normalizes one final blank line. The post-execution method relation records all three textual differences and proves exact forward and inverse equality. The earlier planned correction file is retained verbatim.

Attempt 02 produced a complete PASS report in 19.178438 seconds. Its stdout is 224 bytes and stderr is empty. The original completed poll response (chunk 2b055e) explicitly reports exit_code 0. The earlier metadata incorrectly described that field as absent; the raw tool response was always preserved with 0 and is unchanged. The metadata correction preserves the original contradictory description as history.

The package freezes only this data evidence. Actual101 input identities, an actual suffix-observer payload and the three complete original proof results remain unqualified.
