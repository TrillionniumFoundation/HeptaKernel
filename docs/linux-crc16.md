# Linux CRC16 in HIA

The exported `native_linux_crc16(seed:u32,data:readbuf)->u32` implements the generic CRC16 result from Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, `lib/crc/crc16.c`. The normal polynomial is 0x8005 and the reflected polynomial is 0xa001. The source uses a bytewise recurrence with eight feedback steps, no table, no writes and no external calls.

The public carrier explicitly narrows the seed to 16 bits. This reproduces the original `u16` entry for every original seed and also defines conversion of wider u32 carriers. The return carries a zero-extended 16-bit raw CRC. No implicit starting or final complement is applied. An empty readable view returns the narrowed seed before any load. Shared stable views and unaligned byte addresses are supported; nonzero length still requires backing for every byte.

## Source and finite validation

The host reference retains the complete original 256-entry table and complete original function declaration/body. A function-name macro isolates its symbol; typedefs supply the original widths. A separate polynomial long division oracle uses the normal polynomial and bit reversal, with a maximum dividend degree of 23. Source-data review checks every table entry, zero plus24 linear basis inputs, all 65,536 seed states with byte0xa5, and every byte under 11 carrier seeds. The raw ASCII 123456789 values are 0xbb3d for seed 0 and0x4b37 for seed 0xffff.

The executed C fixture covered 74 lengths through 4,097, four byte patterns, eleven seed carriers including upper-bit conversion cases, every single-byte value, all 65,536 original initial states with byte 0xa5, and the two known strings. Each vector crosses leading-guard, trailing-guard and unaligned placements. Read-only page protection and full backing comparisons check storage preservation. Streaming checks every split for selected short messages and boundary/middle splits for larger messages; each prefix is independently checked. Twenty-two separate zero-length FFI controls use null or inaccessible pointer carriers.

Observed totals: 222,310 native attempts, 214,830 ordinary calls, 7,458 streaming calls, 71,742 Linux reference calls and 75,471 polynomial checks. The actual input byte count is 3,133,992; complete backing comparisons cover 222,288 calls, totaling 1,820,983,296 bytes at the observed 8,192-byte capacity. Streaming covers 3,729 splits; the 22 separate zero-length FFI controls also passed.

## Observed double compilation

The separately reviewed frozen compiler ran twice in terminal `99b740` (observer exit 0). Both compiler exits were zero and both stderr files were empty. The complete stdout objects are identical: 3,320 bytes, SHA-256 `3a51d3dcf18c74b654b8ec8948793dcce7851749c4c3327696bb2a24f462aae8`. The original source and compiler bytes were fully reread unchanged.

Pure data inspection checked the complete canonical ELF layout, string/symbol tables, zero external relocations and all 352 metadata bytes. The single export is `native_linux_crc16` with parameter encodings `[3,6]`, result 3, effects 10 and contract 1. The complete HIA text is 2,217 bytes; the exported wrapper is at offset 2,144 with length 73. The object was parsed as data only; no native image was linked, loaded or called in this phase.

## Observed native validation

The separately reviewed native request began in tool chunk `23b936` and completed in `fe5b12` with exit 0. Exactly one GCC build and one native invocation ran; both exited zero with empty stderr. The native run emitted the retained 471-byte PASS record. No new HIA compilation, guest entry or automatic replay occurred.

The actual executable is 21,944 bytes, SHA-256 `6172ea63db3cf582c2ffd0933a69f5fcb313f03daf6a3a427aa24dfa681e8dbc`. The reviewed pure linked-data helper confirmed every one of the original 2,217 HIA text bytes and all 352 ABI metadata bytes are physically unchanged in this image, including internal implementation beyond the 73-byte wrapper. Export binding, zero object relocations and a non-executable native stack also passed.

All observed counters match the independently reviewed fixture counts. Each of the 65,536 original u16 states crossed the complete native calling path at all three placements. Wider carrier conversion, empty input, read-only backing and independent streaming-prefix checks remained present. The command closures and final closure reported complete direct-child cleanup with empty signal/reap lists. Full streams, reports, actual image, exact initial/terminal tool receipts and post-run custody are retained with the complete originals.

## Current qualification boundary

The component has two actual HIA compiler calls, one GCC build and one native invocation. Finite LP64 native semantics and complete physical linked-byte checks passed. The source GF(2) argument covers the one-byte map under exact-width operation semantics; finite execution does not enumerate every message or every wider carrier. Compiler correctness and valid stable readable backing remain assumptions of the source argument.

Kernel-call-site integration, other architectures, guest/SMP behavior and complete host SDK custody remain outside this qualification. This component does not close the whole-kernel rewrite gates.
