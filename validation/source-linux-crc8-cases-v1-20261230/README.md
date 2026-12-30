# CRC8 native-case and original-C reference sources

This batch publishes the completed CRC8 native case catalog, its independent
checks, and the original-C dependency reference. The HIA implementation itself
was published in commit `35cbb5091dd54c066fb5ee5e95f9ee23f6dde94c`.

The catalog contains 5,134 ordinary cases, 61 protected-memory cases, 20 retained
steps and 190 raw-NULL cases whose metadata requires no memory access. Nine
returning incorrect implementations include complete 64-bit returns, incorrect
feedback and indexing, and incorrect narrowing of count and offset arguments.
The root model preflight interpreted those nine incorrect sources and detected
all of them. The independent case review passed all 14 checks, including two
actual Python hash-seed children, all 512 population tables, all 131,072 table
entries, exact original ABI, retained owner transitions and separate CRC carries.

The retained sequence includes a successful HIA-only zero-count call with
out-of-capture unused offsets. Its result changes only the HIA carry; the original
C side is skipped and keeps its earlier carry. Later calls consume the actual
previous result of their own side. Population status returns never replace a
checksum carry, and refusals preserve the previous state.

The C reference retains two complete CRC8 files from torvalds/linux and twelve
complete dependency files from the existing gregkh/linux locks at the same
fixed commit. Twelve exact original regions contain 3,309 bytes, including all
754 bytes of the three function definitions. Actual u8 and size_t type chains
remain in the compiled source. The population bridges return real void and the
checksum bridge returns unsigned char. Two C preflight builds produced identical
13,568-byte libraries without imports or dynamic-library dependencies. No original
C entry or native HIA entry ran in this source batch.

`manifest.json` binds all five published source files and every retained archive
member. `reference-and-cases-evidence.tar.gz` preserves the complete original
source-lock bytes, initial external observer refusal, corrected observer and
successful C build and independent case history. `root-catalog-evidence.tar.gz`
retains the root model review, all nine generated wrong sources, command and raw
streams. `reference-source-review.json` records the separate root byte review.

Native compiler, executable admission, stack, actual ordinary and protected
calls, and saved replay qualification remain the next batch. The global coverage
ledger, root Makefile and default production entry are unchanged by this batch.
